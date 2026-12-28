use hubneuro_skills::source_reader::{OsSourceReader, ReadFault, SourceReader, SourceRel};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-source-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn assert_fault(result: Result<Option<hubneuro_skills::SourceSnapshot>, ReadFault>, expected: ReadFault) {
    assert_eq!(result, Err(expected));
}

#[cfg(unix)]
#[test]
fn reads_cyrillic_space_path_and_verifies_sha_and_cap() {
    let temp = TempDir::new("cyrillic");
    let root_dir = temp.0.join("Проект скиллы");
    let nested = root_dir.join("Мой навык");
    fs::create_dir_all(&nested).expect("create nested");
    let file = nested.join("SKILL.md");
    let content = b"hello source reader";
    fs::write(&file, content).expect("write skill");

    let reader = OsSourceReader::new();
    let root = reader.pin_root(&root_dir).expect("pin root");
    let rel = SourceRel::from_relative_path(Path::new("Мой навык/SKILL.md")).expect("valid rel");
    let snapshot = reader
        .read_at(&root, &rel, content.len())
        .expect("read")
        .expect("exists");
    assert_eq!(&*snapshot.bytes, content);
    assert_eq!(snapshot.bytes(), content);
    assert_eq!(snapshot.sha256_hex(), hubneuro_skills::sha256_hex(content));
    let formatted = format!("{snapshot:?}");
    assert!(formatted.contains("bytes_len"));
    assert!(!formatted.contains("hello source"));

    let oversized = reader.read_at(&root, &rel, content.len() - 1);
    assert_fault(oversized, ReadFault::TooLarge);
}

#[cfg(unix)]
#[test]
fn missing_file_is_ok_none_and_directory_is_not_regular() {
    let temp = TempDir::new("missing");
    let root_dir = temp.0.join("root");
    fs::create_dir_all(root_dir.join("dir")).expect("create dir");
    let reader = OsSourceReader::new();
    let root = reader.pin_root(&root_dir).expect("pin root");

    let missing = SourceRel::from_relative_path(Path::new("dir/missing/SKILL.md"))
        .expect("valid rel");
    let missing_result = reader.read_at(&root, &missing, 64);
    assert!(matches!(missing_result, Ok(None)));

    let dir_rel = SourceRel::from_relative_path(Path::new("dir")).expect("valid rel");
    assert_fault(reader.read_at(&root, &dir_rel, 64), ReadFault::NotRegular);
}

#[cfg(unix)]
#[test]
fn symlink_leaf_and_middle_are_rejected() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("symlink");
    let root_dir = temp.0.join("root");
    let outside = temp.0.join("outside");
    fs::create_dir_all(root_dir.join("mid")).expect("create mid");
    fs::create_dir_all(&outside).expect("create outside");
    fs::write(outside.join("SKILL.md"), b"outside").expect("write outside");
    fs::write(root_dir.join("SKILL.md"), b"inside").expect("write leaf target");
    symlink(root_dir.join("SKILL.md"), root_dir.join("leaf-link")).expect("leaf symlink");
    symlink(&outside, root_dir.join("mid-link")).expect("mid symlink");

    let reader = OsSourceReader::new();
    let root = reader.pin_root(&root_dir).expect("pin root");

    let leaf = SourceRel::single_component("leaf-link").expect("leaf rel");
    assert_fault(reader.read_at(&root, &leaf, 64), ReadFault::LinkOrReparse);

    let middle = SourceRel::from_relative_path(Path::new("mid-link/SKILL.md")).expect("mid rel");
    assert_fault(reader.read_at(&root, &middle, 64), ReadFault::LinkOrReparse);

    let intermediate_dir = SourceRel::from_relative_path(Path::new("mid/SKILL.md"))
        .expect("valid rel");
    assert_eq!(
        reader.read_at(&root, &intermediate_dir, 64),
        Ok(None),
        "missing file under a real intermediate directory is proven NotFound"
    );
}

#[cfg(unix)]
#[test]
fn invalid_source_rel_is_rejected() {
    for raw in [
        "",
        ".",
        "..",
        "a/b",
        "/abs/path",
        "C:\\tmp",
        "file:stream",
        "bad\0name",
        "trailing.",
    ] {
        assert!(
            SourceRel::single_component(raw).is_err(),
            "component `{raw}` must be rejected"
        );
    }
    for path in ["", "../x", "/x/y", "a/../b", "a//b"] {
        assert!(
            SourceRel::from_relative_path(Path::new(path)).is_err(),
            "path `{path}` must be rejected"
        );
    }
    assert!(SourceRel::from_parts(Vec::new()).is_err());
}

#[cfg(windows)]
#[test]
fn windows_refuses_pin_root_explicitly() {
    let temp = TempDir::new("windows");
    let root_dir = temp.0.join("root");
    fs::create_dir_all(&root_dir).expect("create root");
    fs::write(root_dir.join("SKILL.md"), b"data").expect("write");
    let reader = OsSourceReader::new();
    match reader.pin_root(&root_dir) {
        Err(fault) => assert_eq!(fault, ReadFault::UnsupportedGuarantee),
        Ok(_) => panic!("expected ReadFault::UnsupportedGuarantee on Windows"),
    }
}

#[cfg(unix)]
#[test]
fn list_dir_uses_pinned_root_and_reports_symlinks_without_following() {
    use hubneuro_skills::source_reader::SourceEntryKind;
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("list-dir");
    let root_dir = temp.0.join("root");
    fs::create_dir_all(root_dir.join("sub")).expect("create subdir");
    fs::write(root_dir.join("file.txt"), b"data").expect("write file");
    fs::write(root_dir.join("sub/SKILL.md"), b"skill").expect("write nested");
    symlink(root_dir.join("file.txt"), root_dir.join("link")).expect("create symlink");

    let reader = OsSourceReader::new();
    let root = reader.pin_root(&root_dir).expect("pin root");
    let entries = reader.list_dir(&root, None).expect("list root");
    let file = entries
        .iter()
        .find(|entry| entry.name == "file.txt")
        .expect("file entry");
    assert_eq!(file.kind, SourceEntryKind::File);
    let dir = entries
        .iter()
        .find(|entry| entry.name == "sub")
        .expect("dir entry");
    assert_eq!(dir.kind, SourceEntryKind::Dir);
    let link = entries
        .iter()
        .find(|entry| entry.name == "link")
        .expect("link entry");
    assert_eq!(link.kind, SourceEntryKind::Symlink);

    let sub = SourceRel::single_component("sub").expect("sub rel");
    let nested = reader.list_dir(&root, Some(&sub)).expect("list sub");
    assert!(nested.iter().any(|entry| entry.name == "SKILL.md"));
}

#[test]
fn source_rel_parts_accessor_matches_validated_components() {
    let rel = SourceRel::from_relative_path(Path::new("dir/SKILL.md")).expect("valid rel");
    let parts = rel.parts();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], "dir");
    assert_eq!(parts[1], "SKILL.md");
    assert_eq!(parts, rel.components());
    assert!(SourceRel::from_parts(vec!["..".into()]).is_err());
}
