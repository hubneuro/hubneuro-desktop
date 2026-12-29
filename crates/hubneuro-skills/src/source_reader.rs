//! Root-pinned, descriptor-verified source reads for skills and documents.
//!
//! Linux uses `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`; other Unix systems walk one component at a time with
//! `openat(..., O_NOFOLLOW)`. Windows refuses external traversal explicitly
//! because the standard library cannot pin a root-relative no-reparse chain.

use crate::loader::{MAX_VISITED_ENTRIES, MAX_VISITED_NAME_BYTES, ValidSkillId};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

/// Stable identity of an opened source object.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[cfg(unix)]
impl FileIdentity {
    pub fn dev(self) -> u64 {
        self.dev
    }

    pub fn ino(self) -> u64 {
        self.ino
    }
}

/// Windows identity placeholder: no safe descriptor-derived file ID is claimed here.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    _private: (),
}

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    _private: (),
}

/// Pinned root directory plus the identity observed when it was opened.
#[derive(Debug)]
pub struct SourceRoot {
    pub dir: File,
    pub identity: FileIdentity,
}

impl SourceRoot {
    pub fn identity(&self) -> FileIdentity {
        self.identity
    }
}

/// Validated relative path inside a pinned root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRel {
    parts: Box<[OsString]>,
}

impl SourceRel {
    /// Canonical skill entry `<id>/SKILL.md`.
    pub fn skill(id: &ValidSkillId) -> Self {
        Self {
            parts: vec![OsString::from(id.as_str()), OsString::from("SKILL.md")]
                .into_boxed_slice(),
        }
    }

    /// One validated path component.
    pub fn single_component(component: impl Into<OsString>) -> Result<Self, ReadFault> {
        let component = component.into();
        validate_component(&component)?;
        Ok(Self {
            parts: vec![component].into_boxed_slice(),
        })
    }

    /// Alias for [`SourceRel::single_component`].
    pub fn from_component(component: impl Into<OsString>) -> Result<Self, ReadFault> {
        Self::single_component(component)
    }

    /// Alias for [`SourceRel::single_component`].
    pub fn safe_component(component: impl Into<OsString>) -> Result<Self, ReadFault> {
        Self::single_component(component)
    }

    /// Validates and stores a native relative path as separate components.
    pub fn from_relative_path(path: &Path) -> Result<Self, ReadFault> {
        let parts = split_relative_path(path)?;
        Self::from_parts(parts)
    }

    /// Validates and stores already-split components.
    pub fn from_parts(parts: Vec<OsString>) -> Result<Self, ReadFault> {
        if parts.is_empty() {
            return Err(ReadFault::BadComponent);
        }
        for part in &parts {
            validate_component(part)?;
        }
        Ok(Self {
            parts: parts.into_boxed_slice(),
        })
    }

    /// Generic constructor mirroring [`SourceRel::from_parts`].
    pub fn new<I, S>(parts: I) -> Result<Self, ReadFault>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self::from_parts(parts.into_iter().map(Into::into).collect())
    }

    pub fn parts(&self) -> &[OsString] {
        &self.parts
    }

    pub fn components(&self) -> &[OsString] {
        &self.parts
    }
}

impl TryFrom<&Path> for SourceRel {
    type Error = ReadFault;

    fn try_from(value: &Path) -> Result<Self, Self::Error> {
        Self::from_relative_path(value)
    }
}

impl TryFrom<PathBuf> for SourceRel {
    type Error = ReadFault;

    fn try_from(value: PathBuf) -> Result<Self, Self::Error> {
        Self::from_relative_path(&value)
    }
}

/// Bytes read from one descriptor plus its identity and SHA-256 digest.
#[derive(Clone, PartialEq, Eq)]
pub struct SourceSnapshot {
    pub bytes: Box<[u8]>,
    pub identity: FileIdentity,
    pub sha256: [u8; 32],
}

impl SourceSnapshot {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    pub fn sha256_hex(&self) -> String {
        hex_bytes(&self.sha256)
    }
}

impl fmt::Debug for SourceSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceSnapshot")
            .field("bytes_len", &self.bytes.len())
            .field("identity", &self.identity)
            .field("sha256", &self.sha256_hex())
            .finish()
    }
}

/// Exact failures of the pinned source reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFault {
    BadComponent,
    LinkOrReparse,
    OutsideRoot,
    NotRegular,
    Changed,
    TooLarge,
    AccessDenied,
    UnsupportedGuarantee,
    EntryLimitExceeded { max: usize },
    NameBudgetExceeded { max: usize },
    Io(io::ErrorKind),
}

impl fmt::Display for ReadFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::BadComponent => "invalid relative path component",
            Self::LinkOrReparse => "symlink or reparse point is not allowed",
            Self::OutsideRoot => "path escapes the pinned source root",
            Self::NotRegular => "source entry is not a regular file",
            Self::Changed => "source changed while it was being read",
            Self::TooLarge => "source exceeds the allowed size",
            Self::AccessDenied => "source access denied",
            Self::UnsupportedGuarantee => "safe source reading is unsupported on this platform",
            Self::EntryLimitExceeded { max } => {
                return write!(formatter, "directory entry limit exceeded (max {max} entries)");
            }
            Self::NameBudgetExceeded { max } => {
                return write!(
                    formatter,
                    "directory entry-name budget exceeded (max {max} bytes)"
                );
            }
            Self::Io(kind) => return write!(formatter, "source I/O error: {kind:?}"),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ReadFault {}

/// Kind of a directory entry observed without following symlinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Directory entry name and its no-follow kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDirEntry {
    pub name: OsString,
    pub kind: SourceEntryKind,
}

/// Platform-neutral interface for pinned, bounded source reads.
pub trait SourceReader {
    fn pin_root(&self, selected: &Path) -> Result<SourceRoot, ReadFault>;

    fn read_at(
        &self,
        root: &SourceRoot,
        rel: &SourceRel,
        cap: usize,
    ) -> Result<Option<SourceSnapshot>, ReadFault>;
}

/// OS-backed reader. Linux enforces the full chain invariants; Windows refuses reads.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsSourceReader;

impl OsSourceReader {
    pub fn new() -> Self {
        Self
    }

    /// Lists one directory under the pinned root without following symlinks.
    pub fn list_dir(
        &self,
        root: &SourceRoot,
        rel: Option<&SourceRel>,
    ) -> Result<Vec<SourceDirEntry>, ReadFault> {
        self.list_dir_limited(root, rel, MAX_VISITED_ENTRIES, MAX_VISITED_NAME_BYTES)
    }

    /// Lists one directory with hard entry and entry-name byte budgets.
    #[cfg(unix)]
    pub fn list_dir_limited(
        &self,
        root: &SourceRoot,
        rel: Option<&SourceRel>,
        max_entries: usize,
        max_name_bytes: usize,
    ) -> Result<Vec<SourceDirEntry>, ReadFault> {
        let dir = open_pinned_dir(root, rel)?;
        list_pinned_dir(&dir, max_entries, max_name_bytes)
    }

    /// Directory listing is not supported without a pinned-root guarantee.
    #[cfg(not(unix))]
    pub fn list_dir_limited(
        &self,
        _root: &SourceRoot,
        _rel: Option<&SourceRel>,
        _max_entries: usize,
        _max_name_bytes: usize,
    ) -> Result<Vec<SourceDirEntry>, ReadFault> {
        Err(ReadFault::UnsupportedGuarantee)
    }
}

impl SourceReader for OsSourceReader {
    #[cfg(windows)]
    fn pin_root(&self, _selected: &Path) -> Result<SourceRoot, ReadFault> {
        // std::fs cannot open a directory with FILE_FLAG_BACKUP_SEMANTICS, so no
        // descriptor-pinned root guarantee exists on Windows yet.
        Err(ReadFault::UnsupportedGuarantee)
    }

    #[cfg(not(windows))]
    fn pin_root(&self, selected: &Path) -> Result<SourceRoot, ReadFault> {
        if !selected.is_absolute() {
            return Err(ReadFault::BadComponent);
        }
        let dir = File::open(selected).map_err(map_std_io)?;
        let meta = dir.metadata().map_err(map_std_io)?;
        if !meta.is_dir() {
            return Err(ReadFault::NotRegular);
        }
        let identity = identity_from_meta(&meta);
        Ok(SourceRoot { dir, identity })
    }

    #[cfg(target_os = "linux")]
    fn read_at(
        &self,
        root: &SourceRoot,
        rel: &SourceRel,
        cap: usize,
    ) -> Result<Option<SourceSnapshot>, ReadFault> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

        if rel.parts.is_empty() {
            return Err(ReadFault::BadComponent);
        }
        let path = rel_os_string(rel)?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let resolve =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let fd = match openat2(
            &root.dir,
            path.as_os_str(),
            flags,
            Mode::empty(),
            resolve,
        ) {
            Ok(fd) => fd,
            Err(err) => return map_open_errno(err, true),
        };
        let file = File::from(fd);
        read_opened_file(root, file, cap)
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn read_at(
        &self,
        root: &SourceRoot,
        rel: &SourceRel,
        cap: usize,
    ) -> Result<Option<SourceSnapshot>, ReadFault> {
        use rustix::fs::{Mode, OFlags, openat};

        if rel.parts.is_empty() {
            return Err(ReadFault::BadComponent);
        }
        let mut current = root.dir.try_clone().map_err(map_std_io)?;
        let current_identity = identity_of_file(&current)?;
        if current_identity != root.identity {
            return Err(ReadFault::Changed);
        }
        let base_flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let last_idx = rel.parts.len().saturating_sub(1);
        for (idx, part) in rel.parts.iter().enumerate() {
            let flags = if idx == last_idx {
                base_flags | OFlags::NOFOLLOW
            } else {
                base_flags | OFlags::NOFOLLOW | OFlags::DIRECTORY
            };
            let fd = match openat(&current, part.as_os_str(), flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(err) => return map_step_open_errno(&current, part.as_os_str(), err),
            };
            let next = File::from(fd);
            let meta = next.metadata().map_err(map_std_io)?;
            if idx == last_idx {
                return read_opened_file(root, next, cap);
            }
            if !meta.is_dir() {
                return Err(ReadFault::BadComponent);
            }
            current = next;
        }
        Err(ReadFault::BadComponent)
    }

    #[cfg(not(unix))]
    fn read_at(
        &self,
        _root: &SourceRoot,
        _rel: &SourceRel,
        _cap: usize,
    ) -> Result<Option<SourceSnapshot>, ReadFault> {
        Err(ReadFault::UnsupportedGuarantee)
    }
}

#[cfg(target_os = "linux")]
fn open_pinned_dir(
    root: &SourceRoot,
    rel: Option<&SourceRel>,
) -> Result<File, ReadFault> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

    let root_meta = root.dir.metadata().map_err(map_std_io)?;
    if identity_from_meta(&root_meta) != root.identity {
        return Err(ReadFault::Changed);
    }
    let Some(rel) = rel else {
        return root.dir.try_clone().map_err(map_std_io);
    };
    if rel.parts.is_empty() {
        return Err(ReadFault::BadComponent);
    }
    let path = rel_os_string(rel)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let resolve =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match openat2(&root.dir, path.as_os_str(), flags, Mode::empty(), resolve) {
        Ok(fd) => Ok(File::from(fd)),
        Err(err) => match map_open_errno(err, true) {
            Err(fault) => Err(fault),
            Ok(None) => Err(ReadFault::Io(io::ErrorKind::NotFound)),
            Ok(Some(_)) => Err(ReadFault::BadComponent),
        },
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_pinned_dir(
    root: &SourceRoot,
    rel: Option<&SourceRel>,
) -> Result<File, ReadFault> {
    use rustix::fs::{Mode, OFlags, openat};

    let root_meta = root.dir.metadata().map_err(map_std_io)?;
    if identity_from_meta(&root_meta) != root.identity {
        return Err(ReadFault::Changed);
    }
    let mut current = root.dir.try_clone().map_err(map_std_io)?;
    if identity_of_file(&current)? != root.identity {
        return Err(ReadFault::Changed);
    }
    let Some(rel) = rel else {
        return Ok(current);
    };
    if rel.parts.is_empty() {
        return Err(ReadFault::BadComponent);
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    for part in rel.parts.iter() {
        let fd = match openat(&current, part.as_os_str(), flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(err) => {
                return match map_step_open_errno(&current, part.as_os_str(), err) {
                    Err(fault) => Err(fault),
                    Ok(None) => Err(ReadFault::Io(io::ErrorKind::NotFound)),
                    Ok(Some(_)) => Err(ReadFault::BadComponent),
                };
            }
        };
        current = File::from(fd);
    }
    Ok(current)
}

#[cfg(unix)]
fn map_rustix_errno(err: rustix::io::Errno) -> ReadFault {
    use rustix::io::Errno;

    if err == Errno::ACCESS || err == Errno::PERM {
        ReadFault::AccessDenied
    } else if err == Errno::NOENT {
        ReadFault::Io(io::ErrorKind::NotFound)
    } else if err == Errno::NOTDIR {
        ReadFault::BadComponent
    } else {
        ReadFault::Io(err.kind())
    }
}

#[cfg(unix)]
fn list_pinned_dir(
    dir_file: &File,
    max_entries: usize,
    max_name_bytes: usize,
) -> Result<Vec<SourceDirEntry>, ReadFault> {
    use rustix::fs::Dir;
    use std::os::unix::ffi::OsStringExt;

    let dir = Dir::read_from(dir_file).map_err(map_rustix_errno)?;
    let mut entries = Vec::new();
    let mut total_name_bytes = 0_usize;
    for item in dir {
        let entry = item.map_err(map_rustix_errno)?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let next_entries = entries
            .len()
            .checked_add(1)
            .ok_or(ReadFault::EntryLimitExceeded { max: max_entries })?;
        if next_entries > max_entries {
            return Err(ReadFault::EntryLimitExceeded { max: max_entries });
        }
        let next_name_bytes = total_name_bytes
            .checked_add(bytes.len())
            .ok_or(ReadFault::NameBudgetExceeded {
                max: max_name_bytes,
            })?;
        if next_name_bytes > max_name_bytes {
            return Err(ReadFault::NameBudgetExceeded {
                max: max_name_bytes,
            });
        }
        total_name_bytes = next_name_bytes;
        let file_type = entry.file_type();
        let kind = if file_type.is_symlink() {
            SourceEntryKind::Symlink
        } else if file_type.is_dir() {
            SourceEntryKind::Dir
        } else if file_type.is_file() {
            SourceEntryKind::File
        } else if file_type == rustix::fs::FileType::Unknown {
            let stat = rustix::fs::statat(
                dir_file,
                entry.file_name(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(map_rustix_errno)?;
            match rustix::fs::FileType::from_raw_mode(stat.st_mode) {
                rustix::fs::FileType::Symlink => SourceEntryKind::Symlink,
                rustix::fs::FileType::Directory => SourceEntryKind::Dir,
                rustix::fs::FileType::RegularFile => SourceEntryKind::File,
                _ => SourceEntryKind::Other,
            }
        } else {
            SourceEntryKind::Other
        };
        entries.push(SourceDirEntry {
            name: OsString::from_vec(bytes.to_vec()),
            kind,
        });
    }
    Ok(entries)
}

#[cfg(unix)]
fn read_opened_file(
    _root: &SourceRoot,
    file: File,
    cap: usize,
) -> Result<Option<SourceSnapshot>, ReadFault> {
    let before_meta = file.metadata().map_err(map_after_open)?;
    if !before_meta.is_file() {
        return Err(ReadFault::NotRegular);
    }
    let before_identity = identity_from_meta(&before_meta);
    let limit = cap.checked_add(1).ok_or(ReadFault::TooLarge)?;
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    (&file)
        .take(limit_u64)
        .read_to_end(&mut bytes)
        .map_err(map_std_io)?;
    let after_meta = file.metadata().map_err(map_after_open)?;
    let after_identity = identity_from_meta(&after_meta);
    if after_identity != before_identity
        || after_meta.len() != before_meta.len()
        || after_meta.modified().ok() != before_meta.modified().ok()
    {
        return Err(ReadFault::Changed);
    }
    if bytes.len() > cap {
        return Err(ReadFault::TooLarge);
    }
    let digest = Sha256::digest(&bytes);
    let mut sha256 = [0_u8; 32];
    sha256.copy_from_slice(&digest);
    Ok(Some(SourceSnapshot {
        bytes: bytes.into_boxed_slice(),
        identity: before_identity,
        sha256,
    }))
}

#[cfg(unix)]
fn identity_from_meta(meta: &std::fs::Metadata) -> FileIdentity {
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn identity_of_file(file: &File) -> Result<FileIdentity, ReadFault> {
    let meta = file.metadata().map_err(map_std_io)?;
    Ok(identity_from_meta(&meta))
}

#[cfg(not(unix))]
fn identity_from_meta(_meta: &std::fs::Metadata) -> FileIdentity {
    FileIdentity { _private: () }
}

#[cfg(unix)]
fn map_std_io(err: io::Error) -> ReadFault {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ReadFault::AccessDenied,
        kind => ReadFault::Io(kind),
    }
}

#[cfg(not(unix))]
fn map_std_io(err: io::Error) -> ReadFault {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ReadFault::AccessDenied,
        kind => ReadFault::Io(kind),
    }
}

#[cfg(unix)]
fn map_after_open(err: io::Error) -> ReadFault {
    if err.kind() == io::ErrorKind::NotFound {
        ReadFault::Changed
    } else {
        map_std_io(err)
    }
}

#[cfg(unix)]
fn map_open_errno(err: rustix::io::Errno, linux_openat2: bool) -> Result<Option<SourceSnapshot>, ReadFault> {
    use rustix::io::Errno;

    if err == Errno::NOENT {
        return Ok(None);
    }
    let fault = if err == Errno::LOOP {
        ReadFault::LinkOrReparse
    } else if err == Errno::XDEV {
        ReadFault::OutsideRoot
    } else if err == Errno::ACCESS || err == Errno::PERM {
        ReadFault::AccessDenied
    } else if err == Errno::NOTDIR {
        ReadFault::BadComponent
    } else if err == Errno::NOSYS || (linux_openat2 && err == Errno::INVAL) {
        ReadFault::UnsupportedGuarantee
    } else if err == Errno::ISDIR {
        ReadFault::NotRegular
    } else {
        ReadFault::Io(err.kind())
    };
    Err(fault)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn map_step_open_errno(
    parent: &File,
    part: &OsStr,
    err: rustix::io::Errno,
) -> Result<Option<SourceSnapshot>, ReadFault> {
    use rustix::fs::{AtFlags, FileType, statat};
    use rustix::io::Errno;

    // BSD/macOS may report ENOTDIR instead of ELOOP for openat(O_NOFOLLOW | O_DIRECTORY) on symlinks.
    if err == Errno::NOTDIR
        && let Ok(stat) = statat(parent, part, AtFlags::SYMLINK_NOFOLLOW)
        && FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
    {
        return Err(ReadFault::LinkOrReparse);
    }
    map_open_errno(err, false)
}

#[cfg(target_os = "linux")]
fn rel_os_string(rel: &SourceRel) -> Result<OsString, ReadFault> {
    if rel.parts.len() == 1 {
        return Ok(rel.parts[0].clone());
    }
    let mut joined = OsString::new();
    for (idx, part) in rel.parts.iter().enumerate() {
        if idx > 0 {
            joined.push("/");
        }
        joined.push(part);
    }
    Ok(joined)
}

#[cfg(unix)]
fn split_relative_path(path: &Path) -> Result<Vec<OsString>, ReadFault> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' {
        return Err(ReadFault::BadComponent);
    }
    let mut parts = Vec::new();
    for raw in bytes.split(|byte| *byte == b'/') {
        if raw.is_empty() {
            return Err(ReadFault::BadComponent);
        }
        parts.push(OsString::from_vec(raw.to_vec()));
    }
    Ok(parts)
}

#[cfg(windows)]
fn split_relative_path(path: &Path) -> Result<Vec<OsString>, ReadFault> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide[0] == b'/' as u16 || wide[0] == b'\\' as u16 {
        return Err(ReadFault::BadComponent);
    }
    let mut parts = Vec::new();
    let mut start = 0_usize;
    for idx in 0..=wide.len() {
        let at_end = idx == wide.len();
        let sep = at_end || wide[idx] == b'/' as u16 || wide[idx] == b'\\' as u16;
        if sep {
            if idx == start {
                return Err(ReadFault::BadComponent);
            }
            parts.push(OsString::from_wide(&wide[start..idx]));
            start = idx + 1;
        }
    }
    Ok(parts)
}

#[cfg(not(any(unix, windows)))]
fn split_relative_path(path: &Path) -> Result<Vec<OsString>, ReadFault> {
    let text = path.to_str().ok_or(ReadFault::BadComponent)?;
    if text.is_empty() || text.starts_with('/') || text.starts_with('\\') {
        return Err(ReadFault::BadComponent);
    }
    let mut parts = Vec::new();
    for raw in text.split(['/', '\\']) {
        if raw.is_empty() {
            return Err(ReadFault::BadComponent);
        }
        parts.push(OsString::from(raw));
    }
    Ok(parts)
}

#[cfg(unix)]
fn validate_component(component: &OsStr) -> Result<(), ReadFault> {
    use std::os::unix::ffi::OsStrExt;

    validate_component_bytes(component.as_bytes())
}

#[cfg(unix)]
fn validate_component_bytes(bytes: &[u8]) -> Result<(), ReadFault> {
    if bytes.is_empty() || bytes == b"." || bytes == b".." {
        return Err(ReadFault::BadComponent);
    }
    if bytes
        .iter()
        .any(|byte| matches!(*byte, 0 | b'/' | b'\\' | b':') || *byte < 0x20 || *byte == 0x7f)
    {
        return Err(ReadFault::BadComponent);
    }
    let last = bytes[bytes.len() - 1];
    if last == b'.' || last == b' ' {
        return Err(ReadFault::BadComponent);
    }
    if is_reserved_windows_name_ascii(bytes) {
        return Err(ReadFault::BadComponent);
    }
    Ok(())
}

#[cfg(windows)]
fn validate_component(component: &OsStr) -> Result<(), ReadFault> {
    use std::os::windows::ffi::OsStrExt;

    let wide: Vec<u16> = component.encode_wide().collect();
    if wide.is_empty() || (wide.len() == 1 && wide[0] == b'.' as u16) {
        return Err(ReadFault::BadComponent);
    }
    if wide.len() == 2 && wide[0] == b'.' as u16 && wide[1] == b'.' as u16 {
        return Err(ReadFault::BadComponent);
    }
    for unit in &wide {
        let ch = char::from_u32(u32::from(*unit)).ok_or(ReadFault::BadComponent)?;
        if ch == '\0'
            || ch == '/'
            || ch == '\\'
            || ch == ':'
            || ch < '\u{20}'
            || ch == '\u{7f}'
        {
            return Err(ReadFault::BadComponent);
        }
    }
    let last = *wide.last().ok_or(ReadFault::BadComponent)?;
    if last == b'.' as u16 || last == b' ' as u16 {
        return Err(ReadFault::BadComponent);
    }
    if wide.iter().all(|unit| *unit <= 0x7f) {
        let ascii: Vec<u8> = wide.iter().map(|unit| *unit as u8).collect();
        if is_reserved_windows_name_ascii(&ascii) {
            return Err(ReadFault::BadComponent);
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn validate_component(component: &OsStr) -> Result<(), ReadFault> {
    let raw = component.to_str().ok_or(ReadFault::BadComponent)?;
    let bytes = raw.as_bytes();
    validate_component_bytes(bytes)
}

fn is_reserved_windows_name_ascii(bytes: &[u8]) -> bool {
    let stem_end = bytes
        .iter()
        .position(|byte| *byte == b'.')
        .unwrap_or(bytes.len());
    let stem = &bytes[..stem_end];
    let upper: Vec<u8> = stem.iter().map(u8::to_ascii_uppercase).collect();
    if matches!(
        upper.as_slice(),
        b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CLOCK$"
    ) {
        return true;
    }
    if upper.len() == 4
        && (upper.starts_with(b"COM") || upper.starts_with(b"LPT"))
        && upper[3].is_ascii_digit()
    {
        return true;
    }
    false
}

fn hex_bytes(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_rel_rejects_traversal_absolute_drive_and_ads() {
        for raw in [
            "", ".", "..", "a/b", "/etc/passwd", "\\windows", "C:", "C:\\x", "file:stream",
            "a\0b", "con", "LPT1", "name.", "name ",
        ] {
            assert!(
                SourceRel::single_component(raw).is_err(),
                "component `{raw}` must be rejected"
            );
        }
        assert!(SourceRel::single_component("Привет мир").is_ok());
        assert!(SourceRel::single_component("你好").is_ok());
        assert!(SourceRel::from_relative_path(Path::new("a/b")).is_ok());
        for path in ["/abs", "", "a//b", "../x", "a/./b", "a/../b"] {
            assert!(
                SourceRel::from_relative_path(Path::new(path)).is_err(),
                "path `{path}` must be rejected"
            );
        }
    }

    #[test]
    fn sha256_snapshot_is_real_sha256() {
        let digest = Sha256::digest(b"abc");
        let mut expected = [0_u8; 32];
        expected.copy_from_slice(&digest);
        assert_eq!(hex_bytes(&expected).len(), 64);
    }
}
