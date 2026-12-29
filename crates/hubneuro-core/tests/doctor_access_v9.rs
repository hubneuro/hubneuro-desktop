//! Integration checks for Phase 13E read-only SQLite diagnosis, safe access
//! probing, and consent-gated network diagnostics (strictly offline, SQLite `v9`).

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::doctor::{
    AccessError, AccessEvidence, AccessProbe, CheckStatus, DoctorInput, ProbeConsent,
    check_workspace_access, classify_probe_response, run_doctor,
};
use hubneuro_core::storage::{SCHEMA_VERSION, Storage};

struct EmptySecretStore;
impl hubneuro_core::SecretStore for EmptySecretStore {
    fn get(
        &self,
        _account: &str,
    ) -> Result<Option<hubneuro_core::SecretString>, hubneuro_core::SecretError> {
        Ok(None)
    }
    fn set(
        &self,
        _account: &str,
        _secret: &hubneuro_core::SecretString,
    ) -> Result<(), hubneuro_core::SecretError> {
        Ok(())
    }
    fn delete(&self, _account: &str) -> Result<(), hubneuro_core::SecretError> {
        Ok(())
    }
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hubneuro-doctor-13e-{label}-{nanos}"));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn doctor_opens_existing_v9_db_read_only_without_schema_change() {
    let dir = unique_temp_dir("ro");
    let db_path = dir.join("state.db");
    {
        let storage = Storage::open(&db_path).expect("open rw");
        assert_eq!(storage.schema_version().expect("ver"), SCHEMA_VERSION);
    }
    let before = fs::read(&db_path).expect("read before");

    let report = run_doctor(DoctorInput {
        db_path: Some(&db_path),
        runtimes_dir: Some(&dir.join("missing-runtimes")),
        media_profiles_path: Some(&dir.join("missing-media.json")),
        ffmpeg_override: Some(&dir.join("missing-ffmpeg")),
        secret_store: Some(&EmptySecretStore),
        ..DoctorInput::default()
    });
    let sqlite = report
        .checks
        .iter()
        .find(|c| c.id == "sqlite")
        .expect("sqlite check");
    assert_eq!(sqlite.status, CheckStatus::Pass);
    assert_eq!(sqlite.code, "db_ok");

    let after = fs::read(&db_path).expect("read after");
    assert_eq!(before, after, "read-only doctor must not mutate db bytes");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_refuses_older_schema_without_migrating() {
    let dir = unique_temp_dir("old-v7");
    let db_path = dir.join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&db_path).expect("create raw");
        conn.execute_batch("PRAGMA user_version = 7; CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .expect("seed v7");
    }

    let report = run_doctor(DoctorInput {
        db_path: Some(&db_path),
        runtimes_dir: Some(&dir.join("missing-runtimes")),
        media_profiles_path: Some(&dir.join("missing-media.json")),
        ffmpeg_override: Some(&dir.join("missing-ffmpeg")),
        secret_store: Some(&EmptySecretStore),
        ..DoctorInput::default()
    });
    let sqlite = report
        .checks
        .iter()
        .find(|c| c.id == "sqlite")
        .expect("sqlite check");
    assert_eq!(sqlite.status, CheckStatus::Fail);
    assert_eq!(sqlite.code, "db_schema_mismatch");

    let conn = rusqlite::Connection::open(&db_path).expect("reopen");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, 7, "doctor must never migrate older schemas");
    let _ = fs::remove_dir_all(&dir);
}

struct UnavailableProbe;
impl AccessProbe for UnavailableProbe {
    fn effective(&self, _path: &Path) -> Result<AccessEvidence, AccessError> {
        Err(AccessError::Unavailable)
    }
}

#[test]
fn access_probe_unavailable_reports_skipped_and_html_probe_redacts_body() {
    let access = check_workspace_access(Path::new("/private/path"), &UnavailableProbe);
    assert_eq!(access.status, CheckStatus::Skipped);
    assert_eq!(access.code, "acl_unavailable");
    assert!(!access.message_ru.contains("/private/path"));

    let html = b"\xef\xbb\xbf<!doctype html><html><body>COOKIE_SECRET</body></html>";
    let net = classify_probe_response(200, Some("text/plain"), html, false);
    assert_eq!(net.status, CheckStatus::Fail);
    assert_eq!(net.code, "html_instead_of_json");
    assert!(!net.message_ru.contains("COOKIE_SECRET"));

    assert!(ProbeConsent::for_origin("https://api.example.com/v1?token=1").is_none());
    let _ = Duration::from_secs(10);
}

#[test]
fn missing_db_check_hides_full_database_path() {
    let dir = unique_temp_dir("missing-db");
    let db_path = dir.join("secret-folder").join("state.db");
    let report = run_doctor(DoctorInput {
        db_path: Some(&db_path),
        runtimes_dir: Some(&dir.join("missing-runtimes")),
        media_profiles_path: Some(&dir.join("missing-media.json")),
        ffmpeg_override: Some(&dir.join("missing-ffmpeg")),
        secret_store: Some(&EmptySecretStore),
        ..DoctorInput::default()
    });
    let sqlite = report
        .checks
        .iter()
        .find(|c| c.id == "sqlite")
        .expect("sqlite check");
    assert_eq!(sqlite.status, CheckStatus::Skipped);
    assert_eq!(sqlite.code, "db_missing");
    let db_path_text = db_path.to_string_lossy();
    assert!(!sqlite.message_ru.contains(&*db_path_text));
    assert!(!sqlite.message_ru.contains("secret-folder"));
    let _ = fs::remove_dir_all(&dir);
}
