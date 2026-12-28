//! Read-only effective workspace access diagnostics (`Phase 13E`).
//!
//! Performs zero trial writes, zero ACL changes, and zero elevation. Under
//! `#![forbid(unsafe_code)]`, platforms without a verified safe effective-ACL
//! wrapper report [`AccessStatus::Unavailable`] (`acl_unavailable`) instead of
//! guessing write access from read-only attributes or path existence.

use std::path::Path;

use crate::doctor::{CheckStatus, DoctorCheck};

/// Effective access bits observed for the current unprivileged user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccessEvidence {
    pub list: Option<bool>,
    pub read: Option<bool>,
    pub create_file: Option<bool>,
    pub rename_target: Option<bool>,
    pub delete_child: Option<bool>,
}

/// Reason effective workspace access inspection could not finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccessError {
    #[error("workspace path does not exist")]
    NotFound,
    #[error("workspace path is not a directory")]
    NotDirectory,
    #[error("effective ACL inspection unavailable without unsafe API")]
    Unavailable,
    #[error("access probe I/O error: {0}")]
    Io(std::io::ErrorKind),
}

/// Read-only effective access probe interface.
pub trait AccessProbe {
    fn effective(&self, path: &Path) -> Result<AccessEvidence, AccessError>;
}

/// Default safe probe respecting `#![forbid(unsafe_code)]`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SafeAccessProbe;

impl AccessProbe for SafeAccessProbe {
    fn effective(&self, path: &Path) -> Result<AccessEvidence, AccessError> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AccessError::NotFound);
            }
            Err(err) => return Err(AccessError::Io(err.kind())),
        };
        if !meta.is_dir() {
            return Err(AccessError::NotDirectory);
        }
        #[cfg(target_os = "windows")]
        {
            // Under `#![forbid(unsafe_code)]`, reliable Windows DACL/AccessCheck
            // evaluation (groups, deny ACEs, inheritance, Controlled Folder Access)
            // is unavailable without an audited safe wrapper. Never guess from
            // `permissions().readonly()`.
            Err(AccessError::Unavailable)
        }
        #[cfg(not(target_os = "windows"))]
        {
            // POSIX directory mode bits alone do not reflect ACLs, mount flags,
            // LSM policies, or network share permissions; verify read_dir safely
            // without any trial write, and leave write/rename/delete as unknown.
            let list = match std::fs::read_dir(path) {
                Ok(_) => Some(true),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Some(false),
                Err(_) => None,
            };
            Ok(AccessEvidence {
                list,
                read: None,
                create_file: None,
                rename_target: None,
                delete_child: None,
            })
        }
    }
}

/// Converts an [`AccessProbe`] result into a redacted [`DoctorCheck`].
pub fn check_workspace_access(path: &Path, probe: &dyn AccessProbe) -> DoctorCheck {
    match probe.effective(path) {
        Ok(ev) => {
            if ev.list == Some(false)
                || ev.read == Some(false)
                || ev.create_file == Some(false)
                || ev.rename_target == Some(false)
                || ev.delete_child == Some(false)
            {
                DoctorCheck::new_public(
                    "workspace_access",
                    CheckStatus::Fail,
                    "acl_denied",
                    "Текущему пользователю не хватает прав на выбранную папку проекта. Выберите другую папку или проверьте права вручную.",
                    None,
                )
            } else if ev.create_file.is_none()
                || ev.rename_target.is_none()
                || ev.delete_child.is_none()
            {
                DoctorCheck::new_public(
                    "workspace_access",
                    CheckStatus::Warn,
                    "acl_unknown",
                    "Часть эффективных прав на запись/переименование нельзя подтвердить без пробной записи. Файлы проекта не изменялись.",
                    None,
                )
            } else {
                DoctorCheck::new_public(
                    "workspace_access",
                    CheckStatus::Pass,
                    "acl_ok",
                    "Эффективные права доступа к папке проекта подтверждены.",
                    None,
                )
            }
        }
        Err(AccessError::Unavailable) => DoctorCheck::new_public(
            "workspace_access",
            CheckStatus::Skipped,
            "acl_unavailable",
            "Эффективная проверка Windows ACL недоступна в безопасном режиме без пробной записи. Права и файлы не изменялись.",
            None,
        ),
        Err(AccessError::NotFound) => DoctorCheck::new_public(
            "workspace_access",
            CheckStatus::Fail,
            "acl_denied",
            "Выбранная папка проекта не найдена.",
            None,
        ),
        Err(AccessError::NotDirectory) => DoctorCheck::new_public(
            "workspace_access",
            CheckStatus::Fail,
            "acl_denied",
            "Указанный путь проекта не является каталогом.",
            None,
        ),
        Err(AccessError::Io(_)) => DoctorCheck::new_public(
            "workspace_access",
            CheckStatus::Warn,
            "acl_unknown",
            "Не удалось безопасно прочитать метаданные папки проекта.",
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubProbe(Result<AccessEvidence, AccessError>);
    impl AccessProbe for StubProbe {
        fn effective(&self, _path: &Path) -> Result<AccessEvidence, AccessError> {
            self.0.clone()
        }
    }

    #[test]
    fn unavailable_probe_reports_skipped_not_pass() {
        let check = check_workspace_access(
            Path::new("/secret/user/project"),
            &StubProbe(Err(AccessError::Unavailable)),
        );
        assert_eq!(check.status, CheckStatus::Skipped);
        assert_eq!(check.code, "acl_unavailable");
        assert!(!check.message_ru.contains("/secret/user/project"));
    }

    #[test]
    fn denied_and_unknown_access_map_to_distinct_codes() {
        let denied = check_workspace_access(
            Path::new("x"),
            &StubProbe(Ok(AccessEvidence {
                list: Some(true),
                read: Some(true),
                create_file: Some(false),
                rename_target: None,
                delete_child: None,
            })),
        );
        assert_eq!(denied.status, CheckStatus::Fail);
        assert_eq!(denied.code, "acl_denied");

        let partial = check_workspace_access(
            Path::new("x"),
            &StubProbe(Ok(AccessEvidence {
                list: Some(true),
                read: Some(true),
                create_file: None,
                rename_target: None,
                delete_child: None,
            })),
        );
        assert_eq!(partial.status, CheckStatus::Warn);
        assert_eq!(partial.code, "acl_unknown");
    }
}
