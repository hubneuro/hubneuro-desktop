//! Supervised, protocol-oriented adapters for optional P2 external runtimes.

pub mod acp;
pub mod cli;
pub mod consent;
pub mod manifest;
pub mod process;
mod write_guard;

pub use acp::{
    ACP_PROTOCOL_VERSION, AcpEngine, AcpHostContext, AcpRuntimeAdapter, run_acp_turn,
    verify_handshake,
};
pub use cli::{CliRuntimeAdapter, ExternalCliEngine};
pub use consent::{ConsentStatus, ConsentStore, RuntimeConsent, VerifiedExecutable};
pub use manifest::{
    CapabilityEnforcement, ExternalCapabilities, GatewayMode, MANIFEST_SCHEMA_VERSION,
    MAX_MANIFEST_ARGS, MAX_MANIFEST_ARGS_BYTES, MAX_MANIFEST_BYTES, ManifestLoadOutcome,
    ProfileMode, RuntimeManifest, RuntimeProtocol, default_runtimes_dir, is_valid_runtime_id,
    isolated_profile_dir, load_manifest_file, load_manifests_from_dir, save_manifest_to_dir,
};
pub use process::{
    CANCEL_GRACE_MS, MAX_INFLIGHT_RPC, MAX_STDOUT_FRAME_BYTES, ProcessEnvConfig,
    STDERR_RING_CAPACITY, StderrRingBuffer, SupervisedProcess,
};

use std::path::PathBuf;

/// Typed errors returned by external runtime validation, consent, and supervision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExternalRuntimeError {
    #[error("расширенный режим выключен; внешние движки заблокированы")]
    AdvancedModeDisabled,
    #[error("некорректный манифест движка: {reason}")]
    InvalidManifest { reason: String },
    #[error("манифест превышает лимит размера ({bytes} > {max} байт)")]
    ManifestTooLarge { bytes: usize, max: usize },
    #[error("манифест движка не найден: {}", .0.display())]
    ManifestNotFound(PathBuf),
    #[error("исполняемый файл не найден: {}", .0.display())]
    ExecutableNotFound(PathBuf),
    #[error("путь не является обычным файлом: {}", .0.display())]
    ExecutableNotFile(PathBuf),
    #[error("требуется согласие для движка `{runtime_id}`: {reason}")]
    ConsentRequired {
        runtime_id: String,
        current_exe_sha256: String,
        current_manifest_sha256: String,
        reason: String,
    },
    #[error("ошибка ввода-вывода внешнего движка: {0}")]
    Io(String),
    #[error("ошибка хранилища согласий: {0}")]
    Storage(String),
    #[error("ошибка протокола внешнего движка: {0}")]
    Protocol(String),
    #[error("ответ внешнего движка превысил лимит строки ({limit} байт)")]
    FrameTooLarge { limit: usize },
    #[error("внешний движок завершился (код {code:?})")]
    ProcessExited {
        code: Option<i32>,
        stderr_tail: String,
    },
    #[error("внешний движок завершился без подтверждённого итога")]
    PrematureEof,
    #[error("операция с внешним движком отменена")]
    Cancelled,
    #[error("превышено время ожидания внешнего движка")]
    Timeout,
}

impl ExternalRuntimeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AdvancedModeDisabled => "advanced_mode_disabled",
            Self::InvalidManifest { .. } => "invalid_manifest",
            Self::ManifestTooLarge { .. } => "manifest_too_large",
            Self::ManifestNotFound(_) => "manifest_not_found",
            Self::ExecutableNotFound(_) => "executable_not_found",
            Self::ExecutableNotFile(_) => "executable_not_file",
            Self::ConsentRequired { .. } => "consent_required",
            Self::Io(_) => "io_error",
            Self::Storage(_) => "storage_error",
            Self::Protocol(_) => "protocol_error",
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::ProcessExited { .. } => "process_exited",
            Self::PrematureEof => "premature_eof",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
        }
    }

    pub fn user_message_ru(&self) -> String {
        match self {
            Self::AdvancedModeDisabled => {
                "Включите «Режим для опытных», чтобы проверять и запускать внешние движки."
                    .to_owned()
            }
            Self::InvalidManifest { reason } => {
                format!("Некорректный манифест внешнего движка: {reason}")
            }
            Self::ManifestTooLarge { bytes, max } => {
                format!("Файл манифеста слишком большой ({bytes} байт при лимите {max} байт).")
            }
            Self::ManifestNotFound(path) => {
                format!("Манифест внешнего движка не найден: {}", path.display())
            }
            Self::ExecutableNotFound(path) => {
                format!("Исполняемый файл движка не найден: {}", path.display())
            }
            Self::ExecutableNotFile(path) => {
                format!(
                    "Указанный путь не является обычным файлом: {}",
                    path.display()
                )
            }
            Self::ConsentRequired {
                runtime_id, reason, ..
            } => format!(
                "Для запуска движка «{runtime_id}» нужно подтвердить согласие: {reason}"
            ),
            Self::Io(msg) => format!("Ошибка запуска или обмена с движком: {msg}"),
            Self::Storage(msg) => format!("Не удалось обратиться к хранилищу согласий: {msg}"),
            Self::Protocol(msg) => format!("Ошибка протокола внешнего движка: {msg}"),
            Self::FrameTooLarge { limit } => {
                format!(
                    "Внешний движок прислал слишком длинное сообщение (лимит {limit} байт) и был остановлен."
                )
            }
            Self::ProcessExited { code, stderr_tail } => {
                let code_text = code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "неизвестен".to_owned());
                if stderr_tail.trim().is_empty() {
                    format!("Внешний движок неожиданно завершился (код {code_text}).")
                } else {
                    format!(
                        "Внешний движок завершился (код {code_text}): {}",
                        stderr_tail.trim()
                    )
                }
            }
            Self::PrematureEof => {
                crate::runtime::PREMATURE_EOF_MESSAGE_RU.to_owned()
            }
            Self::Cancelled => "Работа внешнего движка остановлена.".to_owned(),
            Self::Timeout => "Внешний движок не ответил вовремя и был остановлен.".to_owned(),
        }
    }
}

impl From<std::io::Error> for ExternalRuntimeError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<crate::storage::StorageError> for ExternalRuntimeError {
    fn from(err: crate::storage::StorageError) -> Self {
        Self::Storage(err.to_string())
    }
}
