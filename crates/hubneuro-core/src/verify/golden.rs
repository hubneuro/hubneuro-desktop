//! Non-destructive `ub-mode` duplicate-artifact warnings (`_v2` / `_final`),
//! golden-diff comparators, and strictly offline `SafeTape` replay verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::security::{Digest, Rev, digest_bytes};
use crate::verify::{Evidence, Finding, Property, TargetRev};

pub const SAFE_TAPE_VERSION: u32 = 1;

/// Non-destructive warning for a newly introduced `_v2` or `_final` sibling artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactWarning {
    pub rel: PathBuf,
    pub sibling: Option<PathBuf>,
    pub rule: &'static str,
}

/// Review only newly added files for `_v2` or `_final` duplicate suffixes (case-insensitive ASCII).
///
/// Pre-existing files in `before` are never flagged, and files are never deleted or renamed.
pub fn review_new_files(before: &[TargetRev], after: &[TargetRev]) -> Vec<ArtifactWarning> {
    let before_paths: BTreeSet<&Path> = before.iter().map(|t| t.rel.as_path()).collect();
    let all_paths: BTreeSet<&Path> = before
        .iter()
        .chain(after.iter())
        .map(|t| t.rel.as_path())
        .collect();

    let mut warnings = Vec::new();
    for item in after {
        if before_paths.contains(item.rel.as_path()) {
            continue;
        }
        let Some(stem) = item.rel.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower_stem = stem.to_ascii_lowercase();
        let (matched_suffix, rule) = if lower_stem.ends_with("_v2") {
            ("_v2", "ub_mode_duplicate_v2")
        } else if lower_stem.ends_with("_final") {
            ("_final", "ub_mode_duplicate_final")
        } else {
            continue;
        };
        let base_stem = &stem[..stem.len() - matched_suffix.len()];
        if base_stem.is_empty() {
            continue;
        }
        let mut base_name = base_stem.to_owned();
        if let Some(ext) = item.rel.extension().and_then(|e| e.to_str()) {
            base_name.push('.');
            base_name.push_str(ext);
        }
        let candidate = match item.rel.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(&base_name),
            _ => PathBuf::from(&base_name),
        };
        let sibling = all_paths
            .contains(candidate.as_path())
            .then_some(candidate);
        if sibling.is_some() {
            warnings.push(ArtifactWarning {
                rel: item.rel.clone(),
                sibling,
                rule,
            });
        }
    }
    warnings
}

/// Strict comparison mode for golden-diff verification.
#[derive(Debug, Clone, PartialEq)]
pub enum Comparator {
    /// Byte-for-byte comparison preserving BOM and CRLF/LF endings.
    ExactBytes,
    /// Canonical JSON comparison (object keys sorted recursively; array order preserved).
    CanonicalJson,
    /// Finite numeric tolerance check: `abs(x - y) <= atol + rtol * max(abs(x), abs(y))`.
    Numeric { atol: f64, rtol: f64 },
}

/// Reference golden case locked before an edit executes.
#[derive(Debug, Clone, PartialEq)]
pub struct GoldenCase {
    pub id: String,
    pub inputs: Digest,
    pub expected: Digest,
    pub comparator: Comparator,
}

/// Synthetic recorded event inside an offline `SafeTape`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapeEvent {
    pub kind: String,
    pub payload_sha256: String,
}

/// Strictly offline synthetic replay tape (no live network, no real logs, no credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeTape {
    pub version: u32,
    pub fixture_id: String,
    pub input_sha256: String,
    pub events: Vec<TapeEvent>,
    pub expected_outcome: String,
}

/// Error returned when a golden comparison or offline replay fails validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    #[error("неподдерживаемая версия tape: {0}")]
    UnsupportedVersion(u32),
    #[error("fixture_id не совпадает: ожидалось `{expected}`, получено `{actual}`")]
    FixtureMismatch { expected: String, actual: String },
    #[error("контрольная сумма входа не совпадает с эталоном")]
    InputDigestMismatch,
    #[error("контрольная сумма эталона не совпадает с GoldenCase")]
    ExpectedDigestMismatch,
    #[error("в tape отсутствуют события для оффлайн-воспроизведения")]
    EmptyEvents,
    #[error("обнаружен неподдерживаемый живой эффект в оффлайн-replay: `{0}`")]
    ForbiddenLiveEffect(String),
    #[error("ошибка разбора JSON: {0}")]
    InvalidJson(String),
    #[error("ошибка числового сравнения: {0}")]
    InvalidNumber(String),
}

/// Compare `actual` bytes against `expected` bytes using `comparator`.
pub fn compare_bytes(
    comparator: &Comparator,
    expected: &[u8],
    actual: &[u8],
) -> Result<bool, ReplayError> {
    match comparator {
        Comparator::ExactBytes => Ok(expected == actual),
        Comparator::CanonicalJson => {
            let exp_val: Value = serde_json::from_slice(expected)
                .map_err(|e| ReplayError::InvalidJson(e.to_string()))?;
            let act_val: Value = serde_json::from_slice(actual)
                .map_err(|e| ReplayError::InvalidJson(e.to_string()))?;
            Ok(canonicalize_json(&exp_val) == canonicalize_json(&act_val))
        }
        Comparator::Numeric { atol, rtol } => {
            if !atol.is_finite() || !rtol.is_finite() || *atol < 0.0 || *rtol < 0.0 {
                return Err(ReplayError::InvalidNumber(
                    "atol/rtol должны быть конечными неотрицательными числами".to_owned(),
                ));
            }
            let x: f64 = std::str::from_utf8(expected)
                .map_err(|e| ReplayError::InvalidNumber(e.to_string()))?
                .trim()
                .parse()
                .map_err(|e: std::num::ParseFloatError| ReplayError::InvalidNumber(e.to_string()))?;
            let y: f64 = std::str::from_utf8(actual)
                .map_err(|e| ReplayError::InvalidNumber(e.to_string()))?
                .trim()
                .parse()
                .map_err(|e: std::num::ParseFloatError| ReplayError::InvalidNumber(e.to_string()))?;
            if !x.is_finite() || !y.is_finite() {
                return Err(ReplayError::InvalidNumber(
                    "сравниваемые числа должны быть конечными".to_owned(),
                ));
            }
            let limit = atol + rtol * x.abs().max(y.abs());
            Ok((x - y).abs() <= limit)
        }
    }
}

/// Execute strictly offline replay validation against a locked `GoldenCase` and `SafeTape`.
pub fn replay(
    case: &GoldenCase,
    tape: &SafeTape,
    expected_bytes: &[u8],
    actual_bytes: &[u8],
) -> Result<Evidence, ReplayError> {
    if tape.version != SAFE_TAPE_VERSION {
        return Err(ReplayError::UnsupportedVersion(tape.version));
    }
    if tape.fixture_id != case.id {
        return Err(ReplayError::FixtureMismatch {
            expected: case.id.clone(),
            actual: tape.fixture_id.clone(),
        });
    }
    let expected_input_hex = crate::security::digest_to_hex(&case.inputs);
    if tape.input_sha256.to_ascii_lowercase() != expected_input_hex {
        return Err(ReplayError::InputDigestMismatch);
    }
    if digest_bytes(expected_bytes) != case.expected {
        return Err(ReplayError::ExpectedDigestMismatch);
    }
    if tape.events.is_empty() {
        return Err(ReplayError::EmptyEvents);
    }
    for event in &tape.events {
        match event.kind.as_str() {
            "transport" | "policy" | "virtual_effect" | "clock" => {}
            other => return Err(ReplayError::ForbiddenLiveEffect(other.to_owned())),
        }
    }

    let matched = compare_bytes(&case.comparator, expected_bytes, actual_bytes)?;
    let rev = Rev::Present(digest_bytes(actual_bytes));
    let finding = if matched {
        Finding::Pass
    } else {
        Finding::Fail {
            signature: digest_bytes(format!("golden-mismatch:{}", case.id).as_bytes()),
            safe_diag: format!("golden-diff не совпал для фикстуры {}", case.id),
        }
    };
    Ok(Evidence {
        target: TargetRev {
            rel: PathBuf::from(format!("golden/{}", case.id)),
            expected: Rev::Present(case.expected),
            checkpoint_id: 0,
        },
        before: Some(rev),
        after: Some(rev),
        property: Some(Property::Golden(case.expected)),
        finding,
    })
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}
