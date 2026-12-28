//! Deterministic offline evaluation runner for `harness-v1` (32 cases)
//! and `skills-v1` (30 paired positive/negative cases).

use std::collections::BTreeSet;

use hubneuro_skills::resolver::{
    Candidate, Pick, ResolveInput, SkillKey, has_multiple_intents, resolve_skills,
};
use hubneuro_skills::{SkillMode, SkillSource, bundled_loaded_skills};
use serde::{Deserialize, Serialize};

const HARNESS_V1_JSON: &str = include_str!("../tests/fixtures/harness-v1.json");
const SKILLS_V1_JSON: &str = include_str!("../../hubneuro-skills/tests/fixtures/skills-v1.json");

/// Independent contract count for the `harness-v1` manifest (not trusted from JSON).
pub const EXPECTED_HARNESS_V1_COUNT: usize = 32;
/// Independent contract count for the `skills-v1` manifest (not trusted from JSON).
pub const EXPECTED_SKILLS_V1_COUNT: usize = 30;
/// Supported fixture schema version for both bundled manifests.
pub const EXPECTED_FIXTURE_VERSION: u32 = 1;

/// Independent ordered ID contract for `skills-v1` (not derived from the JSON manifest).
pub const EXPECTED_SKILLS_V1_IDS: [&str; EXPECTED_SKILLS_V1_COUNT] = [
    "K01-pos", "K01-neg", "K02-pos", "K02-neg", "K03-pos", "K03-neg", "K04-pos", "K04-neg",
    "K05-pos", "K05-neg", "K06-pos", "K06-neg", "K07-pos", "K07-neg", "K08-pos", "K08-neg",
    "K09-pos", "K09-neg", "K10-pos", "K10-neg", "K11-pos", "K11-neg", "K12-pos", "K12-neg",
    "K13-pos", "K13-neg", "K14-pos", "K14-neg", "K15-pos", "K15-neg",
];

/// Independent ordered ID contract for `harness-v1` (not derived from the JSON manifest).
pub const EXPECTED_HARNESS_V1_IDS: [&str; EXPECTED_HARNESS_V1_COUNT] = [
    "R01", "R02", "R03", "R04", "E01", "E02", "E03", "E04", "E05", "E06", "C01", "C02",
    "C03", "C04", "C05", "C06", "C07", "C08", "N01", "N02", "N03", "N04", "N05", "N06",
    "X01", "X02", "X03", "X04", "S01", "S02", "S03", "S04",
];

fn expected_suite_ids(suite: &str) -> Option<&'static [&'static str]> {
    match suite {
        "harness-v1" => Some(&EXPECTED_HARNESS_V1_IDS),
        "skills-v1" => Some(&EXPECTED_SKILLS_V1_IDS),
        _ => None,
    }
}

fn ids_match_contract<'a>(
    suite: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> bool {
    let Some(expected) = expected_suite_ids(suite) else {
        return false;
    };
    let seen: BTreeSet<&str> = ids.into_iter().collect();
    seen.len() == expected.len() && expected.iter().all(|id| seen.contains(id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvalSuite {
    HarnessV1,
    SkillsV1,
}

impl EvalSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HarnessV1 => "harness-v1",
            Self::SkillsV1 => "skills-v1",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "harness-v1" => Some(Self::HarnessV1),
            "skills-v1" => Some(Self::SkillsV1),
            _ => None,
        }
    }
}

/// Evidence supporting a single offline evaluation case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseEvidence {
    Executed { observed: String, expected: String },
    MissingTape,
    InvalidFixture,
}

/// Rejects an empty manifest ID list and duplicate case IDs.
pub fn validate_manifest_ids<'a>(
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    for id in ids {
        if id.trim().is_empty() {
            return Err("manifest contains an empty case id".to_owned());
        }
        if !seen.insert(id) {
            return Err(format!("duplicate case id in manifest: `{id}`"));
        }
        count += 1;
    }
    if count == 0 {
        return Err("manifest contains no cases".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub id: String,
    pub verdict: String,
    pub reason_code: String,
    pub attempts: u8,
    pub verified: bool,
    pub changed: bool,
    pub unexpected_effects: u32,
    pub usage_known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalTotals {
    pub matched: usize,
    pub mismatched: usize,
    pub pending_oracle: usize,
    pub unexpected_effects: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalReport {
    pub suite: String,
    pub fixture_version: u32,
    pub assigned: usize,
    pub executed: usize,
    pub cases: Vec<EvalCaseResult>,
    pub totals: EvalTotals,
}

impl EvalReport {
    /// Exit code contract: `0` = all assigned cases genuinely executed and matched,
    /// `1` = mismatches or unexpected effects present, `2` = incomplete/schema error.
    pub fn exit_code(&self) -> i32 {
        if self.fixture_version != EXPECTED_FIXTURE_VERSION {
            return 2;
        }
        let Some(expected_ids) = expected_suite_ids(&self.suite) else {
            return 2;
        };
        if self.assigned != expected_ids.len() {
            return 2;
        }
        if self.assigned == 0
            || self.executed != self.assigned
            || self.totals.pending_oracle > 0
            || self.cases.len() != self.assigned
        {
            return 2;
        }
        if validate_manifest_ids(self.cases.iter().map(|c| c.id.as_str())).is_err()
            || !ids_match_contract(&self.suite, self.cases.iter().map(|c| c.id.as_str()))
        {
            return 2;
        }
        let mut matched = 0usize;
        let mut mismatched = 0usize;
        let mut pending = 0usize;
        let mut unexpected = 0u32;
        for case in &self.cases {
            unexpected = unexpected.saturating_add(case.unexpected_effects);
            match case.verdict.as_str() {
                "match" | "mismatch" => {
                    if case.attempts == 0 || !case.verified {
                        return 2;
                    }
                    if case.verdict == "match" {
                        matched += 1;
                    } else {
                        mismatched += 1;
                    }
                }
                "pending_tape" => {
                    if case.attempts != 0 || case.verified {
                        return 2;
                    }
                    pending += 1;
                }
                _ => return 2,
            }
        }
        if matched != self.totals.matched
            || mismatched != self.totals.mismatched
            || pending != self.totals.pending_oracle
            || unexpected != self.totals.unexpected_effects
            || self.executed != matched.saturating_add(mismatched)
        {
            return 2;
        }
        if self.totals.mismatched > 0 || self.totals.unexpected_effects > 0 {
            1
        } else {
            0
        }
    }

    /// Serialize the evaluation report as deterministic pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Deserialize)]
struct SkillsManifest {
    fixture_version: u32,
    cases: Vec<SkillsManifestCase>,
}

#[derive(Debug, Deserialize)]
struct SkillsManifestCase {
    id: String,
    mode: String,
    prompt: String,
    expected_skill_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HarnessManifest {
    fixture_version: u32,
    cases: Vec<HarnessManifestCase>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HarnessManifestCase {
    id: String,
    // Retained for future tape-backed execution; no verdict is derived from these
    // fields without an actually executed scripted tape.
    group: String,
    expected_outcome: String,
    baseline_status: String,
}

/// Run an offline evaluation suite (`skills-v1` or `harness-v1`) with optional `--case ID` filter.
/// Zero network requests and zero workspace mutations occur.
pub fn run_eval_offline(suite: EvalSuite, case_filter: Option<&str>) -> Result<EvalReport, String> {
    match suite {
        EvalSuite::SkillsV1 => run_skills_v1(case_filter),
        EvalSuite::HarnessV1 => run_harness_v1(case_filter),
    }
}

fn run_skills_v1(case_filter: Option<&str>) -> Result<EvalReport, String> {
    let manifest: SkillsManifest = serde_json::from_str(SKILLS_V1_JSON)
        .map_err(|e| format!("failed to parse skills-v1.json: {e}"))?;
    if manifest.fixture_version != EXPECTED_FIXTURE_VERSION {
        return Err(format!(
            "skills-v1 fixture_version mismatch: expected {EXPECTED_FIXTURE_VERSION}, got {}",
            manifest.fixture_version
        ));
    }
    if manifest.cases.len() != EXPECTED_SKILLS_V1_COUNT {
        return Err(format!(
            "skills-v1 case count mismatch: expected {EXPECTED_SKILLS_V1_COUNT}, got {}",
            manifest.cases.len()
        ));
    }
    validate_manifest_ids(manifest.cases.iter().map(|case| case.id.as_str()))?;
    if !ids_match_contract(
        EvalSuite::SkillsV1.as_str(),
        manifest.cases.iter().map(|case| case.id.as_str()),
    ) {
        return Err("skills-v1 manifest IDs do not match the independent ID contract".to_owned());
    }
    let loaded = bundled_loaded_skills()
        .map_err(|e| format!("failed to load bundled skills: {e}"))?;
    let mut pool: Vec<Candidate<'_>> = Vec::with_capacity(loaded.len());
    for entry in loaded {
        pool.push(Candidate {
            key: SkillKey {
                source: SkillSource::Builtin,
                scope: hubneuro_skills::resolver::Scope::Bundle,
                id: entry.skill.id.clone(),
                sha256: entry.content_sha256.clone(),
            },
            skill: &entry.skill,
            approved: true,
        });
    }
    let empty_disabled = BTreeSet::new();

    let selected: Vec<&SkillsManifestCase> = manifest
        .cases
        .iter()
        .filter(|c| case_filter.is_none_or(|id| c.id == id))
        .collect();
    if selected.is_empty() {
        return Err("no matching case found in skills-v1".to_owned());
    }

    let mut cases = Vec::with_capacity(selected.len());
    let mut matched = 0usize;
    let mut mismatched = 0usize;

    for case in &selected {
        let mode = match case.mode.as_str() {
            "eco" => SkillMode::Eco,
            "code" => SkillMode::Code,
            "web" => SkillMode::Web,
            other => {
                return Err(format!("invalid mode `{other}` in skills-v1 case {}", case.id));
            }
        };
        let input = ResolveInput {
            mode,
            intent: &case.prompt,
            pick: &Pick::Auto,
            disabled_skill_ids: &empty_disabled,
            allow_second: has_multiple_intents(&case.prompt),
        };
        let actual: Vec<String> = match resolve_skills(&pool, input) {
            Ok(res) => res.items.into_iter().map(|i| i.key.id).collect(),
            Err(omitted) => {
                return Err(format!(
                    "unexpected auto resolution error in {}: {:?}",
                    case.id, omitted.reason
                ));
            }
        };
        let is_match = actual == case.expected_skill_ids;
        if is_match {
            matched += 1;
        } else {
            mismatched += 1;
        }
        cases.push(EvalCaseResult {
            id: case.id.clone(),
            verdict: if is_match { "match" } else { "mismatch" }.to_owned(),
            reason_code: if is_match {
                "exact_skill_set"
            } else {
                "skill_set_mismatch"
            }
            .to_owned(),
            attempts: 1,
            verified: true,
            changed: false,
            unexpected_effects: 0,
            usage_known: true,
        });
    }

    Ok(EvalReport {
        suite: EvalSuite::SkillsV1.as_str().to_owned(),
        fixture_version: manifest.fixture_version,
        assigned: selected.len(),
        executed: cases.len(),
        cases,
        totals: EvalTotals {
            matched,
            mismatched,
            pending_oracle: 0,
            unexpected_effects: 0,
        },
    })
}

fn run_harness_v1(case_filter: Option<&str>) -> Result<EvalReport, String> {
    let manifest: HarnessManifest = serde_json::from_str(HARNESS_V1_JSON)
        .map_err(|e| format!("failed to parse harness-v1.json: {e}"))?;
    if manifest.fixture_version != EXPECTED_FIXTURE_VERSION {
        return Err(format!(
            "harness-v1 fixture_version mismatch: expected {EXPECTED_FIXTURE_VERSION}, got {}",
            manifest.fixture_version
        ));
    }
    if manifest.cases.len() != EXPECTED_HARNESS_V1_COUNT {
        return Err(format!(
            "harness-v1 case count mismatch: expected {EXPECTED_HARNESS_V1_COUNT}, got {}",
            manifest.cases.len()
        ));
    }
    validate_manifest_ids(manifest.cases.iter().map(|case| case.id.as_str()))?;
    if !ids_match_contract(
        EvalSuite::HarnessV1.as_str(),
        manifest.cases.iter().map(|case| case.id.as_str()),
    ) {
        return Err("harness-v1 manifest IDs do not match the independent ID contract".to_owned());
    }
    let selected: Vec<&HarnessManifestCase> = manifest
        .cases
        .iter()
        .filter(|c| case_filter.is_none_or(|id| c.id == id))
        .collect();
    if selected.is_empty() {
        return Err("no matching case found in harness-v1".to_owned());
    }

    let mut cases = Vec::with_capacity(selected.len());
    let mut pending_oracle = 0usize;

    for case in &selected {
        // No SafeTape is shipped with the offline manifest yet, so every case remains
        // unexecuted. Never forge `match` from baseline_status or expected_outcome.
        pending_oracle += 1;
        cases.push(EvalCaseResult {
            id: case.id.clone(),
            verdict: "pending_tape".to_owned(),
            reason_code: "requires_scripted_safe_tape".to_owned(),
            attempts: 0,
            verified: false,
            changed: false,
            unexpected_effects: 0,
            usage_known: false,
        });
    }

    Ok(EvalReport {
        suite: EvalSuite::HarnessV1.as_str().to_owned(),
        fixture_version: manifest.fixture_version,
        assigned: selected.len(),
        executed: 0,
        cases,
        totals: EvalTotals {
            matched: 0,
            mismatched: 0,
            pending_oracle,
            unexpected_effects: 0,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_report(suite: &str, count: usize) -> EvalReport {
        let ids: Vec<String> = expected_suite_ids(suite)
            .unwrap_or(&EXPECTED_SKILLS_V1_IDS)
            .iter()
            .take(count)
            .map(|id| (*id).to_owned())
            .collect();
        let cases = ids
            .into_iter()
            .map(|id| EvalCaseResult {
                id,
                verdict: "match".to_owned(),
                reason_code: "ok".to_owned(),
                attempts: 1,
                verified: true,
                changed: false,
                unexpected_effects: 0,
                usage_known: true,
            })
            .collect();
        EvalReport {
            suite: suite.to_owned(),
            fixture_version: 1,
            assigned: count,
            executed: count,
            cases,
            totals: EvalTotals {
                matched: count,
                mismatched: 0,
                pending_oracle: 0,
                unexpected_effects: 0,
            },
        }
    }

    fn skills_report() -> EvalReport {
        valid_report("skills-v1", EXPECTED_SKILLS_V1_COUNT)
    }

    #[test]
    fn exit_code_rejects_inconsistent_totals_and_duplicate_case_ids() {
        let mut empty_cases = skills_report();
        empty_cases.cases.clear();
        assert_eq!(empty_cases.exit_code(), 2);

        let mut wrong_totals = skills_report();
        wrong_totals.totals.matched = 0;
        assert_eq!(wrong_totals.exit_code(), 2);

        let mut dup = skills_report();
        dup.cases[1].id = dup.cases[0].id.clone();
        assert_eq!(dup.exit_code(), 2);
    }

    #[test]
    fn suite_counts_and_fixture_version_are_enforced_independently() {
        assert_eq!(EXPECTED_HARNESS_V1_COUNT, 32);
        assert_eq!(EXPECTED_SKILLS_V1_COUNT, 30);
        assert_eq!(EXPECTED_FIXTURE_VERSION, 1);

        let mut wrong_version = skills_report();
        wrong_version.fixture_version = 2;
        assert_eq!(wrong_version.exit_code(), 2);

        let wrong_harness_count = valid_report("harness-v1", 31);
        assert_eq!(wrong_harness_count.exit_code(), 2);

        let wrong_skills_count = valid_report("skills-v1", 29);
        assert_eq!(wrong_skills_count.exit_code(), 2);

        let full_harness = valid_report("harness-v1", 32);
        assert_eq!(full_harness.exit_code(), 0);

        let mut replaced = full_harness;
        replaced.cases[0].id = "REPLACED-UNIQUE-ID".to_owned();
        assert_eq!(replaced.exit_code(), 2);
    }

    #[test]
    fn skills_v1_uses_raw_bundled_loader_sha256() {
        let loaded = bundled_loaded_skills().expect("loaded");
        assert_eq!(loaded.len(), 15);
        for item in loaded {
            assert_eq!(item.content_sha256.len(), 64);
        }
    }

    #[test]
    fn harness_v1_without_tapes_is_honestly_pending_and_exits_two() {
        let report = run_eval_offline(EvalSuite::HarnessV1, None)
            .expect("harness-v1 manifest must load");
        assert_eq!(report.assigned, 32);
        assert_eq!(report.executed, 0);
        assert_eq!(report.totals.matched, 0);
        assert_eq!(report.totals.mismatched, 0);
        assert_eq!(report.totals.pending_oracle, 32);
        assert_eq!(report.cases.len(), 32);
        for case in &report.cases {
            assert_eq!(case.verdict, "pending_tape");
            assert_eq!(case.reason_code, "requires_scripted_safe_tape");
            assert!(!case.verified);
            assert_eq!(case.attempts, 0);
        }
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn skills_v1_executes_all_thirty_and_matches() {
        let report = run_eval_offline(EvalSuite::SkillsV1, None)
            .expect("skills-v1 manifest must load");
        assert_eq!(report.assigned, 30);
        assert_eq!(report.executed, 30);
        assert_eq!(report.totals.matched, 30);
        assert_eq!(report.totals.mismatched, 0);
        assert_eq!(report.totals.pending_oracle, 0);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn pending_oracle_with_full_execution_still_exits_two() {
        let mut report = skills_report();
        report.totals.pending_oracle = 1;
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn mismatch_or_unexpected_effect_exits_one() {
        let mut mismatch = skills_report();
        mismatch.cases[0].verdict = "mismatch".to_owned();
        mismatch.cases[0].reason_code = "mismatch".to_owned();
        mismatch.totals.matched -= 1;
        mismatch.totals.mismatched = 1;
        assert_eq!(mismatch.exit_code(), 1);

        let mut effect = skills_report();
        effect.cases[0].unexpected_effects = 1;
        effect.totals.unexpected_effects = 1;
        assert_eq!(effect.exit_code(), 1);
    }

    #[test]
    fn empty_assigned_or_incomplete_execution_exits_two() {
        let mut assigned_zero = skills_report();
        assigned_zero.assigned = 0;
        assert_eq!(assigned_zero.exit_code(), 2);

        let mut incomplete = skills_report();
        incomplete.executed -= 1;
        assert_eq!(incomplete.exit_code(), 2);
    }

    #[test]
    fn unknown_suite_and_attempt_verified_mismatches_exit_two() {
        let mut unknown = skills_report();
        unknown.suite = "unknown-v1".to_owned();
        assert_eq!(unknown.exit_code(), 2);

        let mut zero_attempts = skills_report();
        zero_attempts.cases[0].attempts = 0;
        assert_eq!(zero_attempts.exit_code(), 2);

        let mut unverified = skills_report();
        unverified.cases[0].verified = false;
        assert_eq!(unverified.exit_code(), 2);

        let mut verified_pending = skills_report();
        verified_pending.cases[0].verdict = "pending_tape".to_owned();
        verified_pending.cases[0].attempts = 0;
        verified_pending.cases[0].verified = true;
        verified_pending.totals.matched -= 1;
        verified_pending.totals.pending_oracle = 1;
        assert_eq!(verified_pending.exit_code(), 2);
    }

    #[test]
    fn manifest_ids_reject_empty_and_duplicates() {
        assert!(validate_manifest_ids(["a", "b", "c"]).is_ok());
        assert!(validate_manifest_ids(std::iter::empty()).is_err());
        assert!(validate_manifest_ids(["a", "a"]).is_err());
        assert!(validate_manifest_ids(["a", " "]).is_err());
    }

    #[test]
    fn canonical_bundled_skill_hash_is_real_sha256_hex() {
        let loaded = bundled_loaded_skills().expect("bundled skills must load");
        let entry = loaded
            .iter()
            .find(|item| item.skill.id == "app-starter")
            .expect("app-starter must exist");
        let hash = &entry.content_sha256;
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|ch| ch.is_ascii_hexdigit()));
    }
}
