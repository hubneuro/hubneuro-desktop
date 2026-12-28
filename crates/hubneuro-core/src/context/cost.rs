//! Single-owner context cost inspector, byte-span coverage verification, and
//! non-cloneable single-use pre-send plan authorization.
//!
//! Every non-empty serialized byte range `[start, end)` in the final outbound
//! body belongs to exactly one [`SourceOwnerKey`] without gaps or overlaps.
//! Catalog metadata and skipped entries remain visible for transparency without
//! inflating `total_bytes`.

use std::collections::{BTreeMap, BTreeSet};

use hubneuro_skills::{AuditState, Scope, Skip, SourceKind, Trust};

use crate::ledger::Tokens;
use crate::security::{Digest, digest_bytes};

use super::inventory::ContextInventory;

/// Logical owner bucket for one context cost line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Bucket {
    System,
    History,
    Goal,
    Builtin,
    External,
    Rules,
    Memory,
    Files,
    Tools,
    ToolResults,
    Images,
    Request,
    Framing,
}

/// Lifecycle inclusion status of one context source in a prompt build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Inclusion {
    Available,
    Skipped(Skip),
    Packed,
    Sent,
    DeliveryUnknown,
}

impl Inclusion {
    /// Returns `true` when this line's bytes belong to the serialized prompt payload.
    pub const fn counts_in_total(self) -> bool {
        matches!(self, Self::Packed | Self::Sent | Self::DeliveryUnknown)
    }
}

/// Explicit reason why a source cannot be disabled by the user for the next build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedReason {
    Policy,
    ActiveGoal,
    PendingApproval,
    PinnedMemory,
    EditTracking,
    ToolPair,
    RequestPayload,
    History,
    ImagePayload,
    Framing,
}

/// Explicit presence wrapper distinguishing measured counts, estimates, and missing data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    Exact(Tokens),
    Estimate(Tokens),
    Unknown,
}

impl Count {
    pub const fn tokens(self) -> Option<Tokens> {
        match self {
            Self::Exact(t) | Self::Estimate(t) => Some(t),
            Self::Unknown => None,
        }
    }

    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Composite owner identity preventing collisions across scopes, revisions, or
/// repeated occurrences of the same ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceOwnerKey {
    pub kind: u8,
    pub scope: String,
    pub id: String,
    pub revision: String,
    pub occurrence: u32,
}

/// Non-empty byte range `[start, end)` inside the final serialized request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodySpan {
    pub start: usize,
    pub end: usize,
    pub owner: SourceOwnerKey,
    pub bucket: Bucket,
    pub protected_reason: Option<ProtectedReason>,
}

/// Validation failure when body spans do not strictly partition `[0, body_len)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpanError {
    #[error("пустой диапазон байтов [{start}, {end})")]
    EmptyRange { start: usize, end: usize },
    #[error("обнаружен пропуск байтов: ожидалось {expected_start}, получено {actual_start}")]
    Gap {
        expected_start: usize,
        actual_start: usize,
    },
    #[error("обнаружено пересечение байтов: конец {prev_end} > начало {next_start}")]
    Overlap { prev_end: usize, next_start: usize },
    #[error("неполное покрытие тела запроса: покрыто {covered} из {body_len} байт")]
    TruncatedTail { covered: usize, body_len: usize },
    #[error("диапазон выходит за конец тела запроса: {end} > {body_len}")]
    ExceedsBody { end: usize, body_len: usize },
}

/// Validates that `spans` cover `[0, body_len)` completely without empty ranges,
/// gaps, or overlaps.
pub fn validate_body_spans(body_len: usize, spans: &[BodySpan]) -> Result<(), SpanError> {
    let mut sorted: Vec<&BodySpan> = spans.iter().collect();
    sorted.sort_by_key(|span| (span.start, span.end));
    let mut cursor = 0usize;
    for span in sorted {
        if span.start >= span.end {
            return Err(SpanError::EmptyRange {
                start: span.start,
                end: span.end,
            });
        }
        if span.end > body_len {
            return Err(SpanError::ExceedsBody {
                end: span.end,
                body_len,
            });
        }
        if span.start < cursor {
            return Err(SpanError::Overlap {
                prev_end: cursor,
                next_start: span.start,
            });
        }
        if span.start > cursor {
            return Err(SpanError::Gap {
                expected_start: cursor,
                actual_start: span.start,
            });
        }
        cursor = span.end;
    }
    if cursor != body_len {
        return Err(SpanError::TruncatedTail {
            covered: cursor,
            body_len,
        });
    }
    Ok(())
}

/// Single-owner accounting record for one context bucket or named source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostLine {
    pub kind: Bucket,
    pub source: Option<String>,
    pub owner_key: Option<SourceOwnerKey>,
    pub bytes: usize,
    pub input: Count,
    pub protected: bool,
    pub protected_reason: Option<ProtectedReason>,
    pub inclusion: Inclusion,
}

/// Immutable stamp binding a pre-send cost plan to the exact outbound request inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStamp {
    pub draft_epoch: u64,
    pub model: String,
    pub recipient: Digest,
    pub consent: Digest,
    pub schemas: Digest,
    pub body: Digest,
    pub tariff: Digest,
}

/// Displayable pre-send context breakdown bound to a [`PlanStamp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostPlan {
    pub stamp: PlanStamp,
    pub lines: Vec<CostLine>,
    pub total_bytes: usize,
    pub total_input: Count,
    pub body: Option<Vec<u8>>,
    pub spans: Vec<BodySpan>,
}

impl CostPlan {
    /// Sums bytes strictly across lines included in the outbound payload.
    pub fn sum_owned_bytes(&self) -> usize {
        self.lines
            .iter()
            .filter(|line| line.inclusion.counts_in_total())
            .fold(0usize, |acc, line| acc.saturating_add(line.bytes))
    }

    /// Aggregates included payload bytes per logical [`Bucket`].
    pub fn bytes_by_bucket(&self) -> BTreeMap<Bucket, usize> {
        let mut totals = BTreeMap::new();
        for line in &self.lines {
            if line.inclusion.counts_in_total() {
                let slot = totals.entry(line.kind).or_insert(0usize);
                *slot = slot.saturating_add(line.bytes);
            }
        }
        totals
    }

    /// Returns packed optional named sources that may be disabled for the next build.
    pub fn toggleable_sources(&self) -> Vec<&CostLine> {
        self.lines
            .iter()
            .filter(|line| can_disable_for_next_build(line))
            .collect()
    }
}

/// Single-use authorization token returned strictly by [`authorize`].
///
/// Deliberately not `Clone` so one approved plan cannot authorize a duplicate send.
#[derive(PartialEq, Eq)]
pub struct ApprovedPlan {
    stamp: PlanStamp,
    body: Option<Vec<u8>>,
    total_bytes: usize,
    total_input: Count,
    lines: Vec<CostLine>,
    spans: Vec<BodySpan>,
    consumed: bool,
}

impl std::fmt::Debug for ApprovedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedPlan")
            .field("draft_epoch", &self.stamp.draft_epoch)
            .field("model", &self.stamp.model)
            .field("total_bytes", &self.total_bytes)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("spans_len", &self.spans.len())
            .field("consumed", &self.consumed)
            .finish()
    }
}

impl ApprovedPlan {
    pub fn stamp(&self) -> &PlanStamp {
        &self.stamp
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn total_input(&self) -> Count {
        self.total_input
    }

    pub fn lines(&self) -> &[CostLine] {
        &self.lines
    }

    pub fn spans(&self) -> &[BodySpan] {
        &self.spans
    }

    /// Consumes this authorization token and returns its bound body once.
    pub fn into_body(self) -> Option<Vec<u8>> {
        self.body
    }

    /// Consumes this authorization token in-place; a second call returns `Err`.
    pub fn consume(&mut self) -> Result<Option<Vec<u8>>, PlanError> {
        if self.consumed {
            return Err(PlanError::AlreadyConsumed);
        }
        self.consumed = true;
        Ok(self.body.take())
    }
}

/// Mismatch preventing a stale or invalid [`CostPlan`] from authorizing a send.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("черновик изменился (эпоха {expected} != {actual}) — пересчитайте оценку")]
    DraftEpochChanged { expected: u64, actual: u64 },
    #[error("выбранная модель изменилась — пересчитайте оценку")]
    ModelChanged,
    #[error("получатель запроса изменился — пересчитайте оценку")]
    RecipientChanged,
    #[error("набор разрешений на внешние источники изменился — пересчитайте оценку")]
    ConsentChanged,
    #[error("набор инструментов изменился — пересчитайте оценку")]
    SchemasChanged,
    #[error("содержимое запроса изменилось — пересчитайте оценку")]
    BodyChanged,
    #[error("тариф изменился — пересчитайте оценку")]
    TariffChanged,
    #[error("хеш сериализованного тела не совпадает со штампом плана")]
    BodyDigestMismatch,
    #[error("разметка байтов тела запроса некорректна: {0}")]
    InvalidSpans(#[from] SpanError),
    #[error("разрешение на отправку уже использовано")]
    AlreadyConsumed,
}

/// Inputs for building a single-owner [`CostPlan`] before sending a turn.
#[derive(Debug, Clone)]
pub struct InspectInput<'a> {
    pub inventory: &'a ContextInventory,
    pub system_bytes: usize,
    pub history_bytes: usize,
    pub tool_schemas_bytes: usize,
    pub tool_results_bytes: usize,
    pub images_bytes: usize,
    pub request_bytes: usize,
    pub framing_bytes: usize,
    pub exact_input_tokens: Option<Tokens>,
    pub stamp: PlanStamp,
    pub final_body: Option<Vec<u8>>,
    pub body_spans: Vec<BodySpan>,
}

/// Returns `true` strictly for actually packed (`Inclusion::Packed`), non-protected
/// named optional sources.
///
/// Catalog-only, skipped, already-sent, policy, goal, approval, pinned memory,
/// edit tracking, history, tool schemas/pairs, request, images, and framing
/// entries always return `false`.
pub fn can_disable_for_next_build(line: &CostLine) -> bool {
    line.inclusion == Inclusion::Packed
        && !line.protected
        && line.protected_reason.is_none()
        && line.source.is_some()
        && matches!(
            line.kind,
            Bucket::Builtin | Bucket::External | Bucket::Rules | Bucket::Memory | Bucket::Files
        )
}

/// Builds a deterministic, single-owner [`CostPlan`] from a [`ContextInventory`]
/// and serialized bucket byte sizes.
///
/// Owners are keyed by `(kind, scope, id, revision, occurrence)` so identical
/// IDs across different scopes or revisions never collide. When `final_body` is
/// supplied, `body_spans` are validated to strictly partition `[0, body.len())`.
pub fn inspect(input: &InspectInput<'_>) -> Result<CostPlan, PlanError> {
    if let Some(body) = input.final_body.as_ref() {
        if digest_bytes(body) != input.stamp.body {
            return Err(PlanError::BodyDigestMismatch);
        }
        validate_body_spans(body.len(), &input.body_spans)?;
    }

    let mut lines = Vec::new();
    let mut owned_base_keys: BTreeSet<(u8, String, String, String)> = BTreeSet::new();
    let mut occurrences: BTreeMap<(u8, String, String, String), u32> = BTreeMap::new();

    // Index catalog sizes by (kind, scope, id) without collapsing distinct scopes.
    let mut catalog_bytes: BTreeMap<(u8, String, String), usize> = BTreeMap::new();
    for item in &input.inventory.items {
        let key = (
            source_kind_tag(item.kind),
            scope_label(&item.scope),
            item.id.clone(),
        );
        catalog_bytes
            .entry(key)
            .and_modify(|size| *size = (*size).max(item.bytes))
            .or_insert(item.bytes);
    }

    // Core fixed/protected buckets.
    lines.push(CostLine {
        kind: Bucket::System,
        source: None,
        owner_key: None,
        bytes: input.system_bytes,
        input: estimate_count(input.system_bytes),
        protected: true,
        protected_reason: Some(ProtectedReason::Policy),
        inclusion: Inclusion::Packed,
    });
    if input.history_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::History,
            source: None,
            owner_key: None,
            bytes: input.history_bytes,
            input: estimate_count(input.history_bytes),
            protected: true,
            protected_reason: Some(ProtectedReason::History),
            inclusion: Inclusion::Packed,
        });
    }

    // 1. Packed builtin skill payloads.
    for payload in &input.inventory.builtin_payloads {
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            payload.kind,
            &payload.scope,
            &payload.id,
            &payload.sha256,
        );
        let bytes = payload.content.len();
        lines.push(CostLine {
            kind: bucket_for_source_kind(payload.kind),
            source: Some(payload.id.clone()),
            owner_key: Some(owner),
            bytes,
            input: estimate_count(bytes),
            protected: false,
            protected_reason: None,
            inclusion: Inclusion::Packed,
        });
    }

    // 2. Approved external payloads (rules, AGENTS/DESIGN, memory, skills, task, slices).
    for payload in &input.inventory.approved_payloads {
        let kind = bucket_for_source_kind(payload.kind);
        let protected_reason = match kind {
            Bucket::Goal => Some(ProtectedReason::ActiveGoal),
            Bucket::ToolResults => Some(ProtectedReason::ToolPair),
            _ => None,
        };
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            payload.kind,
            &payload.scope,
            &payload.id,
            &payload.sha256,
        );
        let bytes = payload.content.len();
        lines.push(CostLine {
            kind,
            source: Some(payload.id.clone()),
            owner_key: Some(owner),
            bytes,
            input: estimate_count(bytes),
            protected: protected_reason.is_some(),
            protected_reason,
            inclusion: Inclusion::Packed,
        });
    }

    // Protect active task goal even when not mirrored into approved_payloads.
    if let Some(task) = input.inventory.task.as_ref()
        && !has_goal_line(&lines)
    {
        let mut bytes = task
            .goal
            .len()
            .saturating_add(task.phase.as_str().len())
            .saturating_add(task.status.as_str().len());
        for file in &task.changed_files {
            bytes = bytes.saturating_add(file.len());
        }
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            SourceKind::Task,
            &Scope::Bundle,
            "task_state",
            "",
        );
        lines.push(CostLine {
            kind: Bucket::Goal,
            source: Some("task_state".to_owned()),
            owner_key: Some(owner),
            bytes,
            input: estimate_count(bytes),
            protected: true,
            protected_reason: Some(ProtectedReason::ActiveGoal),
            inclusion: Inclusion::Packed,
        });
    }

    // 3. Any applied skills not already owned under the exact (kind, scope, id, sha).
    for applied in &input.inventory.skills.items {
        let kind = match applied.key.source {
            hubneuro_skills::SkillSource::Builtin => SourceKind::Builtin,
            hubneuro_skills::SkillSource::User => SourceKind::UserSkill,
            hubneuro_skills::SkillSource::Project => SourceKind::ProjectSkill,
        };
        let base = (
            source_kind_tag(kind),
            scope_label(&applied.key.scope),
            applied.key.id.clone(),
            applied.key.sha256.clone(),
        );
        if owned_base_keys.contains(&base) {
            continue;
        }
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            kind,
            &applied.key.scope,
            &applied.key.id,
            &applied.key.sha256,
        );
        let cat_key = (base.0, base.1.clone(), base.2.clone());
        let bytes = catalog_bytes
            .get(&cat_key)
            .copied()
            .unwrap_or(applied.chars);
        lines.push(CostLine {
            kind: bucket_for_source_kind(kind),
            source: Some(applied.key.id.clone()),
            owner_key: Some(owner),
            bytes,
            input: estimate_count(bytes),
            protected: false,
            protected_reason: None,
            inclusion: Inclusion::Packed,
        });
    }

    // 4. Skipped skills (never counted in total_bytes).
    for omitted in &input.inventory.skills.skipped {
        let already_owned = owned_base_keys
            .iter()
            .any(|(kind, _, id, _)| {
                matches!(*kind, 3 | 4 | 9) && id == &omitted.id
            });
        if already_owned {
            continue;
        }
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            SourceKind::ProjectSkill,
            &Scope::Bundle,
            &omitted.id,
            "",
        );
        let bytes = input
            .inventory
            .items
            .iter()
            .find(|item| item.id == omitted.id)
            .map(|item| item.bytes)
            .unwrap_or(0);
        lines.push(CostLine {
            kind: Bucket::External,
            source: Some(omitted.id.clone()),
            owner_key: Some(owner),
            bytes,
            input: estimate_count(bytes),
            protected: false,
            protected_reason: None,
            inclusion: Inclusion::Skipped(omitted.reason),
        });
    }

    // 5. Remaining catalog entries (informational only; excluded from total_bytes).
    for item in &input.inventory.items {
        let rev_hex = crate::security::digest_to_hex(&item.sha256);
        let base = (
            source_kind_tag(item.kind),
            scope_label(&item.scope),
            item.id.clone(),
            rev_hex.clone(),
        );
        if owned_base_keys.contains(&base) {
            continue;
        }
        let owner = alloc_owner_key(
            &mut owned_base_keys,
            &mut occurrences,
            item.kind,
            &item.scope,
            &item.id,
            &rev_hex,
        );
        let inclusion = if item.state == AuditState::Rejected
            || item.trust == Trust::Rejected
            || item.state == AuditState::NeedsReview
            || item.trust == Trust::Quarantined
        {
            Inclusion::Skipped(Skip::Unapproved)
        } else {
            Inclusion::Available
        };
        let protected_reason = item.protected.then_some(match item.kind {
            SourceKind::Memory => ProtectedReason::PinnedMemory,
            SourceKind::Task => ProtectedReason::ActiveGoal,
            SourceKind::ToolResult => ProtectedReason::ToolPair,
            _ => ProtectedReason::Policy,
        });
        lines.push(CostLine {
            kind: bucket_for_source_kind(item.kind),
            source: Some(item.id.clone()),
            owner_key: Some(owner),
            bytes: item.bytes,
            input: estimate_count(item.bytes),
            protected: item.protected,
            protected_reason,
            inclusion,
        });
    }

    if input.tool_schemas_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::Tools,
            source: None,
            owner_key: None,
            bytes: input.tool_schemas_bytes,
            input: estimate_count(input.tool_schemas_bytes),
            protected: true,
            protected_reason: Some(ProtectedReason::ToolPair),
            inclusion: Inclusion::Packed,
        });
    }
    if input.tool_results_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::ToolResults,
            source: None,
            owner_key: None,
            bytes: input.tool_results_bytes,
            input: estimate_count(input.tool_results_bytes),
            protected: true,
            protected_reason: Some(ProtectedReason::ToolPair),
            inclusion: Inclusion::Packed,
        });
    }
    if input.images_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::Images,
            source: None,
            owner_key: None,
            bytes: input.images_bytes,
            input: Count::Unknown,
            protected: true,
            protected_reason: Some(ProtectedReason::ImagePayload),
            inclusion: Inclusion::Packed,
        });
    }

    lines.push(CostLine {
        kind: Bucket::Request,
        source: None,
        owner_key: None,
        bytes: input.request_bytes,
        input: estimate_count(input.request_bytes),
        protected: true,
        protected_reason: Some(ProtectedReason::RequestPayload),
        inclusion: Inclusion::Packed,
    });

    if input.framing_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::Framing,
            source: None,
            owner_key: None,
            bytes: input.framing_bytes,
            input: estimate_count(input.framing_bytes),
            protected: true,
            protected_reason: Some(ProtectedReason::Framing),
            inclusion: Inclusion::Packed,
        });
    }

    let total_bytes = match input.final_body.as_ref() {
        Some(body) => body.len(),
        None => lines
            .iter()
            .filter(|line| line.inclusion.counts_in_total())
            .fold(0usize, |acc, line| acc.saturating_add(line.bytes)),
    };
    let total_input = match input.exact_input_tokens {
        Some(tokens) => Count::Exact(tokens),
        None if input.images_bytes > 0 => Count::Unknown,
        None => estimate_count(total_bytes),
    };

    Ok(CostPlan {
        stamp: input.stamp.clone(),
        lines,
        total_bytes,
        total_input,
        body: input.final_body.clone(),
        spans: input.body_spans.clone(),
    })
}

/// Authorizes `plan` strictly when all 7 fields of `current` match `plan.stamp`
/// and any attached final body passes digest + span partition verification.
///
/// The returned [`ApprovedPlan`] is non-`Clone` and can only be consumed once.
pub fn authorize(plan: CostPlan, current: &PlanStamp) -> Result<ApprovedPlan, PlanError> {
    if plan.stamp.draft_epoch != current.draft_epoch {
        return Err(PlanError::DraftEpochChanged {
            expected: plan.stamp.draft_epoch,
            actual: current.draft_epoch,
        });
    }
    if plan.stamp.model != current.model {
        return Err(PlanError::ModelChanged);
    }
    if plan.stamp.recipient != current.recipient {
        return Err(PlanError::RecipientChanged);
    }
    if plan.stamp.consent != current.consent {
        return Err(PlanError::ConsentChanged);
    }
    if plan.stamp.schemas != current.schemas {
        return Err(PlanError::SchemasChanged);
    }
    if plan.stamp.body != current.body {
        return Err(PlanError::BodyChanged);
    }
    if plan.stamp.tariff != current.tariff {
        return Err(PlanError::TariffChanged);
    }
    if let Some(body) = plan.body.as_ref() {
        if digest_bytes(body) != current.body {
            return Err(PlanError::BodyDigestMismatch);
        }
        validate_body_spans(body.len(), &plan.spans)?;
    }
    Ok(ApprovedPlan {
        stamp: plan.stamp,
        body: plan.body,
        total_bytes: plan.total_bytes,
        total_input: plan.total_input,
        lines: plan.lines,
        spans: plan.spans,
        consumed: false,
    })
}

fn alloc_owner_key(
    owned_base_keys: &mut BTreeSet<(u8, String, String, String)>,
    occurrences: &mut BTreeMap<(u8, String, String, String), u32>,
    kind: SourceKind,
    scope: &Scope,
    id: &str,
    rev: &str,
) -> SourceOwnerKey {
    let base = (
        source_kind_tag(kind),
        scope_label(scope),
        id.to_owned(),
        rev.to_owned(),
    );
    let occ = occurrences
        .entry(base.clone())
        .and_modify(|n| *n = n.saturating_add(1))
        .or_insert(0);
    let occ_val = *occ;
    owned_base_keys.insert(base.clone());
    SourceOwnerKey {
        kind: base.0,
        scope: base.1,
        id: base.2,
        revision: base.3,
        occurrence: occ_val,
    }
}

fn has_goal_line(lines: &[CostLine]) -> bool {
    lines
        .iter()
        .any(|line| line.kind == Bucket::Goal && line.inclusion.counts_in_total())
}

fn estimate_count(bytes: usize) -> Count {
    let raw = u64::try_from(bytes).unwrap_or(u64::MAX).div_ceil(4);
    Count::Estimate(Tokens(raw))
}

pub fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::Bundle => "bundle".to_owned(),
        Scope::User => "user".to_owned(),
        Scope::Folder(id) => format!("folder:{id}"),
    }
}

fn bucket_for_source_kind(kind: SourceKind) -> Bucket {
    match kind {
        SourceKind::Rules | SourceKind::Agents | SourceKind::Design => Bucket::Rules,
        SourceKind::UserSkill | SourceKind::ProjectSkill => Bucket::External,
        SourceKind::Memory => Bucket::Memory,
        SourceKind::FileSlice => Bucket::Files,
        SourceKind::ToolResult => Bucket::ToolResults,
        SourceKind::Task => Bucket::Goal,
        SourceKind::Builtin => Bucket::Builtin,
    }
}

fn source_kind_tag(kind: SourceKind) -> u8 {
    match kind {
        SourceKind::Rules => 0,
        SourceKind::Agents => 1,
        SourceKind::Design => 2,
        SourceKind::UserSkill => 3,
        SourceKind::ProjectSkill => 4,
        SourceKind::Memory => 5,
        SourceKind::FileSlice => 6,
        SourceKind::ToolResult => 7,
        SourceKind::Task => 8,
        SourceKind::Builtin => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::inventory::{ApprovedSourcePayload, InventoryItem};
    use crate::context::segment::Pressure;
    use crate::security::digest_to_hex;
    use hubneuro_skills::{Applied, Omitted, Resolution, SkillKey, SkillSource, Why};

    fn sample_stamp(body_bytes: &[u8]) -> PlanStamp {
        PlanStamp {
            draft_epoch: 1,
            model: "deepseek-chat".to_owned(),
            recipient: digest_bytes(b"https://example.invalid/v1"),
            consent: digest_bytes(b"consent-v1"),
            schemas: digest_bytes(b"schemas-v1"),
            body: digest_bytes(body_bytes),
            tariff: digest_bytes(b"tariff-v1"),
        }
    }

    fn empty_inventory() -> ContextInventory {
        ContextInventory {
            items: Vec::new(),
            task: None,
            segment: 1,
            consent_generation: 1,
            prefix_sha256: digest_bytes(b"prefix"),
            consent_digest: digest_bytes(b"consent"),
            total_external_bytes: 0,
            approved_count: 0,
            quarantined_count: 0,
            rejected_count: 0,
            pressure: Pressure::Normal,
            skills: Resolution::default(),
            builtin_payloads: Vec::new(),
            approved_payloads: Vec::new(),
            host_parts: Vec::new(),
            slices: Vec::new(),
        }
    }

    #[test]
    fn distinct_scopes_and_revisions_are_tracked_separately_without_double_counting() {
        let mut inv = empty_inventory();
        let body_a = "a".repeat(200);
        let body_b = "b".repeat(300);
        let sha_a = digest_to_hex(&digest_bytes(body_a.as_bytes()));
        let sha_b = digest_to_hex(&digest_bytes(body_b.as_bytes()));

        inv.approved_payloads.push(ApprovedSourcePayload {
            kind: SourceKind::ProjectSkill,
            scope: Scope::Folder("folder-1".to_owned()),
            id: "shared-id".to_owned(),
            sha256: sha_a.clone(),
            content: body_a.clone(),
        });
        inv.approved_payloads.push(ApprovedSourcePayload {
            kind: SourceKind::UserSkill,
            scope: Scope::User,
            id: "shared-id".to_owned(),
            sha256: sha_b.clone(),
            content: body_b.clone(),
        });
        // Matching catalog entry & applied skill for folder-1 must NOT double-count.
        inv.skills.items.push(Applied {
            key: SkillKey {
                source: SkillSource::Project,
                scope: Scope::Folder("folder-1".to_owned()),
                id: "shared-id".to_owned(),
                sha256: sha_a.clone(),
            },
            why: Why::Forced,
            chars: body_a.len(),
        });
        inv.items.push(InventoryItem {
            kind: SourceKind::ProjectSkill,
            scope: Scope::Folder("folder-1".to_owned()),
            id: "shared-id".to_owned(),
            consent_source: None,
            sha256: digest_bytes(body_a.as_bytes()),
            trust: Trust::ApprovedData,
            state: AuditState::Approved,
            bytes: body_a.len(),
            tokens: 50,
            protected: false,
            findings: Vec::new(),
        });
        // Available (not packed) optional entry MUST NOT be toggleable or counted.
        inv.items.push(InventoryItem {
            kind: SourceKind::ProjectSkill,
            scope: Scope::Folder("folder-1".to_owned()),
            id: "unused-opt".to_owned(),
            consent_source: None,
            sha256: digest_bytes(b"unused"),
            trust: Trust::ApprovedData,
            state: AuditState::Approved,
            bytes: 900,
            tokens: 225,
            protected: false,
            findings: Vec::new(),
        });
        // Pinned protected memory cannot be disabled.
        inv.items.push(InventoryItem {
            kind: SourceKind::Memory,
            scope: Scope::Folder("folder-1".to_owned()),
            id: "mem-pinned".to_owned(),
            consent_source: None,
            sha256: digest_bytes(b"pin"),
            trust: Trust::ApprovedData,
            state: AuditState::Approved,
            bytes: 40,
            tokens: 10,
            protected: true,
            findings: Vec::new(),
        });
        inv.skills.skipped.push(Omitted {
            id: "too-big".to_owned(),
            reason: Skip::TooLarge,
        });

        let plan = inspect(&InspectInput {
            inventory: &inv,
            system_bytes: 100,
            history_bytes: 0,
            tool_schemas_bytes: 0,
            tool_results_bytes: 0,
            images_bytes: 0,
            request_bytes: 20,
            framing_bytes: 0,
            exact_input_tokens: None,
            stamp: sample_stamp(b"stub"),
            final_body: None,
            body_spans: Vec::new(),
        })
        .expect("inspect");

        let shared_lines: Vec<_> = plan
            .lines
            .iter()
            .filter(|l| l.source.as_deref() == Some("shared-id"))
            .collect();
        assert_eq!(shared_lines.len(), 2);
        assert_eq!(plan.total_bytes, 100 + 200 + 300 + 20);
        assert_eq!(plan.total_bytes, plan.sum_owned_bytes());

        // Only packed, unprotected named optional sources are toggleable.
        let toggleable: Vec<_> = plan
            .toggleable_sources()
            .into_iter()
            .filter_map(|l| l.source.as_deref())
            .collect();
        assert_eq!(toggleable, vec!["shared-id", "shared-id"]);

        let pinned = plan
            .lines
            .iter()
            .find(|l| l.source.as_deref() == Some("mem-pinned"))
            .expect("pinned line");
        assert_eq!(pinned.protected_reason, Some(ProtectedReason::PinnedMemory));
        assert!(!can_disable_for_next_build(pinned));
    }

    #[test]
    fn body_spans_validate_exact_partition_and_approved_plan_is_single_use() {
        let body = br#"{"sys":"ok","msg":"hi"}"#.to_vec();
        let owner_a = SourceOwnerKey {
            kind: 0,
            scope: "bundle".to_owned(),
            id: "sys".to_owned(),
            revision: "r1".to_owned(),
            occurrence: 0,
        };
        let owner_b = SourceOwnerKey {
            kind: 6,
            scope: "bundle".to_owned(),
            id: "msg".to_owned(),
            revision: "r1".to_owned(),
            occurrence: 0,
        };
        let valid_spans = vec![
            BodySpan {
                start: 0,
                end: 12,
                owner: owner_a.clone(),
                bucket: Bucket::System,
                protected_reason: Some(ProtectedReason::Policy),
            },
            BodySpan {
                start: 12,
                end: body.len(),
                owner: owner_b.clone(),
                bucket: Bucket::Request,
                protected_reason: Some(ProtectedReason::RequestPayload),
            },
        ];
        assert!(validate_body_spans(body.len(), &valid_spans).is_ok());

        // Gap rejected.
        let mut gap = valid_spans.clone();
        gap[1].start = 13;
        assert!(matches!(
            validate_body_spans(body.len(), &gap),
            Err(SpanError::Gap { .. })
        ));

        // Overlap rejected.
        let mut overlap = valid_spans.clone();
        overlap[1].start = 11;
        assert!(matches!(
            validate_body_spans(body.len(), &overlap),
            Err(SpanError::Overlap { .. })
        ));

        // Empty range rejected.
        let empty = vec![BodySpan {
            start: 0,
            end: 0,
            owner: owner_a,
            bucket: Bucket::System,
            protected_reason: None,
        }];
        assert!(matches!(
            validate_body_spans(body.len(), &empty),
            Err(SpanError::EmptyRange { .. })
        ));

        let inv = empty_inventory();
        let stamp = sample_stamp(&body);
        let plan = inspect(&InspectInput {
            inventory: &inv,
            system_bytes: 12,
            history_bytes: 0,
            tool_schemas_bytes: 0,
            tool_results_bytes: 0,
            images_bytes: 0,
            request_bytes: body.len() - 12,
            framing_bytes: 0,
            exact_input_tokens: None,
            stamp: stamp.clone(),
            final_body: Some(body.clone()),
            body_spans: valid_spans,
        })
        .expect("inspect body");

        let mut approved = authorize(plan, &stamp).expect("authorize");
        assert_eq!(approved.consume().expect("first consume"), Some(body));
        assert_eq!(approved.consume(), Err(PlanError::AlreadyConsumed));
    }
}
