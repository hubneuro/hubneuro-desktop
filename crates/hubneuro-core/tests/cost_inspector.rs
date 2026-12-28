use hubneuro_core::context::cost::{
    BodySpan, Bucket, CostLine, Count, Inclusion, InspectInput, PlanError, PlanStamp,
    ProtectedReason, SourceOwnerKey, SpanError, authorize, can_disable_for_next_build, inspect,
    validate_body_spans,
};
use hubneuro_core::context::{ApprovedSourcePayload, ContextInventory, InventoryItem, Pressure};
use hubneuro_core::ledger::{ChargeId, MicroCredits, MicroUsd, Tokens};
use hubneuro_core::quota::{
    DecimalRate, RawPricing, RateFault, parse_decimal_rate, parse_server_quota_json,
    parse_site_config_json, raw_pricing_to_usd_card,
};
use hubneuro_core::security::{digest_bytes, digest_to_hex};
use serde_json::value::RawValue;
use hubneuro_core::usage_view::{
    CacheShare, PriceError, PriceView, ROLLING_FIVE_HOUR_SECS, RateCard, Rates, SpendSample,
    SpendUnit, UsageFrame, WindowKind, WindowState, cache_share, estimate, pace,
};
use hubneuro_skills::{
    Applied, AuditState, Omitted, Resolution, Scope, SkillKey, SkillSource, Skip, SourceKind,
    Trust, Why,
};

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

fn stamp(body: &[u8]) -> PlanStamp {
    PlanStamp {
        draft_epoch: 10,
        model: "model-alpha".to_owned(),
        recipient: digest_bytes(b"https://example.invalid/v1"),
        consent: digest_bytes(b"consent-v2"),
        schemas: digest_bytes(b"schemas-v1"),
        body: digest_bytes(body),
        tariff: digest_bytes(b"tariff-v1"),
    }
}

fn cid(seq: u64) -> ChargeId {
    ChargeId::new(7, seq, 0)
}

#[test]
fn d1_validate_body_spans_enforces_exact_partition_without_gaps_or_overlaps() {
    let body = br#"{"system":"ok","user":"hi"}"#;
    let owner_sys = SourceOwnerKey {
        kind: 0,
        scope: "bundle".to_owned(),
        id: "sys".to_owned(),
        revision: "r1".to_owned(),
        occurrence: 0,
    };
    let owner_usr = SourceOwnerKey {
        kind: 6,
        scope: "bundle".to_owned(),
        id: "usr".to_owned(),
        revision: "r1".to_owned(),
        occurrence: 0,
    };

    let valid = vec![
        BodySpan {
            start: 0,
            end: 15,
            owner: owner_sys.clone(),
            bucket: Bucket::System,
            protected_reason: Some(ProtectedReason::Policy),
        },
        BodySpan {
            start: 15,
            end: body.len(),
            owner: owner_usr.clone(),
            bucket: Bucket::Request,
            protected_reason: Some(ProtectedReason::RequestPayload),
        },
    ];
    assert!(validate_body_spans(body.len(), &valid).is_ok());

    let mut gap = valid.clone();
    gap[1].start = 16;
    assert_eq!(
        validate_body_spans(body.len(), &gap),
        Err(SpanError::Gap {
            expected_start: 15,
            actual_start: 16
        })
    );

    let mut overlap = valid.clone();
    overlap[1].start = 14;
    assert_eq!(
        validate_body_spans(body.len(), &overlap),
        Err(SpanError::Overlap {
            prev_end: 15,
            next_start: 14
        })
    );

    let mut short = valid.clone();
    short[1].end = body.len() - 1;
    assert_eq!(
        validate_body_spans(body.len(), &short),
        Err(SpanError::TruncatedTail {
            covered: body.len() - 1,
            body_len: body.len()
        })
    );

    let mut over = valid;
    over[1].end = body.len() + 1;
    assert_eq!(
        validate_body_spans(body.len(), &over),
        Err(SpanError::ExceedsBody {
            end: body.len() + 1,
            body_len: body.len()
        })
    );

    let empty = vec![BodySpan {
        start: 0,
        end: 0,
        owner: owner_sys,
        bucket: Bucket::System,
        protected_reason: None,
    }];
    assert_eq!(
        validate_body_spans(body.len(), &empty),
        Err(SpanError::EmptyRange { start: 0, end: 0 })
    );
}

#[test]
fn d1_owner_key_distinguishes_dimensions_and_authorize_is_single_use() {
    let mut inv = empty_inventory();
    let p_a = "alpha".repeat(20);
    let p_b = "beta_".repeat(20);
    let sha_a = digest_to_hex(&digest_bytes(p_a.as_bytes()));
    let sha_b = digest_to_hex(&digest_bytes(p_b.as_bytes()));

    // Same ID in different scope and kind/revision must stay distinct.
    inv.approved_payloads.push(ApprovedSourcePayload {
        kind: SourceKind::ProjectSkill,
        scope: Scope::Folder("folder-a".to_owned()),
        id: "notes".to_owned(),
        sha256: sha_a.clone(),
        content: p_a.clone(),
    });
    inv.approved_payloads.push(ApprovedSourcePayload {
        kind: SourceKind::UserSkill,
        scope: Scope::User,
        id: "notes".to_owned(),
        sha256: sha_b.clone(),
        content: p_b.clone(),
    });
    // Second occurrence of exact same source is counted independently.
    inv.approved_payloads.push(ApprovedSourcePayload {
        kind: SourceKind::ProjectSkill,
        scope: Scope::Folder("folder-a".to_owned()),
        id: "notes".to_owned(),
        sha256: sha_a.clone(),
        content: p_a.clone(),
    });
    // Catalog row & Applied row matching folder-a/notes must NOT double-count.
    inv.skills.items.push(Applied {
        key: SkillKey {
            source: SkillSource::Project,
            scope: Scope::Folder("folder-a".to_owned()),
            id: "notes".to_owned(),
            sha256: sha_a.clone(),
        },
        why: Why::Forced,
        chars: p_a.len(),
    });
    inv.items.push(InventoryItem {
        kind: SourceKind::ProjectSkill,
        scope: Scope::Folder("folder-a".to_owned()),
        id: "notes".to_owned(),
        consent_source: None,
        sha256: digest_bytes(p_a.as_bytes()),
        trust: Trust::ApprovedData,
        state: AuditState::Approved,
        bytes: p_a.len(),
        tokens: 25,
        protected: false,
        findings: Vec::new(),
    });

    let body = br#"{"ok":true}"#.to_vec();
    let owner = SourceOwnerKey {
        kind: 0,
        scope: "bundle".to_owned(),
        id: "body".to_owned(),
        revision: "v1".to_owned(),
        occurrence: 0,
    };
    let spans = vec![BodySpan {
        start: 0,
        end: body.len(),
        owner,
        bucket: Bucket::Request,
        protected_reason: Some(ProtectedReason::RequestPayload),
    }];
    let current = stamp(&body);

    let plan = inspect(&InspectInput {
        inventory: &inv,
        system_bytes: 10,
        history_bytes: 0,
        tool_schemas_bytes: 0,
        tool_results_bytes: 0,
        images_bytes: 0,
        request_bytes: body.len(),
        framing_bytes: 0,
        exact_input_tokens: None,
        stamp: current.clone(),
        final_body: Some(body.clone()),
        body_spans: spans,
    })
    .expect("inspect");

    let note_keys: Vec<_> = plan
        .lines
        .iter()
        .filter(|l| l.source.as_deref() == Some("notes"))
        .filter_map(|l| l.owner_key.clone())
        .collect();
    assert_eq!(note_keys.len(), 3);
    assert_eq!(note_keys[0].occurrence, 0);
    assert_eq!(note_keys[1].occurrence, 0);
    assert_eq!(note_keys[2].occurrence, 1);
    assert_ne!(note_keys[0].scope, note_keys[1].scope);
    assert_ne!(note_keys[0].revision, note_keys[1].revision);

    // Every stale PlanStamp field is rejected.
    let mut bad_epoch = current.clone();
    bad_epoch.draft_epoch += 1;
    assert!(matches!(
        authorize(plan.clone(), &bad_epoch),
        Err(PlanError::DraftEpochChanged { .. })
    ));

    let mut bad_model = current.clone();
    bad_model.model = "other".to_owned();
    assert_eq!(authorize(plan.clone(), &bad_model), Err(PlanError::ModelChanged));

    let mut bad_recipient = current.clone();
    bad_recipient.recipient = digest_bytes(b"other-origin");
    assert_eq!(
        authorize(plan.clone(), &bad_recipient),
        Err(PlanError::RecipientChanged)
    );

    let mut bad_consent = current.clone();
    bad_consent.consent = digest_bytes(b"other-consent");
    assert_eq!(
        authorize(plan.clone(), &bad_consent),
        Err(PlanError::ConsentChanged)
    );

    let mut bad_schemas = current.clone();
    bad_schemas.schemas = digest_bytes(b"other-schemas");
    assert_eq!(
        authorize(plan.clone(), &bad_schemas),
        Err(PlanError::SchemasChanged)
    );

    let mut bad_body = current.clone();
    bad_body.body = digest_bytes(b"other-body");
    assert_eq!(authorize(plan.clone(), &bad_body), Err(PlanError::BodyChanged));

    let mut bad_tariff = current.clone();
    bad_tariff.tariff = digest_bytes(b"other-tariff");
    assert_eq!(
        authorize(plan.clone(), &bad_tariff),
        Err(PlanError::TariffChanged)
    );

    // Single-use consumption prevents double send.
    let mut approved = authorize(plan, &current).expect("authorize valid");
    assert_eq!(approved.consume().expect("first consume"), Some(body));
    assert_eq!(approved.consume(), Err(PlanError::AlreadyConsumed));
}

#[test]
fn d4_cache_share_preserves_presence_dedupes_and_rejects_conflicts() {
    assert_eq!(cache_share(&[]), CacheShare::Unknown);

    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(1),
            input: Some(Tokens(0)),
            cached: Some(Tokens(0)),
            output: None,
            final_sample: true,
        }]),
        CacheShare::Unknown
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(2),
            input: Some(Tokens(100)),
            cached: None,
            output: None,
            final_sample: true,
        }]),
        CacheShare::Unknown
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(3),
            input: None,
            cached: Some(Tokens(0)),
            output: None,
            final_sample: true,
        }]),
        CacheShare::Unknown
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(4),
            input: Some(Tokens(100)),
            cached: Some(Tokens(101)),
            output: None,
            final_sample: true,
        }]),
        CacheShare::Unknown
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(5),
            input: Some(Tokens(1_000)),
            cached: Some(Tokens(0)),
            output: None,
            final_sample: true,
        }]),
        CacheShare::Zero
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: cid(6),
            input: Some(Tokens(1_000)),
            cached: Some(Tokens(1)),
            output: None,
            final_sample: true,
        }]),
        CacheShare::BelowOne
    );

    // 100/80 duplicated + 900/0 => weighted 80/1000 = 8%.
    assert_eq!(
        cache_share(&[
            UsageFrame {
                charge: cid(10),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: Some(Tokens(5)),
                final_sample: true,
            },
            UsageFrame {
                charge: cid(10),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: Some(Tokens(5)),
                final_sample: true,
            },
            UsageFrame {
                charge: cid(11),
                input: Some(Tokens(900)),
                cached: Some(Tokens(0)),
                output: Some(Tokens(5)),
                final_sample: true,
            },
        ]),
        CacheShare::Percent(8)
    );

    // Conflicting totals for the same ChargeId => Unknown.
    assert_eq!(
        cache_share(&[
            UsageFrame {
                charge: cid(20),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: None,
                final_sample: true,
            },
            UsageFrame {
                charge: cid(20),
                input: Some(Tokens(100)),
                cached: Some(Tokens(79)),
                output: None,
                final_sample: true,
            },
        ]),
        CacheShare::Unknown
    );
}

#[test]
fn d5_estimate_scales_fractions_separates_units_and_uses_max_rate() {
    // 0.6 micro-credit / 1M * 2M = 1.2 -> ceil = 2 micro-credits.
    let credits = RateCard::Credits(Rates::scaled(
        MicroCredits(6),
        MicroCredits(0),
        MicroCredits(0),
        1,
    ));
    assert_eq!(
        estimate(Tokens(2_000_000), Tokens(0), &credits),
        Ok(PriceView::Credits(MicroCredits(2)))
    );

    // $0.125 / 1M (125_000 microUSD) * 8 tokens = 1 microUSD.
    let usd = RateCard::Usd(Rates::unscaled(
        MicroUsd(125_000),
        MicroUsd(0),
        MicroUsd(0),
    ));
    assert_eq!(
        estimate(Tokens(8), Tokens(0), &usd),
        Ok(PriceView::Usd(MicroUsd(1)))
    );

    // When cached rate exceeds input rate, estimate takes max(input, cached).
    let cached_more = RateCard::Usd(Rates::unscaled(
        MicroUsd(100_000),
        MicroUsd(250_000),
        MicroUsd(0),
    ));
    assert_eq!(
        estimate(Tokens(4), Tokens(0), &cached_more),
        Ok(PriceView::Usd(MicroUsd(1)))
    );

    // Overflow returns Err instead of wrapping or zeroing out.
    let huge = RateCard::Credits(Rates::scaled(
        MicroCredits(u64::MAX),
        MicroCredits(0),
        MicroCredits(u64::MAX),
        20,
    ));
    assert_eq!(
        estimate(Tokens(u64::MAX), Tokens(u64::MAX), &huge),
        Err(PriceError::Overflow)
    );
}

#[test]
fn d6_pace_enforces_interval_coverage_count_and_rolling_honesty() {
    let now = 2_000u64;
    let fixed = WindowState {
        unit: SpendUnit::Credits,
        limit: Some(10_000),
        remaining: Some(5_000),
        kind: WindowKind::Fixed {
            reset_at_utc: Some(now + 3_600),
        },
    };

    // 599s coverage -> None.
    let c599 = [
        SpendSample {
            charge: cid(1),
            at_secs: now - 599,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(2),
            at_secs: now - 300,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(3),
            at_secs: now,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
    ];
    assert_eq!(pace(&c599, now, &fixed).burn_per_hour, None);

    // Only 2 unique finalized charges -> None.
    let two = [
        SpendSample {
            charge: cid(1),
            at_secs: now - 1_200,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(2),
            at_secs: now,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
    ];
    assert_eq!(pace(&two, now, &fixed).burn_per_hour, None);

    // Left boundary `now - 1800` is excluded by `(now - 1800, now]`.
    let boundary = [
        SpendSample {
            charge: cid(1),
            at_secs: now - 1_800,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(2),
            at_secs: now - 900,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(3),
            at_secs: now,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
    ];
    assert_eq!(pace(&boundary, now, &fixed).burn_per_hour, None);

    // Valid 3 charges across 600s -> burn = 300 * 3600 / 600 = 1800/h.
    let valid = [
        SpendSample {
            charge: cid(1),
            at_secs: now - 600,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(2),
            at_secs: now - 300,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
        SpendSample {
            charge: cid(3),
            at_secs: now,
            amount: Some(100),
            unit: SpendUnit::Credits,
            final_sample: true,
        },
    ];
    let p_fixed = pace(&valid, now, &fixed);
    assert_eq!(p_fixed.burn_per_hour, Some(1_800));
    assert_eq!(p_fixed.sustainable_per_hour, Some(5_000));
    assert_eq!(p_fixed.eta_secs, Some(10_000));

    // Fixed reset_at <= now -> sustainable_per_hour = None.
    let past_fixed = WindowState {
        kind: WindowKind::Fixed {
            reset_at_utc: Some(now),
        },
        ..fixed
    };
    assert_eq!(pace(&valid, now, &past_fixed).sustainable_per_hour, None);

    // Rolling window with remaining=100 and next_release in 60s MUST NOT claim 6000/h.
    let rolling = WindowState {
        unit: SpendUnit::Credits,
        limit: Some(1_000),
        remaining: Some(100),
        kind: WindowKind::Rolling {
            width_secs: ROLLING_FIVE_HOUR_SECS,
            next_release_at: Some(now + 60),
            next_release_amount: Some(25),
        },
    };
    let p_rolling = pace(&valid, now, &rolling);
    assert_eq!(p_rolling.sustainable_per_hour, None);
    assert_eq!(p_rolling.eta_secs, None);
}

#[test]
fn d7_can_disable_only_packed_unprotected_optional_sources() {
    let line = |kind, source, protected, protected_reason, inclusion| CostLine {
        kind,
        source,
        owner_key: None,
        bytes: 128,
        input: Count::Estimate(Tokens(32)),
        protected,
        protected_reason,
        inclusion,
    };

    assert!(can_disable_for_next_build(&line(
        Bucket::External,
        Some("opt-skill".to_owned()),
        false,
        None,
        Inclusion::Packed,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::External,
        Some("avail".to_owned()),
        false,
        None,
        Inclusion::Available,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::External,
        Some("skipped".to_owned()),
        false,
        None,
        Inclusion::Skipped(Skip::TooLarge),
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::External,
        Some("sent".to_owned()),
        false,
        None,
        Inclusion::Sent,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::Memory,
        Some("pinned".to_owned()),
        true,
        Some(ProtectedReason::PinnedMemory),
        Inclusion::Packed,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::System,
        Some("policy".to_owned()),
        true,
        Some(ProtectedReason::Policy),
        Inclusion::Packed,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::Goal,
        Some("goal".to_owned()),
        true,
        Some(ProtectedReason::ActiveGoal),
        Inclusion::Packed,
    )));
    assert!(!can_disable_for_next_build(&line(
        Bucket::ToolResults,
        Some("pair".to_owned()),
        true,
        Some(ProtectedReason::ToolPair),
        Inclusion::Packed,
    )));

    // Unused import check guard for Omitted.
    let _ = Omitted {
        id: "x".to_owned(),
        reason: Skip::Disabled,
    };
}

fn raw_number(lexeme: &str) -> Box<RawValue> {
    RawValue::from_string(lexeme.to_owned()).expect("valid raw JSON value")
}

fn model_json(id: &str, pricing: &str) -> String {
    format!(r#"{{"id":"{id}","pricing":{pricing}}}"#)
}

#[test]
fn d5_exact_decimal_rates_normalize_lexemes_and_reject_invalid_inputs() {
    let expected = [
        ("0.125", DecimalRate { coefficient: 125, exponent10: -3 }),
        ("0.0000006", DecimalRate { coefficient: 6, exponent10: -7 }),
        ("6e-7", DecimalRate { coefficient: 6, exponent10: -7 }),
        ("0.000000600", DecimalRate { coefficient: 6, exponent10: -7 }),
        ("0.3", DecimalRate { coefficient: 3, exponent10: -1 }),
        ("1.2", DecimalRate { coefficient: 12, exponent10: -1 }),
        ("0.006", DecimalRate { coefficient: 6, exponent10: -3 }),
        ("0", DecimalRate { coefficient: 0, exponent10: 0 }),
        ("0.000", DecimalRate { coefficient: 0, exponent10: 0 }),
        ("1200", DecimalRate { coefficient: 12, exponent10: 2 }),
    ];
    for (lexeme, rate) in expected {
        assert_eq!(
            parse_decimal_rate(&raw_number(lexeme)),
            Ok(rate),
            "lexeme {lexeme}"
        );
    }

    assert_eq!(
        parse_decimal_rate(&raw_number("-0.1")),
        Err(RateFault::Negative)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number("-0")),
        Err(RateFault::Negative)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number("null")),
        Err(RateFault::Missing)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number("1e400")),
        Err(RateFault::Overflow)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number("0.1234567890123456789")),
        Err(RateFault::TooPrecise)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number("\"0.3\"")),
        Err(RateFault::Invalid)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number(r#"{"value":0.3,"unit":"credits"}"#)),
        Err(RateFault::UnsupportedUnit)
    );
    assert_eq!(
        parse_decimal_rate(&raw_number(r#"{"value":0.3,"unit":"usd_per_1m"}"#)),
        Ok(DecimalRate { coefficient: 3, exponent10: -1 })
    );
}

#[test]
fn d5_exact_card_preserves_micro_usd_scaling_and_ceiling() {
    let json = format!(
        r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
        model_json(
            "pricey",
            r#"{"inputUsdPer1M":0.125,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#
        )
    );
    let snapshot = parse_site_config_json(&json).expect("site config");
    let meta = &snapshot.models[0];
    let card = meta.exact_rate.as_ref().expect("exact card");
    assert_eq!(
        card,
        &RateCard::Usd(Rates::unscaled(
            MicroUsd(125_000),
            MicroUsd(0),
            MicroUsd(0)
        ))
    );
    assert_eq!(meta.rate_fault, None);
    assert_eq!(
        estimate(Tokens(8), Tokens(0), card),
        Ok(PriceView::Usd(MicroUsd(1)))
    );

    let forms = ["0.0000006", "6e-7", "0.000000600"];
    let mut cards = Vec::new();
    for lexeme in forms {
        let json = format!(
            r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
            model_json(
                "tiny",
                &format!(
                    r#"{{"inputUsdPer1M":{lexeme},"outputUsdPer1M":0,"cachedInputUsdPer1M":0}}"#
                )
            )
        );
        let snapshot = parse_site_config_json(&json).expect("site config");
        let card = snapshot.models[0]
            .exact_rate
            .expect("exact tiny card");
        assert_eq!(
            card,
            RateCard::Usd(Rates::scaled(
                MicroUsd(6),
                MicroUsd(0),
                MicroUsd(0),
                1
            )),
            "lexeme {lexeme}"
        );
        assert_eq!(
            estimate(Tokens(2_000_000), Tokens(0), &card),
            Ok(PriceView::Usd(MicroUsd(2))),
            "lexeme {lexeme}"
        );
        cards.push(card);
    }
    assert_eq!(cards[0], cards[1]);
    assert_eq!(cards[1], cards[2]);

    let json = format!(
        r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
        model_json(
            "standard",
            r#"{"inputUsdPer1M":0.3,"outputUsdPer1M":1.2,"cachedInputUsdPer1M":0.006}"#
        )
    );
    let snapshot = parse_site_config_json(&json).expect("site config");
    let card = snapshot.models[0].exact_rate.as_ref().expect("standard card");
    assert_eq!(
        card,
        &RateCard::Usd(Rates::unscaled(
            MicroUsd(300_000),
            MicroUsd(6_000),
            MicroUsd(1_200_000)
        ))
    );
    assert_eq!(
        estimate(Tokens(1_000_000), Tokens(1_000_000), card),
        Ok(PriceView::Usd(MicroUsd(1_500_000)))
    );

    let json = format!(
        r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
        model_json(
            "cached-more",
            r#"{"inputUsdPer1M":0.1,"outputUsdPer1M":0,"cachedInputUsdPer1M":0.3}"#
        )
    );
    let snapshot = parse_site_config_json(&json).expect("site config");
    let card = snapshot.models[0].exact_rate.as_ref().expect("cached-more card");
    assert_eq!(
        estimate(Tokens(4), Tokens(0), card),
        Ok(PriceView::Usd(MicroUsd(2)))
    );

    let json = format!(
        r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
        model_json(
            "free",
            r#"{"inputUsdPer1M":0,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#
        )
    );
    let snapshot = parse_site_config_json(&json).expect("site config");
    let card = snapshot.models[0].exact_rate.as_ref().expect("free card");
    assert_eq!(
        card,
        &RateCard::Usd(Rates::unscaled(
            MicroUsd(0),
            MicroUsd(0),
            MicroUsd(0)
        ))
    );
    assert_eq!(
        estimate(Tokens(1_000_000), Tokens(1_000_000), card),
        Ok(PriceView::Usd(MicroUsd(0)))
    );
}

#[test]
fn d5_rate_faults_are_per_model_and_never_erase_neighbors() {
    let models = [
        model_json(
            "missing-cached",
            r#"{"inputUsdPer1M":0.3,"outputUsdPer1M":1.2}"#,
        ),
        model_json(
            "null-cached",
            r#"{"inputUsdPer1M":0.3,"outputUsdPer1M":1.2,"cachedInputUsdPer1M":null}"#,
        ),
        model_json(
            "negative",
            r#"{"inputUsdPer1M":-0.1,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#,
        ),
        model_json(
            "huge",
            r#"{"inputUsdPer1M":1e400,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#,
        ),
        model_json(
            "precise",
            r#"{"inputUsdPer1M":0.1234567890123456789,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#,
        ),
        model_json(
            "overflow",
            r#"{"inputUsdPer1M":1e20,"outputUsdPer1M":0,"cachedInputUsdPer1M":0}"#,
        ),
        r#"{"id":"no-pricing"}"#.to_owned(),
        model_json(
            "good",
            r#"{"inputUsdPer1M":0.125,"outputUsdPer1M":1.2,"cachedInputUsdPer1M":0.006}"#,
        ),
    ];
    let json = format!(
        r#"{{"limits":{{"rpm":20}},"tiers":[],"models":[{}]}}"#,
        models.join(",")
    );
    let snapshot = parse_site_config_json(&json).expect("site config");
    assert_eq!(snapshot.models.len(), 8);
    let faults: Vec<_> = snapshot
        .models
        .iter()
        .map(|model| (model.id.as_str(), model.rate_fault, model.exact_rate.is_some(), model.pricing.is_some()))
        .collect();
    assert_eq!(faults[0], ("missing-cached", Some(RateFault::Missing), false, false));
    assert_eq!(faults[1], ("null-cached", Some(RateFault::Missing), false, false));
    assert_eq!(faults[2], ("negative", Some(RateFault::Negative), false, false));
    assert_eq!(faults[3], ("huge", Some(RateFault::Overflow), false, false));
    assert_eq!(faults[4], ("precise", Some(RateFault::TooPrecise), false, false));
    assert_eq!(faults[5], ("overflow", Some(RateFault::Overflow), false, false));
    assert_eq!(faults[6], ("no-pricing", Some(RateFault::Missing), false, false));
    assert_eq!(faults[7], ("good", None, true, true));
    let good = &snapshot.models[7];
    assert_eq!(
        estimate(Tokens(1_000_000), Tokens(0), good.exact_rate.as_ref().expect("good")),
        Ok(PriceView::Usd(MicroUsd(125_000)))
    );

    // Same per-model isolation through the server quota parser.
    let server_json = format!(
        r#"{{
            "key":{{
                "limits":{{"rpm":20,"fiveHourBudgetMicroUsd":1000000,"weeklyBudgetMicroUsd":5000000}},
                "usage":{{"todayRequests":1,"todayTokens":10}}
            }},
            "models":[{}]
        }}"#,
        models.join(",")
    );
    let quota = parse_server_quota_json(&server_json).expect("server quota");
    assert_eq!(quota.models.len(), 8);
    assert_eq!(quota.models[4].rate_fault, Some(RateFault::TooPrecise));
    assert_eq!(quota.models[7].id, "good");
    assert_eq!(quota.models[7].rate_fault, None);
    assert!(quota.models[7].exact_rate.is_some());

    let raw_card = serde_json::from_str::<RawPricing>(
        r#"{"inputUsdPer1M":0.3,"outputUsdPer1M":1.2,"cachedInputUsdPer1M":0.006}"#,
    )
    .expect("raw pricing");
    assert!(matches!(raw_pricing_to_usd_card(&raw_card), Ok(RateCard::Usd(_))));
    let missing_card = serde_json::from_str::<RawPricing>(
        r#"{"inputUsdPer1M":0.3,"outputUsdPer1M":1.2}"#,
    )
    .expect("raw pricing missing cached");
    assert_eq!(raw_pricing_to_usd_card(&missing_card), Err(RateFault::Missing));
}
