use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    Actual, BoundedText, BudgetError, ChargeId, GatewayClient, MICRO_BOUNDED_TEXT_MAX,
    MicroAgentRequest, MicroAgentRunner, MicroCredits, MicroTask, MicroUsd, Owner,
    ReadOnlyWorkspaceAccess, ScopedFileId, SessionGrants, Tokens, TurnBudgets, UsageLedger,
    WorkspaceJail, estimate_deepseek_cost_micro_credits_for_model,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-ledger-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn spawn_single_sse(sse_body: &str) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().expect("local addr");
    let body = sse_body.to_owned();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 8192];
        let mut req = Vec::new();
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).expect("write sse");
        stream.flush().expect("flush sse");
        String::from_utf8_lossy(&req).into_owned()
    });
    (format!("http://{addr}/v1"), handle)
}

#[test]
fn concurrent_children_cannot_exceed_quarter_limit() {
    let ledger = UsageLedger::new(Tokens(1_000));
    assert_eq!(ledger.child_limit(), Tokens(250));

    let barrier = Arc::new(Barrier::new(4));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();

    for seq in 1..=4u64 {
        let l = ledger.clone();
        let b = Arc::clone(&barrier);
        let a = Arc::clone(&active);
        let ma = Arc::clone(&max_active);
        handles.push(thread::spawn(move || {
            b.wait();
            match l.reserve(Owner::Child, Tokens(100), ChargeId::new(10, seq, 1)) {
                Ok(mut res) => {
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    ma.fetch_max(cur, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(20));
                    let _ = res.mark_sent();
                    a.fetch_sub(1, Ordering::SeqCst);
                    let _ = res.commit(Actual::Measured(Tokens(100)));
                    true
                }
                Err(BudgetError::ChildLimitExceeded { .. }) => false,
                Err(other) => panic!("unexpected error: {other}"),
            }
        }));
    }

    let granted: usize = handles
        .into_iter()
        .map(|h| usize::from(h.join().expect("child join")))
        .sum();
    assert_eq!(granted, 2);
    assert!(max_active.load(Ordering::SeqCst) <= 2);

    let snap = ledger.snapshot();
    assert_eq!(snap.child_spent, Tokens(200));
    assert_eq!(snap.child_reserved, Tokens(0));
    assert_eq!(snap.child_held, Tokens(0));
    assert!(snap.child_spent <= snap.child_limit());
}

#[test]
fn drop_before_and_after_mark_sent_and_duplicate_charge_are_exact() {
    let ledger = UsageLedger::new(Tokens(500));

    // Unsent drop releases reserve completely.
    let unsent_id = ChargeId::new(1, 1, 0);
    let unsent = ledger
        .reserve(Owner::Root, Tokens(200), unsent_id)
        .expect("unsent reserve");
    assert_eq!(ledger.snapshot().reserved, Tokens(200));
    drop(unsent);
    assert_eq!(ledger.snapshot().reserved, Tokens(0));
    assert_eq!(ledger.snapshot().held, Tokens(0));
    assert_eq!(ledger.snapshot().spent, Tokens(0));

    // Duplicate ChargeId is rejected on reserve.
    assert!(matches!(
        ledger.reserve(Owner::Root, Tokens(10), unsent_id),
        Err(BudgetError::DuplicateCharge(id)) if id == unsent_id
    ));

    // Sent drop moves cap into `held`, not released and not silently lost.
    let sent_id = ChargeId::new(1, 2, 0);
    let mut sent = ledger
        .reserve(Owner::Root, Tokens(300), sent_id)
        .expect("sent reserve");
    sent.mark_sent().expect("mark_sent");
    assert!(matches!(sent.cancel(), Err(BudgetError::AlreadySent)));
    let snap_held = ledger.snapshot();
    assert_eq!(snap_held.reserved, Tokens(0));
    assert_eq!(snap_held.held, Tokens(300));
    assert_eq!(snap_held.remaining(), Tokens(200));

    // Reconcile replaces held with measured once; duplicate reconcile is ignored.
    assert_eq!(
        ledger.reconcile(sent_id, Actual::Measured(Tokens(240))),
        Ok(true)
    );
    assert_eq!(
        ledger.reconcile(sent_id, Actual::Measured(Tokens(240))),
        Ok(false)
    );
    let snap_final = ledger.snapshot();
    assert_eq!(snap_final.held, Tokens(0));
    assert_eq!(snap_final.spent, Tokens(240));
    assert_eq!(snap_final.remaining(), Tokens(260));
}

#[test]
fn unbounded_auto_and_unknown_pricing_and_two_resource_rollback() {
    // Auto without hard cap explicitly signals missing guarantee.
    let auto_budgets = TurnBudgets::unbounded();
    assert!(!auto_budgets.has_token_guarantee());
    let err = auto_budgets.require_tokens().expect_err("must fail");
    assert_eq!(err, BudgetError::GuaranteeUnavailable);
    assert_eq!(
        err.to_string(),
        "Точный лимит расходов недоступен для этого запуска."
    );

    // Unknown tariff returns None (never treated as free).
    assert!(
        estimate_deepseek_cost_micro_credits_for_model(
            "mystery-model",
            Tokens(1_000),
            Tokens(0),
            Tokens(1_000)
        )
        .is_none()
    );
    assert!(
        estimate_deepseek_cost_micro_credits_for_model(
            "deepseek",
            Tokens(1_000_000),
            Tokens(0),
            Tokens(0)
        )
        .is_some()
    );

    // Paired reservation enforces tokens -> money order and rolls back on failure.
    let paired = TurnBudgets::tokens_only(Tokens(1_000)).with_credits(MicroCredits(500));
    assert!(matches!(
        paired.reserve_pair(
            Owner::Root,
            ChargeId::new(3, 1, 0),
            Tokens(100),
            None,
            None
        ),
        Err(BudgetError::UnknownPricing)
    ));
    assert_eq!(
        paired.tokens.as_ref().expect("tokens").snapshot().reserved,
        Tokens(0)
    );

    assert!(matches!(
        paired.reserve_pair(
            Owner::Root,
            ChargeId::new(3, 2, 0),
            Tokens(200),
            Some(MicroCredits(900)),
            None
        ),
        Err(BudgetError::RootLimitExceeded {
            unit: "micro_credits",
            ..
        })
    ));
    // Tokens reserved first MUST be rolled back when credits fail.
    assert_eq!(
        paired.tokens.as_ref().expect("tokens").snapshot().reserved,
        Tokens(0)
    );

    // USD ledger stays completely separate from Credits ledger.
    let usd_budgets = TurnBudgets::tokens_only(Tokens(1_000)).with_usd(MicroUsd(10_000));
    let mut usd_res = usd_budgets
        .reserve_pair(
            Owner::Root,
            ChargeId::new(3, 3, 0),
            Tokens(100),
            None,
            Some(MicroUsd(2_000)),
        )
        .expect("usd reserve");
    usd_res.mark_sent().expect("mark_sent");
    usd_res
        .commit(
            Actual::Measured(Tokens(80)),
            Actual::Unknown,
            Actual::Measured(MicroUsd(1_500)),
        )
        .expect("commit");
    assert_eq!(
        usd_budgets.usd.as_ref().expect("usd").snapshot().spent,
        MicroUsd(1_500)
    );
    assert!(usd_budgets.credits.is_none());
}

#[test]
fn overage_is_tracked_separately_and_never_double_added_to_spent() {
    let ledger = UsageLedger::new(Tokens(1_000));
    let mut res = ledger
        .reserve(Owner::Root, Tokens(600), ChargeId::new(4, 1, 0))
        .expect("reserve");
    res.mark_sent().expect("mark_sent");
    res.commit(Actual::Measured(Tokens(750))).expect("commit");

    let snap = ledger.snapshot();
    assert_eq!(snap.spent, Tokens(750));
    assert_eq!(snap.overage, Tokens(150));
    assert_eq!(snap.committed(), Tokens(750));
    assert_eq!(snap.remaining(), Tokens(250));

    // A second overrun pushing spent past limit blocks all subsequent starts.
    let mut res2 = ledger
        .reserve(Owner::Root, Tokens(200), ChargeId::new(4, 2, 0))
        .expect("reserve 2");
    res2.mark_sent().expect("mark_sent");
    res2.commit(Actual::Measured(Tokens(300))).expect("commit 2");

    let snap2 = ledger.snapshot();
    assert_eq!(snap2.spent, Tokens(1_050));
    assert_eq!(snap2.overage, Tokens(250));
    assert!(snap2.is_over_limit());
    assert_eq!(snap2.remaining(), Tokens(0));
    assert!(matches!(
        ledger.reserve(Owner::Root, Tokens(1), ChargeId::new(4, 3, 0)),
        Err(BudgetError::RootLimitExceeded {
            requested: 1,
            available: 0,
            unit: "tokens",
        })
    ));
}

#[tokio::test]
async fn microagent_records_full_measured_tokens_without_clamping_to_estimate() {
    let dir = TempDir::new("micro-overage");
    fs::write(dir.0.join("lib.rs"), "pub fn entry() {}\n").expect("write");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let grants = SessionGrants::new();
    let file = ScopedFileId::new(&jail, &grants, "lib.rs").expect("scoped");
    let access = Arc::new(ReadOnlyWorkspaceAccess::new(jail, grants));

    let budgets = Arc::new(
        TurnBudgets::tokens_only(Tokens(4_000)).with_credits(MicroCredits(1_000_000)),
    );
    let payload = "{\"status\":\"ok\",\"summary\":\"ok\",\"findings\":[],\"uncertainties\":[]}";
    let escaped = serde_json::to_string(payload).expect("escape");
    let sse = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}},\"finish_reason\":\"stop\"}}]}}\n\n\
         data: {{\"usage\":{{\"prompt_tokens\":100,\"completion_tokens\":80,\"total_tokens\":180}}}}\n\n\
         data: [DONE]\n\n"
    );
    let (base_url, handle) = spawn_single_sse(&sse);
    let key = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
    let client = GatewayClient::new(base_url, key).expect("client");
    let runner = MicroAgentRunner::with_budgets(client, Arc::clone(&budgets), access);

    let goal = BoundedText::<MICRO_BOUNDED_TEXT_MAX>::new("Проверь entry").expect("goal");
    let req = MicroAgentRequest::new(MicroTask::Explore, goal, vec![file], "deepseek", Tokens(120))
        .with_credits(MicroCredits(50_000))
        .with_charge_id(ChargeId::new(9, 1, 1));

    let report = runner.run(req, None).await.expect("micro report");
    assert_eq!(report.status, "ok");
    let tok = budgets.tokens.as_ref().expect("tokens").snapshot();
    assert_eq!(tok.child_spent, Tokens(180));
    assert_eq!(tok.overage, Tokens(60));
    assert_eq!(tok.child_reserved, Tokens(0));
    let _ = handle.join();
}
