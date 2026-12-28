//! Offline `hub eval` CLI subcommand handler.

use hubneuro_core::{EvalSuite, run_eval_offline};

pub fn execute_eval_command(
    suite_raw: &str,
    offline: bool,
    format: &str,
    case_filter: Option<&str>,
) -> i32 {
    if !offline {
        eprintln!("Ошибка: в текущей версии `hub eval` поддерживается только оффлайн-режим (--offline).");
        return 2;
    }
    let Some(suite) = EvalSuite::parse(suite_raw) else {
        eprintln!("Неизвестный набор `{suite_raw}`. Доступны: harness-v1, skills-v1.");
        return 2;
    };
    let report = match run_eval_offline(suite, case_filter) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Ошибка eval: {err}");
            return 2;
        }
    };
    match format.trim() {
        "json" => match report.to_json_pretty() {
            Ok(text) => {
                println!("{text}");
                report.exit_code()
            }
            Err(err) => {
                eprintln!("Не удалось сериализовать JSON-отчёт eval: {err}");
                2
            }
        },
        "text" => {
            println!(
                "suite={} fixture_version={} assigned={} executed={} matched={} mismatched={} pending_oracle={} unexpected_effects={}",
                report.suite,
                report.fixture_version,
                report.assigned,
                report.executed,
                report.totals.matched,
                report.totals.mismatched,
                report.totals.pending_oracle,
                report.totals.unexpected_effects
            );
            report.exit_code()
        }
        other => {
            eprintln!("Неизвестный формат `{other}`. Доступны: json, text.");
            2
        }
    }
}
