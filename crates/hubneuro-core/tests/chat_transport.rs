use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::attempt::{
    H2Evidence, RetryAction, decide_action_at, decide_with_retry_floor, plan_h2_fallback,
    service_allows_auto_retry,
};
use hubneuro_core::protocol::errors::MAX_INSPECT_BYTES;
use hubneuro_core::protocol::{
    Api, ChatSseDecoder, ChatSseOutcome, ChatTerminal, Decoded, ErrorBodyRead, MAX_SSE_FRAME_BYTES,
    PrefixDecision, PrefixSniffer, RetryFloor, ServiceCode, analyze_prefix,
    classify_error_body, classify_service_code, retry_floor, should_pause_retry,
};
use hubneuro_core::{
    AttemptTree, Delivery, Extra, Fault, HttpMode, ModelKey, Next, RouteState, decide_at,
};
use tokio::time::Instant;

fn now_sample() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000)
}

#[test]
fn retry_after_zero_and_38_minutes_are_preserved_and_pause() {
    let now = now_sample();
    assert_eq!(
        retry_floor(Some("0"), None, now),
        RetryFloor::After(Duration::ZERO)
    );
    assert_eq!(
        should_pause_retry(RetryFloor::After(Duration::ZERO), None),
        None
    );

    let floor = retry_floor(Some("2280"), None, now);
    assert_eq!(floor, RetryFloor::After(Duration::from_secs(2280)));
    assert_eq!(
        should_pause_retry(floor, None),
        Some(Duration::from_secs(2280)),
        "38 minutes exceeds the 30s pause threshold"
    );
    assert_eq!(
        should_pause_retry(RetryFloor::After(Duration::from_secs(30)), None),
        None
    );
    assert_eq!(
        should_pause_retry(RetryFloor::After(Duration::from_secs(31)), None),
        Some(Duration::from_secs(31))
    );

    // Long explicit waits never turn into Next::Wait(45s) or any automatic retry.
    let now_i = Instant::now();
    let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
    let fallback = ModelKey::direct("https://api.example.com", "/v1", "m2");
    let route = RouteState::new(target);
    let tree = AttemptTree::new(now_i + Duration::from_secs(120));
    for secs in [31, 45, 2280] {
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Busy(429),
                Delivery::NotSent,
                Some(ServiceCode::QueueFull),
                RetryFloor::After(Duration::from_secs(secs)),
                Some(fallback.clone()),
                now_i,
                0,
            ),
            Next::Stop(Fault::Busy(429)),
            "Retry-After {secs}s must stop without auto retries"
        );
        assert_eq!(tree.extra_left(), 2);
    }
    // Wait equal to the remaining deadline is also Stop (not Wait).
    let short_tree = AttemptTree::new(now_i + Duration::from_secs(10));
    assert_eq!(
        decide_with_retry_floor(
            &route,
            &short_tree,
            Fault::Busy(429),
            Delivery::NotSent,
            Some(ServiceCode::QueueFull),
            RetryFloor::After(Duration::from_secs(10)),
            Some(fallback),
            now_i,
            0,
        ),
        Next::Stop(Fault::Busy(429))
    );
}

#[test]
fn retry_after_http_date_uses_valid_date_header_and_rejects_bad_dates() {
    let now = UNIX_EPOCH + Duration::from_secs(784_111_777);
    let target = "Sun, 06 Nov 1994 08:49:37 GMT";
    let date_before = "Sun, 06 Nov 1994 08:49:00 GMT";
    let date_after = "Sun, 06 Nov 1994 08:49:55 GMT";

    assert_eq!(
        retry_floor(Some(target), Some(date_before), now),
        RetryFloor::After(Duration::from_secs(37))
    );
    assert_eq!(
        retry_floor(Some(target), None, now),
        RetryFloor::After(Duration::ZERO)
    );
    assert_eq!(
        retry_floor(Some(date_before), Some(date_after), now),
        RetryFloor::After(Duration::ZERO),
        "past HTTP-date means zero wait"
    );
    assert_eq!(
        retry_floor(Some(target), Some("Sun, 06 Nov 1994 08:49:00 UTC"), now),
        RetryFloor::Manual,
        "invalid Date header must force manual handling"
    );
    assert_eq!(
        retry_floor(Some(target), Some("not-a-date"), now),
        RetryFloor::Manual
    );
    assert_eq!(
        retry_floor(Some("Mon, 06 Nov 1994 08:49:37 GMT"), Some(date_before), now),
        RetryFloor::Manual,
        "weekday mismatch must be rejected"
    );
    assert_eq!(
        retry_floor(Some("Sun, 31 Feb 1994 08:49:37 GMT"), Some(date_before), now),
        RetryFloor::Manual
    );
}

#[test]
fn retry_after_negative_malformed_and_overflow_are_manual() {
    let now = now_sample();
    for raw in [
        "-1",
        "-0",
        "abc",
        "12.5",
        "",
        "   ",
        "10, 20",
        "18446744073709551616",
        "18446744073709551615",
        "999999999999999999999999999999",
    ] {
        assert_eq!(
            retry_floor(Some(raw), None, now),
            RetryFloor::Manual,
            "value `{raw}` must be Manual"
        );
    }
    assert_eq!(
        retry_floor(
            Some("Sun, 06 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:40 GMT"),
            None,
            now
        ),
        RetryFloor::Manual,
        "conflicting repeated Retry-After values must be Manual"
    );
    assert_eq!(retry_floor(None, None, now), RetryFloor::Absent);
}

#[test]
fn classify_service_code_detects_html_at_any_status_with_bounded_prefix() {
    assert_eq!(
        classify_service_code(200, Some("text/html; charset=utf-8"), b"{}"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(403, Some("application/json"), b"<html><body>no</body></html>"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(403, None, b"  \n<!DOCTYPE html><html>blocked</html>"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(200, None, b"\xef\xbb\xbf  <html>page</html>"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(403, Some("application/json"), b"<html>page</html>"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(200, Some("TEXT/HTML"), b"{}"),
        ServiceCode::HtmlInsteadOfApi
    );

    let mut within = vec![b' '; MAX_INSPECT_BYTES - b"<!doctype html>".len()];
    within.extend_from_slice(b"<!doctype html>");
    assert_eq!(within.len(), MAX_INSPECT_BYTES);
    assert_eq!(
        classify_service_code(200, None, &within),
        ServiceCode::HtmlInsteadOfApi
    );

    let mut beyond = vec![b' '; MAX_INSPECT_BYTES];
    beyond.extend_from_slice(b"<!doctype html>");
    assert_eq!(
        classify_service_code(200, None, &beyond),
        ServiceCode::Other,
        "inspection must stop at MAX_INSPECT_BYTES"
    );

    // Valid JSON error body larger than 2 KiB (within 64 KiB) must NOT be truncated.
    let padding = "x".repeat(MAX_INSPECT_BYTES + 256);
    let big_json = format!(
        r#"{{"error":{{"message":"{padding}","code":"service_paused"}}}}"#
    );
    assert_eq!(
        classify_service_code(503, Some("application/json"), big_json.as_bytes()),
        ServiceCode::Paused
    );
}

#[test]
fn classify_service_code_maps_gateway_error_codes() {
    let cases = [
        (429, "application/json", br#"{"code":"gateway_queue_full"}"#.as_slice(), ServiceCode::QueueFull),
        (503, "text/plain", b"GATEWAY_CONCURRENCY_LIMIT".as_slice(), ServiceCode::QueueFull),
        (503, "application/json", br#"{"error":{"code":"service_paused"}}"#.as_slice(), ServiceCode::Paused),
        (403, "application/json", br#"{"code":"CLIENT_NOT_ALLOWED"}"#.as_slice(), ServiceCode::ClientNotAllowed),
        (400, "application/json", br#"{"code":"invalid_prompt"}"#.as_slice(), ServiceCode::InvalidPrompt),
        (400, "application/json", br#"{"error":{"code":"context_length_exceeded"}}"#.as_slice(), ServiceCode::ContextTooLong),
        (500, "application/json", br#"{"code":"other"}"#.as_slice(), ServiceCode::Other),
        (
            503,
            "application/json",
            br#"{"error":{"code":"service_paused","message":"gateway_queue_full"}}"#.as_slice(),
            ServiceCode::Paused,
        ),
        (
            429,
            "application/json",
            br#"{"error":{"message":"service_paused"}}"#.as_slice(),
            ServiceCode::Other,
        ),
    ];
    for (status, content_type, body, expected) in cases {
        assert_eq!(
            classify_service_code(status, Some(content_type), body),
            expected,
            "status={status} body={}",
            String::from_utf8_lossy(body)
        );
    }
}

fn completed_stream_with_utf8() -> String {
    let mut stream = String::from("data: {\"choices\":[{\"delta\":{\"content\":\"");
    stream.push_str("Привет 😀 мир");
    stream.push_str("\"},\"finish_reason\":\"stop\"}]}\r\n\r\n");
    stream.push_str("data: [DONE]\r\n\r\n");
    stream
}

#[test]
fn chat_sse_survives_utf8_splits_crlf_lf_and_multiline_data() {
    let stream = completed_stream_with_utf8();
    let bytes = stream.as_bytes();
    let cyr = stream.find('П').expect("cyrillic char");
    let emoji = stream.find('😀').expect("emoji char");

    let mut decoder = ChatSseDecoder::new();
    assert_eq!(decoder.feed(&bytes[..cyr + 1]), ChatSseOutcome::NeedMore);
    assert_eq!(
        decoder.feed(&bytes[cyr + 1..emoji + 2]),
        ChatSseOutcome::NeedMore,
        "must not reject a split multi-byte code point"
    );
    let outcome = decoder.feed(&bytes[emoji + 2..]);
    assert_eq!(outcome, ChatSseOutcome::Completed);
    assert_eq!(decoder.content(), "Привет 😀 мир");
    assert_eq!(decoder.finish_reason(), Some("stop"));
    assert!(decoder.done_seen());
    assert!(decoder.has_output());
    assert!(decoder.has_partial_output());

    // The same payload byte-by-byte over LF-only line endings.
    let lf_stream = stream.replace("\r\n", "\n");
    let mut lf_decoder = ChatSseDecoder::new();
    let mut last = ChatSseOutcome::NeedMore;
    for byte in lf_stream.as_bytes() {
        last = lf_decoder.feed(std::slice::from_ref(byte));
        assert!(
            last == ChatSseOutcome::NeedMore || last == ChatSseOutcome::Completed,
            "unexpected byte-by-byte outcome: {last}"
        );
    }
    assert_eq!(last, ChatSseOutcome::Completed);
    assert_eq!(lf_decoder.content(), "Привет 😀 мир");

    // JSON split across multiple data: lines (with CRLF) must join with newline.
    let multiline = concat!(
        "data: {\"choices\":[{\"delta\":\r\n",
        "data: {\"content\":\"Привет 😀\"},\"finish_reason\":\"stop\"}]}\r\n\r\n",
        "data: [DONE]\r\n\r\n"
    );
    let mut multi_decoder = ChatSseDecoder::new();
    let mut multi_last = ChatSseOutcome::NeedMore;
    for chunk in multiline.as_bytes().chunks(7) {
        multi_last = multi_decoder.feed(chunk);
        if multi_last != ChatSseOutcome::NeedMore {
            break;
        }
    }
    assert_eq!(multi_last, ChatSseOutcome::Completed);
    assert_eq!(multi_decoder.content(), "Привет 😀");

    // One leading BOM is stripped; CR-only line endings dispatch events too.
    let mut bom_cr = vec![0xEF, 0xBB, 0xBF];
    bom_cr.extend_from_slice(
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\r\rdata: [DONE]\r\r",
    );
    let mut bom_decoder = ChatSseDecoder::new();
    assert_eq!(bom_decoder.feed(&bom_cr[..1]), ChatSseOutcome::NeedMore);
    assert_eq!(bom_decoder.feed(&bom_cr[1..2]), ChatSseOutcome::NeedMore);
    assert_eq!(
        bom_decoder.feed(&bom_cr[2..]),
        ChatSseOutcome::Completed
    );
    assert_eq!(bom_decoder.content(), "ok");
}

#[test]
fn chat_sse_bare_done_without_content_or_calls_is_never_complete() {
    let cases: [&[u8]; 4] = [
        b"data: [DONE]\n\n",
        b"data: [DONE]\r\n\r\n",
        b"data: {\"choices\":[]}\n\ndata: [DONE]\n\n",
        b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
    ];
    for stream in cases {
        let outcome = hubneuro_core::protocol::decode_chat_sse(&[stream]);
        assert!(
            matches!(
                outcome,
                ChatSseOutcome::PrematureEof | ChatSseOutcome::Incomplete
            ),
            "bare [DONE] must not complete; got {outcome}"
        );
        assert!(!outcome.is_complete(), "stream: {}", String::from_utf8_lossy(stream));
    }

    // Truncated EOF before finish_reason is Incomplete.
    let truncated =
        b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"},\"finish_reason\":null}]}\n\n";
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[truncated]),
        ChatSseOutcome::Incomplete
    );

    // Non-zero choice index must never complete.
    let wrong_choice = concat!(
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[wrong_choice.as_bytes()]),
        ChatSseOutcome::Incomplete
    );
    let multi_choice = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"},{\"index\":1,\"delta\":{\"content\":\"b\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[multi_choice.as_bytes()]),
        ChatSseOutcome::Incomplete
    );

    // length/content_filter map to explicit terminals; unknown reason is an error.
    for reason in ["length", "content_filter"] {
        let stream = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"x\"}},\"finish_reason\":\"{reason}\"}}]}}\n\ndata: [DONE]\n\n"
        );
        assert_eq!(
            hubneuro_core::protocol::decode_chat_sse(&[stream.as_bytes()]),
            ChatSseOutcome::Completed
        );
    }
    let unknown_reason = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"unknown\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[unknown_reason.as_bytes()]),
        ChatSseOutcome::Incomplete
    );
    let conflicting = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"y\"},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[conflicting.as_bytes()]),
        ChatSseOutcome::Incomplete
    );
    // EOF with an un-terminated event must not dispatch or complete in finish().
    let unfinished =
        "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n";
    let mut decoder = ChatSseDecoder::new();
    assert_eq!(
        decoder.feed(unfinished.as_bytes()),
        ChatSseOutcome::NeedMore
    );
    assert_eq!(decoder.finish(), ChatSseOutcome::Incomplete);
    assert_eq!(decoder.content(), "");
}

#[test]
fn chat_sse_rejects_oversized_frame() {
    let big = vec![b'a'; MAX_SSE_FRAME_BYTES + 1];
    assert_eq!(
        hubneuro_core::protocol::decode_chat_sse(&[big.as_slice()]),
        ChatSseOutcome::FrameTooLarge
    );
}

#[test]
fn h2_fallback_consumes_shared_extra_budget_and_never_allows_third_send() {
    let now = Instant::now();
    let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
    let route = RouteState::new(target.clone());
    let mut tree = AttemptTree::new(now + Duration::from_secs(120));
    assert_eq!(tree.extra_left(), 2);

    assert!(
        plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            false,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .expect("bare NotSent without H2 failure must not plan")
        .is_none()
    );
    assert_eq!(tree.extra_left(), 2);

    let fallback = plan_h2_fallback(
        &route,
        &mut tree,
        HttpMode::Negotiated,
        true,
        Delivery::NotSent,
        RetryFloor::Absent,
        now,
    )
    .expect("fallback plan")
    .expect("first pre-delivery fallback allowed");
    assert_eq!(fallback.http_mode, HttpMode::H1Only);
    assert_eq!(fallback.permit().kind(), Extra::Retry);
    assert_eq!(tree.extra_left(), 1);
    assert!(tree.h2_fallback_used());

    // A second H2 fallback is rejected and consumes no shared budget.
    assert!(matches!(
        plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        ),
        Err(Fault::Protocol)
    ));
    assert_eq!(tree.extra_left(), 1);

    // Already H1: no fallback is planned and no budget is consumed.
    assert!(
        plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::H1Only,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .expect("h1 no-op")
        .is_none()
    );
    assert_eq!(tree.extra_left(), 1);

    // Only one shared slot remains after the fallback; the third extra send is rejected.
    let _second = tree
        .claim(Extra::Retry, target.clone(), now)
        .expect("second and final extra slot");
    assert_eq!(tree.extra_left(), 0);
    assert!(matches!(
        tree.claim(Extra::Retry, target.clone(), now),
        Err(Fault::Quota)
    ));
    assert!(matches!(
        plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        ),
        Err(Fault::Protocol | Fault::Quota)
    ));
}

#[test]
fn partial_delivery_and_non_retryable_service_codes_do_zero_retries() {
    let now = Instant::now();
    let model = ModelKey::direct("https://api.example.com", "/v1", "m1");
    let fallback_model = ModelKey::direct("https://api.example.com", "/v1", "m2");
    let route = RouteState::new(model);
    let mut tree = AttemptTree::new(now + Duration::from_secs(120));
    assert_eq!(tree.extra_left(), 2);

    for delivery in [Delivery::Started, Delivery::Partial, Delivery::Unknown] {
        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Reset,
                delivery,
                None,
                Some(fallback_model.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Reset),
            "delivery {delivery:?} must not retry"
        );
        assert!(
            plan_h2_fallback(
                &route,
                &mut tree,
                HttpMode::Negotiated,
                true,
                delivery,
                RetryFloor::Absent,
                now,
            )
            .expect("partial delivery must not plan fallback")
            .is_none()
        );
        assert_eq!(tree.extra_left(), 2);
    }

    for code in [
        ServiceCode::Paused,
        ServiceCode::ClientNotAllowed,
        ServiceCode::InvalidPrompt,
        ServiceCode::ContextTooLong,
        ServiceCode::HtmlInsteadOfApi,
    ] {
        assert!(!service_allows_auto_retry(code));
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Busy(429),
                Delivery::NotSent,
                Some(code),
                RetryFloor::After(Duration::from_secs(1)),
                Some(fallback_model.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Busy(429)),
            "service code {code:?} must have zero automatic retries"
        );
        assert_eq!(tree.extra_left(), 2);
    }

    // Control: a retryable service code with a short floor still waits normally.
    assert_eq!(
        decide_with_retry_floor(
            &route,
            &tree,
            Fault::Busy(429),
            Delivery::NotSent,
            Some(ServiceCode::QueueFull),
            RetryFloor::After(Duration::from_secs(1)),
            Some(fallback_model),
            now,
            0,
        ),
        Next::Wait(Duration::from_secs(1))
    );
    assert_eq!(tree.extra_left(), 2);
}

#[test]
fn chat_sse_debug_does_not_leak_raw_content_or_tool_arguments() {
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"SECRET_TEXT\",\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"op\",\"arguments\":\"{\\\"secret\\\":\\\"SECRET_ARG\\\"}\"}}]},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut decoder = ChatSseDecoder::new();
    let _ = decoder.feed(stream.as_bytes());
    let debug = format!("{decoder:?}");
    assert!(!debug.contains("SECRET_TEXT"));
    assert!(!debug.contains("SECRET_ARG"));
    assert!(debug.contains("content_chars"));
    assert!(debug.contains("tool_call_count"));
}

#[test]
fn prefix_sniffer_is_split_bom_safe_and_classifies_html() {
    let body = b"\xEF\xBB\xBF  <!Doctype HTML><html><body>ok</body></html>";
    for cut in [1usize, 2, 3] {
        let mut sniffer = PrefixSniffer::new(None);
        assert_eq!(
            sniffer.feed(&body[..cut]),
            PrefixDecision::NeedMore,
            "split after {cut} BOM bytes must wait"
        );
        assert_eq!(
            sniffer.feed(&body[cut..]),
            PrefixDecision::Html,
            "same HTML after cut {cut} must classify as Html"
        );
        assert_eq!(sniffer.finish(), PrefixDecision::Html);
        assert_eq!(sniffer.decision(), PrefixDecision::Html);
    }
    assert_eq!(analyze_prefix(None, b"\xEF"), PrefixDecision::NeedMore);
    assert_eq!(
        analyze_prefix(None, b"\xEF\xBB\xBFdata: {}"),
        PrefixDecision::Api
    );
    assert_eq!(
        analyze_prefix(None, b"{\"choices\":[]}"),
        PrefixDecision::Api
    );
    assert_eq!(
        analyze_prefix(None, b"<html>"),
        PrefixDecision::Html
    );
    assert_eq!(
        analyze_prefix(None, b"plain"),
        PrefixDecision::Unrecognized
    );
    assert_eq!(
        classify_service_code(403, Some("text/plain"), b"\xEF\xBB\xBF<html>"),
        ServiceCode::HtmlInsteadOfApi
    );
    assert_eq!(
        classify_service_code(403, Some("application/json"), b"{\"code\":\"other\"}"),
        ServiceCode::Forbidden
    );
    assert_eq!(
        classify_error_body(
            403,
            Some("application/json"),
            &ErrorBodyRead::Complete(br#"{"code":"other"}"#.to_vec())
        ),
        ServiceCode::Forbidden
    );
    assert_eq!(
        classify_error_body(403, None, &ErrorBodyRead::Truncated),
        ServiceCode::Forbidden
    );
}

#[test]
fn sse_empty_chunks_large_batch_and_split_crlf_are_lossless() {
    let mut decoder = ChatSseDecoder::new();
    let empty = decoder.push(&[]).expect("empty chunk");
    assert!(empty.events.is_empty());
    assert!(!empty.observed_output);
    assert_eq!(decoder.feed(&[]), ChatSseOutcome::NeedMore);

    let clean = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\r\n\r\n",
        "data: [DONE]\r\n\r\n"
    );
    let split = clean.find("\r\n").expect("CRLF") + 1;
    let first = decoder
        .push(&clean.as_bytes()[..split])
        .expect("chunk ending in CR");
    let second = decoder
        .push(&clean.as_bytes()[split..])
        .expect("chunk starting with LF");
    assert!(first.events.is_empty());
    assert!(second.observed_output);
    assert_eq!(decoder.content(), "ok");
    assert!(second.events.iter().any(|event| matches!(
        event,
        Decoded::Terminal(ChatTerminal::Text)
    )));

    let mut stream = String::new();
    for index in 0..2_000 {
        stream.push_str(&format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"x{}\"}},\"finish_reason\":null}}]}}\n\n",
            index % 10
        ));
    }
    stream.push_str("data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n");
    stream.push_str("data: [DONE]\n\n");
    let mut batch_decoder = ChatSseDecoder::new();
    let batch = batch_decoder
        .push(stream.as_bytes())
        .expect("large chunk with many small events");
    assert!(batch.observed_output);
    assert_eq!(
        batch.events.iter().filter(|event| matches!(event, Decoded::TextDelta(_))).count(),
        2_000
    );
    assert!(batch.events.iter().any(|event| matches!(
        event,
        Decoded::Terminal(ChatTerminal::Text)
    )));
    assert_eq!(batch_decoder.content().len(), 4_000);
}

#[test]
fn sse_eof_after_finish_and_empty_done_are_errors() {
    let mut decoder = ChatSseDecoder::new();
    let batch = decoder
        .push(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
        )
        .expect("finish chunk is valid before DONE");
    assert!(batch.observed_output);
    assert!(decoder.terminal().is_none());
    assert!(decoder.eof().is_err(), "EOF without DONE must fail");
    assert_eq!(decoder.terminal_outcome(), Some(ChatSseOutcome::Incomplete));

    let mut empty = ChatSseDecoder::new();
    assert!(empty.push(b"data: [DONE]\n\n").is_err());
    assert_eq!(empty.terminal_outcome(), Some(ChatSseOutcome::PrematureEof));

    let mut after_finish = ChatSseDecoder::new();
    after_finish
        .push(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
        )
        .expect("finish");
    assert!(after_finish
        .push(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"y\"},\"finish_reason\":null}]}\n\n",
        )
        .is_err());
    assert!(after_finish.observed_output());
}

#[test]
fn sse_error_after_first_delta_keeps_observed_output_true() {
    let mut decoder = ChatSseDecoder::new();
    let err = decoder
        .push(
            concat!(
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first\"},\"finish_reason\":null}]}\n\n",
                "data: {broken\n\n"
            )
            .as_bytes(),
        )
        .expect_err("second event is invalid JSON");
    assert!(!err.reason.is_empty());
    assert!(decoder.observed_output());
    assert!(decoder.has_partial_output());
    assert_eq!(decoder.content(), "first");
    assert_eq!(decoder.terminal_outcome(), Some(ChatSseOutcome::InvalidJson));
}

#[test]
fn sse_tool_call_arguments_must_be_valid_json_object_and_id_stable() {
    for bad_args in ["", "{", "[]", "null", "\"text\""] {
        let escaped = bad_args.replace('\\', "\\\\").replace('"', "\\\"");
        let stream = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"c1\",\"function\":{{\"name\":\"read_file\",\"arguments\":\"{escaped}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
        );
        let mut decoder = ChatSseDecoder::new();
        assert!(
            decoder.push(stream.as_bytes()).is_err(),
            "arguments `{bad_args}` must fail"
        );
        assert!(decoder.observed_output());
    }

    let good = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut decoder = ChatSseDecoder::new();
    let batch = decoder.push(good.as_bytes()).expect("valid tool call");
    let calls = batch
        .events
        .iter()
        .find_map(|event| match event {
            Decoded::Terminal(ChatTerminal::Calls(calls)) => Some(calls),
            _ => None,
        })
        .expect("calls terminal at DONE");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].id, "c1");
    assert_eq!(calls[0].arguments, "{\"path\":\"a.txt\"}");

    let changed_id = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"op\",\"arguments\":\"{\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"function\":{\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut decoder = ChatSseDecoder::new();
    assert!(decoder.push(changed_id.as_bytes()).is_err());
    assert!(decoder.observed_output());
}

#[test]
fn retry_action_pauses_on_long_or_manual_floor_and_retries_zero_and_thirty_seconds() {
    let now = Instant::now();
    let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
    let route = RouteState::new(target.clone());

    for secs in [31u64, 45, 2280] {
        let mut tree = AttemptTree::new(now + Duration::from_secs(5000));
        let action = decide_action_at(
            &route,
            &mut tree,
            Fault::Busy(429),
            Delivery::NotSent,
            Some(ServiceCode::QueueFull),
            RetryFloor::After(Duration::from_secs(secs)),
            None,
            H2Evidence::NotApplicable,
            HttpMode::Negotiated,
            Api::ChatCompletions,
            now,
            0,
        );
        match action {
            RetryAction::Pause { reason, floor } => {
                assert_eq!(reason, Fault::Busy(429));
                assert_eq!(floor, RetryFloor::After(Duration::from_secs(secs)));
            }
            other => panic!("expected Pause for {secs}s, got {other:?}"),
        }
        assert_eq!(tree.extra_left(), 2, "Pause must not consume a slot");
    }

    let mut manual_tree = AttemptTree::new(now + Duration::from_secs(120));
    let manual = decide_action_at(
        &route,
        &mut manual_tree,
        Fault::Busy(429),
        Delivery::NotSent,
        Some(ServiceCode::QueueFull),
        RetryFloor::Manual,
        None,
        H2Evidence::NotApplicable,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    assert!(matches!(
        manual,
        RetryAction::Pause {
            reason: Fault::Busy(429),
            floor: RetryFloor::Manual
        }
    ));
    assert_eq!(manual_tree.extra_left(), 2);

    let mut zero_tree = AttemptTree::new(now + Duration::from_secs(120));
    let zero = decide_action_at(
        &route,
        &mut zero_tree,
        Fault::Busy(429),
        Delivery::NotSent,
        Some(ServiceCode::QueueFull),
        RetryFloor::After(Duration::ZERO),
        None,
        H2Evidence::NotApplicable,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    match zero {
        RetryAction::Retry {
            mode,
            not_before,
            permit,
            route: chosen,
        } => {
            assert_eq!(mode, HttpMode::Negotiated);
            assert_eq!(not_before, now + Duration::from_millis(500));
            assert_eq!(permit.kind(), Extra::Retry);
            assert_eq!(chosen.model, "m1");
        }
        other => panic!("expected Retry for 0s, got {other:?}"),
    }
    assert_eq!(zero_tree.extra_left(), 1);

    let mut thirty_tree = AttemptTree::new(now + Duration::from_secs(120));
    let thirty = decide_action_at(
        &route,
        &mut thirty_tree,
        Fault::Busy(429),
        Delivery::NotSent,
        Some(ServiceCode::QueueFull),
        RetryFloor::After(Duration::from_secs(30)),
        None,
        H2Evidence::NotApplicable,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    match thirty {
        RetryAction::Retry {
            not_before, permit, ..
        } => {
            assert_eq!(not_before, now + Duration::from_secs(30));
            assert_eq!(permit.kind(), Extra::Retry);
        }
        other => panic!("expected Retry for 30s with headroom, got {other:?}"),
    }
    assert_eq!(thirty_tree.extra_left(), 1);

    let mut tight_tree = AttemptTree::new(now + Duration::from_secs(30));
    let tight = decide_action_at(
        &route,
        &mut tight_tree,
        Fault::Busy(429),
        Delivery::NotSent,
        Some(ServiceCode::QueueFull),
        RetryFloor::After(Duration::from_secs(30)),
        None,
        H2Evidence::NotApplicable,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    assert!(matches!(tight, RetryAction::Stop(Fault::Busy(429))));
    assert_eq!(tight_tree.extra_left(), 2);
}

#[test]
fn retry_action_carries_not_before_on_switch_and_single_h2_fallback() {
    let now = Instant::now();
    let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
    let candidate = ModelKey::direct("https://api.example.com", "/v1", "m2");
    let mut route = RouteState::new(target.clone());

    let mut tree = AttemptTree::new(now + Duration::from_secs(120));
    let fallback = decide_action_at(
        &route,
        &mut tree,
        Fault::Connect,
        Delivery::NotSent,
        None,
        RetryFloor::Absent,
        Some(candidate.clone()),
        H2Evidence::NegotiationFailedBeforeRequest,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    match fallback {
        RetryAction::Retry {
            mode,
            not_before,
            permit,
            ..
        } => {
            assert_eq!(mode, HttpMode::H1Only);
            assert_eq!(not_before, now + Duration::from_millis(500));
            assert_eq!(permit.kind(), Extra::Retry);
        }
        other => panic!("expected H2 fallback Retry, got {other:?}"),
    }
    assert_eq!(tree.extra_left(), 1);
    let second = decide_action_at(
        &route,
        &mut tree,
        Fault::Connect,
        Delivery::NotSent,
        None,
        RetryFloor::Absent,
        None,
        H2Evidence::NegotiationFailedBeforeRequest,
        HttpMode::Negotiated,
        Api::ChatCompletions,
        now,
        0,
    );
    assert!(matches!(second, RetryAction::Stop(Fault::Protocol)));
    assert_eq!(tree.extra_left(), 1);

    route.record_retry();
    let mut switch_tree = AttemptTree::new(now + Duration::from_secs(120));
    let switch = decide_action_at(
        &route,
        &mut switch_tree,
        Fault::Rpm,
        Delivery::NotSent,
        None,
        RetryFloor::After(Duration::from_secs(1)),
        Some(candidate),
        H2Evidence::NotApplicable,
        HttpMode::H1Only,
        Api::Responses,
        now,
        0,
    );
    match switch {
        RetryAction::Retry {
            route: chosen,
            mode,
            not_before,
            permit,
        } => {
            assert_eq!(chosen.model, "m2");
            assert_eq!(chosen.api, Api::Responses);
            assert_eq!(mode, HttpMode::H1Only);
            assert_eq!(not_before, now + Duration::from_secs(1));
            assert_eq!(permit.kind(), Extra::Fallback);
        }
        other => panic!("expected switch Retry, got {other:?}"),
    }
    assert_eq!(switch_tree.extra_left(), 1);
}
