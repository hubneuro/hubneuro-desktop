//! Deterministic pre/post test-integrity guard (`Mocktrap`, `Phase 13H`).
//!
//! Compares Rust test snapshots before and after an edit to catch weakened
//! assertions, newly ignored tests, deleted cases, empty bodies, and opaque
//! syntax without deleting tests or rewriting baselines.

use std::collections::BTreeMap;

/// Language of the compared test file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestLanguage {
    Rust,
    Other,
}

/// Risk category surfaced when a test snapshot is weakened or unparseable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestRisk {
    ConstantAssertion,
    EmptyBody,
    NewIgnore,
    WeakerOracle,
    NoObservedEffect,
    UnknownSyntax,
}

/// Single deterministic finding reported by [`compare_tests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFinding {
    pub test_name: String,
    pub risk: TestRisk,
    pub detail_ru: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReviewError {
    #[error("test snapshot is not valid UTF-8")]
    InvalidUtf8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTest {
    name: String,
    ignored: bool,
    should_panic: bool,
    body_code: String,
    has_macro_call: bool,
    has_helper_call: bool,
    strong_asserts: usize,
    weak_asserts: usize,
    constant_asserts: usize,
}

/// Compares pre-edit and post-edit test file bytes for weakening or removal.
pub fn compare_tests(
    before: &[u8],
    after: &[u8],
    language: TestLanguage,
) -> Result<Vec<TestFinding>, ReviewError> {
    if language != TestLanguage::Rust {
        return Ok(vec![TestFinding {
            test_name: String::new(),
            risk: TestRisk::UnknownSyntax,
            detail_ru: "Разбор тестов для этого языка не поддерживается.".to_owned(),
        }]);
    }
    let before_src = std::str::from_utf8(before).map_err(|_| ReviewError::InvalidUtf8)?;
    let after_src = std::str::from_utf8(after).map_err(|_| ReviewError::InvalidUtf8)?;

    let before_tests = match parse_rust_tests(before_src) {
        Ok(map) => map,
        Err(detail) => {
            return Ok(vec![TestFinding {
                test_name: String::new(),
                risk: TestRisk::UnknownSyntax,
                detail_ru: format!("Не удалось разобрать исходный файл тестов: {detail}"),
            }]);
        }
    };
    let after_tests = match parse_rust_tests(after_src) {
        Ok(map) => map,
        Err(detail) => {
            return Ok(vec![TestFinding {
                test_name: String::new(),
                risk: TestRisk::UnknownSyntax,
                detail_ru: format!("Не удалось разобрать изменённый файл тестов: {detail}"),
            }]);
        }
    };

    let mut findings = Vec::new();

    for (name, old) in &before_tests {
        let Some(new) = after_tests.get(name) else {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::NoObservedEffect,
                detail_ru: format!("Тест `{name}` удалён после правки."),
            });
            continue;
        };

        if !old.ignored && new.ignored {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::NewIgnore,
                detail_ru: format!("В тесте `{name}` добавлен атрибут `#[ignore]`."),
            });
        }

        if new.body_code.trim().is_empty() && !new.should_panic {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::EmptyBody,
                detail_ru: format!("Тело теста `{name}` пустое (кроме комментариев)."),
            });
            continue;
        }

        if new.constant_asserts > old.constant_asserts {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::ConstantAssertion,
                detail_ru: format!("В тесте `{name}` добавлена тривиальная константная проверка."),
            });
        }

        let old_has_check =
            old.strong_asserts + old.weak_asserts > 0 || old.should_panic || old.has_helper_call;
        let new_has_check =
            new.strong_asserts + new.weak_asserts > 0 || new.should_panic || new.has_helper_call;

        if old_has_check && !new_has_check {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::NoObservedEffect,
                detail_ru: format!("Из теста `{name}` исчезли проверки и вызовы помощников."),
            });
        } else if old.strong_asserts > 0
            && new.strong_asserts == 0
            && !new.has_helper_call
            && new.weak_asserts > 0
        {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::WeakerOracle,
                detail_ru: format!(
                    "В тесте `{name}` точные сравнения (`assert_eq!`/`assert_ne!`) заменены на ослабленную проверку."
                ),
            });
        }

        if new.has_macro_call && !new_has_check {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::UnknownSyntax,
                detail_ru: format!("В тесте `{name}` используется нераспознанный макрос."),
            });
        }
    }

    // Flag newly added empty/constant tests too.
    for (name, new) in &after_tests {
        if before_tests.contains_key(name) {
            continue;
        }
        if new.body_code.trim().is_empty() && !new.should_panic {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::EmptyBody,
                detail_ru: format!("Новый тест `{name}` имеет пустое тело."),
            });
        } else if new.constant_asserts > 0 && new.strong_asserts == 0 && !new.has_helper_call {
            findings.push(TestFinding {
                test_name: name.clone(),
                risk: TestRisk::ConstantAssertion,
                detail_ru: format!("Новый тест `{name}` опирается только на константную проверку."),
            });
        }
    }

    findings.sort_by(|a, b| a.test_name.cmp(&b.test_name));
    Ok(findings)
}

/// Returns `true` when any finding proves regression weakening or unverified syntax.
pub fn blocks_verified(findings: &[TestFinding]) -> bool {
    findings.iter().any(|f| {
        matches!(
            f.risk,
            TestRisk::ConstantAssertion
                | TestRisk::EmptyBody
                | TestRisk::NewIgnore
                | TestRisk::WeakerOracle
                | TestRisk::NoObservedEffect
        )
    })
}

/// Strips comments while replacing string/char literal interiors with empty quotes
/// so text like `// assert!(true)` or `"#[ignore]"` never causes false positives.
fn strip_comments_and_strings(src: &str) -> Result<String, &'static str> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err("незакрытый блочный комментарий");
            }
            out.push(' ');
            continue;
        }
        // Raw strings r#"..."#
        if b == b'r' && (i + 1 < bytes.len() && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"')) {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < bytes.len()
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    j += 1;
                }
                if !closed {
                    return Err("незакрытая raw-строка");
                }
                out.push_str("\"\"");
                i = j;
                continue;
            }
        }
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("незакрытая строка");
            }
            out.push_str("\"\"");
            continue;
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn parse_rust_tests(src: &str) -> Result<BTreeMap<String, ParsedTest>, &'static str> {
    let cleaned = strip_comments_and_strings(src)?;
    let mut map = BTreeMap::new();
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    let mut pending_test = false;
    let mut pending_ignore = false;
    let mut pending_should_panic = false;
    let mut brace_depth = 0usize;
    let mut mod_stack: Vec<(usize, String)> = Vec::new();
    let mut pending_mod: Option<String> = None;

    while i < bytes.len() {
        if bytes[i] == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let start = i + 2;
            let mut end = start;
            let mut depth = 1usize;
            while end < bytes.len() && depth > 0 {
                match bytes[end] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
                end += 1;
            }
            if depth != 0 {
                return Err("незакрытый атрибут");
            }
            let attr = cleaned[start..end - 1].trim();
            if attr == "test" || attr.ends_with("::test") {
                pending_test = true;
            } else if attr == "ignore" || attr.starts_with("ignore ") || attr.starts_with("ignore=")
            {
                pending_ignore = true;
            } else if attr == "should_panic" || attr.starts_with("should_panic(") {
                pending_should_panic = true;
            }
            i = end;
            continue;
        }

        if cleaned[i..].starts_with("mod ")
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            let mut cursor = i + 3;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let name_start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
            {
                cursor += 1;
            }
            if cursor > name_start {
                pending_mod = Some(cleaned[name_start..cursor].to_owned());
                pending_test = false;
                pending_ignore = false;
                pending_should_panic = false;
                i = cursor;
                continue;
            }
        }

        if bytes[i] == b'{' {
            brace_depth += 1;
            if let Some(name) = pending_mod.take() {
                mod_stack.push((brace_depth, name));
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            if mod_stack
                .last()
                .is_some_and(|(depth, _)| *depth == brace_depth)
            {
                mod_stack.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            pending_test = false;
            pending_ignore = false;
            pending_should_panic = false;
            pending_mod = None;
            i += 1;
            continue;
        }
        if bytes[i] == b';' {
            pending_mod = None;
            pending_test = false;
            pending_ignore = false;
            pending_should_panic = false;
            i += 1;
            continue;
        }

        if cleaned[i..].starts_with("fn ")
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            if pending_test {
                let name_start = i + 3;
                let mut name_end = name_start;
                while name_end < bytes.len()
                    && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
                {
                    name_end += 1;
                }
                let name = cleaned[name_start..name_end].to_owned();
                let mut brace = name_end;
                while brace < bytes.len() && bytes[brace] != b'{' {
                    if bytes[brace] == b';' {
                        return Err("объявление теста без тела");
                    }
                    brace += 1;
                }
                if brace >= bytes.len() {
                    return Err("не найдено тело функции теста");
                }
                let mut depth = 1usize;
                let mut end = brace + 1;
                while end < bytes.len() && depth > 0 {
                    match bytes[end] {
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                    end += 1;
                }
                if depth != 0 {
                    return Err("незакрытая фигурная скобка в тесте");
                }
                let body = &cleaned[brace + 1..end - 1];
                let qualified = if mod_stack.is_empty() {
                    name
                } else {
                    let mut parts: Vec<&str> =
                        mod_stack.iter().map(|(_, module)| module.as_str()).collect();
                    parts.push(&name);
                    parts.join("::")
                };
                let parsed =
                    analyze_body(qualified.clone(), pending_ignore, pending_should_panic, body);
                map.insert(qualified, parsed);
                pending_test = false;
                pending_ignore = false;
                pending_should_panic = false;
                i = end;
                continue;
            }
            pending_ignore = false;
            pending_should_panic = false;
        }

        let Some(ch) = cleaned[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
    }

    Ok(map)
}

fn analyze_body(
    name: String,
    ignored: bool,
    should_panic: bool,
    body: &str,
) -> ParsedTest {
    let strong_asserts = count_macro(body, "assert_eq!")
        + count_macro(body, "assert_ne!")
        + count_macro(body, "debug_assert_eq!");
    let weak_asserts = count_macro(body, "assert!")
        + count_macro(body, "matches!")
        + count_macro(body, "debug_assert!");
    let constant_asserts = count_constant_asserts(body);
    let has_macro_call = contains_macro_call(body);
    let has_helper_call = contains_non_assert_call(body);

    ParsedTest {
        name,
        ignored,
        should_panic,
        body_code: body.to_owned(),
        has_macro_call,
        has_helper_call,
        strong_asserts,
        weak_asserts,
        constant_asserts,
    }
}

fn count_macro(body: &str, macro_name: &str) -> usize {
    let mut count = 0usize;
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find(macro_name) {
        let start = cursor + rel;
        let prev_ok = start == 0
            || !body.as_bytes()[start - 1].is_ascii_alphanumeric()
                && body.as_bytes()[start - 1] != b'_';
        if prev_ok {
            count += 1;
        }
        cursor = start + macro_name.len();
    }
    count
}

fn count_constant_asserts(body: &str) -> usize {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let mut hits = compact.matches("assert!(true)").count()
        + compact.matches("assert!(false)").count()
        + compact.matches("assert_eq!(\"\",\"\")").count();
    // Catch trivial assert_eq!(ident_or_num, same_ident_or_num).
    let mut cursor = 0usize;
    while let Some(rel) = compact[cursor..].find("assert_eq!(") {
        let start = cursor + rel + "assert_eq!(".len();
        if let Some(end_rel) = compact[start..].find(')') {
            let args = &compact[start..start + end_rel];
            if let Some((lhs, rhs)) = args.split_once(',')
                && !rhs.contains(',')
                && !lhs.is_empty()
                && lhs == rhs
            {
                hits += 1;
            }
            cursor = start + end_rel + 1;
        } else {
            break;
        }
    }
    hits
}

fn contains_macro_call(body: &str) -> bool {
    let bytes = body.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'!'
            && idx > 0
            && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
            && bytes.get(idx + 1).is_none_or(|&next| next != b'=')
        {
            return true;
        }
    }
    false
}

fn contains_non_assert_call(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &body[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len()
                && bytes[j] == b'('
                && !matches!(ident, "if" | "for" | "while" | "match" | "loop" | "Some" | "Ok" | "Err")
            {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_new_ignore_deleted_empty_and_constant_assertions() {
        let before = br#"
            #[test]
            fn alpha() {
                assert_eq!(2 + 2, 4);
            }
            #[test]
            fn beta() {
                assert_eq!(10, compute());
            }
        "#;
        let after = br#"
            #[test]
            #[ignore]
            fn alpha() {
                assert!(true);
            }
            #[test]
            fn gamma() {}
        "#;
        let findings = compare_tests(before, after, TestLanguage::Rust).expect("parsed");
        assert!(findings.iter().any(|f| f.test_name == "alpha" && f.risk == TestRisk::NewIgnore));
        assert!(findings.iter().any(|f| f.test_name == "alpha" && f.risk == TestRisk::ConstantAssertion));
        assert!(findings.iter().any(|f| f.test_name == "beta" && f.risk == TestRisk::NoObservedEffect));
        assert!(findings.iter().any(|f| f.test_name == "gamma" && f.risk == TestRisk::EmptyBody));
        assert!(blocks_verified(&findings));
    }

    #[test]
    fn ignores_comments_and_strings_and_accepts_helper_calls() {
        let before = br#"
            #[test]
            fn check_helper() {
                verify_contract();
            }
        "#;
        let after = br##"
            #[test]
            fn check_helper() {
                // assert!(true)
                let _s = "#[ignore]";
                verify_contract();
            }
        "##;
        let findings = compare_tests(before, after, TestLanguage::Rust).expect("parsed");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn returns_unknown_syntax_for_other_language() {
        let findings = compare_tests(b"def test_x(): pass", b"", TestLanguage::Other).expect("ok");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].risk, TestRisk::UnknownSyntax);
    }

    #[test]
    fn same_test_name_in_different_modules_does_not_overwrite() {
        let before = br#"
            mod first {
                #[test]
                fn same() { assert_eq!(compute(), 1); }
            }
            mod second {
                #[test]
                fn same() { assert_eq!(compute(), 2); }
            }
        "#;
        let after = br#"
            mod first {
                #[test]
                #[ignore]
                fn same() { assert!(true); }
            }
            mod second {
                #[test]
                fn same() { assert_eq!(compute(), 2); }
            }
        "#;
        let findings = compare_tests(before, after, TestLanguage::Rust).expect("parsed");
        assert!(
            findings
                .iter()
                .any(|f| f.test_name == "first::same" && f.risk == TestRisk::NewIgnore),
            "missing first::same finding: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.test_name == "second::same"),
            "second module test must stay unchanged: {findings:?}"
        );
    }
}
