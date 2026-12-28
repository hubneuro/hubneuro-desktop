use hubneuro_skills::{SkillMode, SkillRegistry};
use std::collections::BTreeSet;

const FIXTURE: &str = include_str!("fixtures/skills-v1.json");

const EXPECTED_SKILLS: [&str; 15] = [
    "app-starter",
    "coding-helper",
    "copywriting-ru",
    "docs-summary",
    "folder-organizer",
    "general-assistant",
    "media-creator",
    "script-automation",
    "sql-databases",
    "table-analysis",
    "task-planning",
    "telegram-bot",
    "testing-debug",
    "web-landing",
    "web-research",
];

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        let Json::Object(entries) = self else { return None };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    fn as_str(&self) -> Option<&str> {
        match self { Json::String(s) => Some(s), _ => None }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self { Json::Array(a) => Some(a), _ => None }
    }
    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self { Json::Object(o) => Some(o), _ => None }
    }
    fn as_i64(&self) -> Option<i64> {
        match self { Json::Number(n) => Some(*n), _ => None }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self { bytes: text.as_bytes(), pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", byte as char, self.pos))
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::String),
            Some(b't') => { self.literal("true")?; Ok(Json::Bool(true)) }
            Some(b'f') => { self.literal("false")?; Ok(Json::Bool(false)) }
            Some(b'n') => { self.literal("null")?; Ok(Json::Null) }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!("unexpected byte '{}' at {}", other as char, self.pos)),
            None => Err("unexpected end of JSON".to_owned()),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(format!("expected '{word}' at byte {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid number: {e}"))?;
        raw.parse::<i64>()
            .map(Json::Number)
            .map_err(|e| format!("invalid number '{raw}': {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        loop {
            let Some(byte) = self.peek() else {
                return Err("unterminated string".to_owned());
            };
            match byte {
                b'"' => {
                    if chunk_start < self.pos {
                        let chunk = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                            .map_err(|e| format!("invalid UTF-8: {e}"))?;
                        out.push_str(chunk);
                    }
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    if chunk_start < self.pos {
                        let chunk = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                            .map_err(|e| format!("invalid UTF-8: {e}"))?;
                        out.push_str(chunk);
                    }
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| "truncated escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(
                                self.bytes.get(self.pos..self.pos + 4)
                                    .ok_or_else(|| "truncated unicode escape".to_owned())?,
                            ).map_err(|e| format!("invalid unicode escape: {e}"))?;
                            let code = u16::from_str_radix(hex, 16)
                                .map_err(|e| format!("invalid unicode hex: {e}"))?;
                            self.pos += 4;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                            out.push(ch);
                        }
                        _ => return Err(format!("unsupported escape at byte {}", self.pos)),
                    }
                    chunk_start = self.pos;
                }
                _ => self.pos += 1,
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(Json::Object(entries)); }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate object key: {key}"));
            }
            self.skip_ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => { self.pos += 1; return Ok(Json::Object(entries)); }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') { self.pos += 1; return Ok(Json::Array(items)); }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => { self.pos += 1; return Ok(Json::Array(items)); }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_document(&mut self) -> Result<Json, String> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing data at byte {}", self.pos));
        }
        Ok(value)
    }
}

fn parse_manifest(text: &str) -> Json {
    Parser::new(text).parse_document().expect("skills-v1.json must be valid JSON")
}

fn non_empty_str<'a>(obj: &'a Json, key: &str, context: &str) -> &'a str {
    let text = obj
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{context}: missing/invalid string `{key}`"));
    assert!(!text.trim().is_empty(), "{context}: `{key}` must be non-empty");
    text
}

#[test]
fn skills_manifest_has_exact_schema_and_30_paired_cases() {
    let root = parse_manifest(FIXTURE);
    let top_keys: BTreeSet<&str> = root
        .as_object()
        .expect("root must be an object")
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(top_keys, BTreeSet::from(["cases", "fixture_version", "suite"]));
    assert_eq!(non_empty_str(&root, "suite", "root"), "skills-v1");
    assert_eq!(root.get("fixture_version").and_then(Json::as_i64), Some(1));

    let registry = SkillRegistry::bundled().expect("bundled skills must load");
    let registry_ids: BTreeSet<&str> = registry.all().iter().map(|s| s.id.as_str()).collect();
    assert_eq!(registry_ids.len(), 15);
    for expected in EXPECTED_SKILLS {
        assert!(registry_ids.contains(expected), "missing bundled skill {expected}");
    }

    let cases = root.get("cases").and_then(Json::as_array).expect("cases array");
    assert_eq!(cases.len(), 30, "skills-v1 must contain exactly 30 cases");

    let mut expected_ids = Vec::with_capacity(30);
    for i in 1..=15 {
        expected_ids.push(format!("K{i:02}-pos"));
        expected_ids.push(format!("K{i:02}-neg"));
    }
    let mut seen_ids = BTreeSet::new();
    for (index, case) in cases.iter().enumerate() {
        let context = format!("case #{index}");
        let keys: BTreeSet<&str> = case
            .as_object()
            .unwrap_or_else(|| panic!("{context}: must be object"))
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["expected_skill_ids", "id", "mode", "polarity", "prompt", "skill_id"]),
            "{context}: unexpected schema keys"
        );
        let id = non_empty_str(case, "id", &context);
        assert_eq!(id, expected_ids[index], "{context}: unexpected case id order");
        assert!(seen_ids.insert(id.to_owned()), "{context}: duplicate id {id}");
        assert!(id.is_ascii(), "{context}: id must be ASCII");

        let skill_id = non_empty_str(case, "skill_id", &context);
        let expected_skill = EXPECTED_SKILLS[index / 2];
        assert_eq!(skill_id, expected_skill, "{context}: skill order mismatch");
        assert!(registry_ids.contains(skill_id), "{context}: unknown skill {skill_id}");

        let polarity = non_empty_str(case, "polarity", &context);
        assert_eq!(polarity, if index % 2 == 0 { "pos" } else { "neg" });
        assert!(id.ends_with(&format!("-{polarity}")));

        let mode = non_empty_str(case, "mode", &context);
        assert!(SkillMode::parse(mode).is_some(), "{context}: bad mode {mode}");
        non_empty_str(case, "prompt", &context);

        let expected_arr = case
            .get("expected_skill_ids")
            .and_then(Json::as_array)
            .unwrap_or_else(|| panic!("{context}: expected_skill_ids must be array"));
        for expected in expected_arr {
            let id = expected
                .as_str()
                .unwrap_or_else(|| panic!("{context}: expected_skill_ids entries must be strings"));
            assert!(registry_ids.contains(id), "{context}: unknown expected skill {id}");
        }
        if polarity == "pos" {
            assert!(
                expected_arr.iter().any(|v| v.as_str() == Some(skill_id)),
                "{context}: positive case must expect its own skill"
            );
        } else {
            assert!(
                !expected_arr.iter().any(|v| v.as_str() == Some(skill_id)),
                "{context}: negative case must not expect its own skill"
            );
        }
    }
    assert_eq!(seen_ids.len(), 30);
    let seen_ordered: Vec<String> = seen_ids.into_iter().collect();
    let mut expected_sorted = expected_ids.clone();
    expected_sorted.sort();
    assert_eq!(seen_ordered, expected_sorted);
}

#[test]
fn skills_manifest_parses_with_crlf_and_records_baseline_matches() {
    let crlf = FIXTURE.replace("\r\n", "\n").replace('\n', "\r\n");
    let root = parse_manifest(&crlf);
    let cases = root.get("cases").and_then(Json::as_array).expect("cases array");
    assert_eq!(cases.len(), 30);

    let registry = SkillRegistry::bundled().expect("bundled skills must load");
    let mut matched = 0usize;
    let mut positive_matched = 0usize;
    let mut negative_matched = 0usize;
    let mut mismatches = Vec::new();
    let mut executed = 0usize;
    for case in cases {
        let id = non_empty_str(case, "id", "case");
        let mode_raw = non_empty_str(case, "mode", id);
        let mode = SkillMode::parse(mode_raw).expect("validated mode");
        let prompt = non_empty_str(case, "prompt", id);
        let expected: Vec<&str> = case
            .get("expected_skill_ids")
            .and_then(Json::as_array)
            .expect("expected array")
            .iter()
            .map(|v| v.as_str().expect("string"))
            .collect();
        let actual: Vec<&str> = registry
            .match_skills(mode, prompt)
            .into_iter()
            .map(|skill| skill.id.as_str())
            .collect();
        executed += 1;
        if actual == expected {
            matched += 1;
            if id.ends_with("-pos") { positive_matched += 1; } else { negative_matched += 1; }
        } else {
            mismatches.push(format!("{id} expected={expected:?} actual={actual:?}"));
        }
    }
    assert_eq!(executed, 30, "all 30 cases must be executed by the matcher");
    println!(
        "skills-v1 baseline summary: matched={matched}/30 (pos={positive_matched}/15, neg={negative_matched}/15)"
    );
    for line in &mismatches {
        println!("skills-v1 baseline mismatch: {line}");
    }
}
