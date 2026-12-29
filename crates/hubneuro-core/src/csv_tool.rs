//! Native zero-LLM CSV/TSV analyzer with BOM, CRLF/LF, delimiter auto-detection,
//! RFC-4180 quoting, duplicate detection, numeric aggregates, and secret redaction.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read as _;

use crate::security::{redact_secrets, sha256_hex};
use crate::tools::{ToolContext, ToolError, ensure_not_directory_for_read, resolve_read_path_for_tool};

/// Maximum bytes read from disk when analyzing a CSV/TSV file (`16 MiB`).
pub const CSV_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of sample rows kept in [`CsvSummary`].
pub const CSV_MAX_SAMPLE_ROWS: usize = 5;
/// Maximum character length of [`CsvSummary::render`].
pub const CSV_MAX_RENDER_CHARS: usize = 2_500;
/// Maximum displayed characters per sample cell.
const MAX_SAMPLE_CELL_CHARS: usize = 80;

/// Inferred dominant value type for a CSV column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvColumnKind {
    Number,
    Text,
    Empty,
}

impl CsvColumnKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CsvColumnKind::Number => "number",
            CsvColumnKind::Text => "text",
            CsvColumnKind::Empty => "empty",
        }
    }
}

/// Column schema and optional numeric aggregates for one CSV column.
#[derive(Debug, Clone, PartialEq)]
pub struct CsvColumnStats {
    pub name: String,
    pub kind: CsvColumnKind,
    pub non_empty: usize,
    pub sum: Option<f64>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub avg: Option<f64>,
}

/// Compact local summary of a parsed CSV/TSV document.
#[derive(Debug, Clone, PartialEq)]
pub struct CsvSummary {
    pub path: String,
    pub delimiter: char,
    pub columns: Vec<CsvColumnStats>,
    pub row_count: usize,
    pub malformed_rows: usize,
    pub duplicate_rows: usize,
    pub sample_rows: Vec<Vec<String>>,
    pub truncated_bytes: bool,
}

impl CsvSummary {
    /// Renders a compact summary capped at [`CSV_MAX_RENDER_CHARS`] characters.
    pub fn render(&self) -> String {
        let delim_label = match self.delimiter {
            '\t' => "TAB".to_owned(),
            other => format!("'{other}'"),
        };
        let mut lines = Vec::new();
        let trunc_note = if self.truncated_bytes {
            " (прочитаны первые 16 MiB)"
        } else {
            ""
        };
        lines.push(format!("CSV: {}{trunc_note}", redact_secrets(&self.path)));
        lines.push(format!(
            "Разделитель: {delim_label} | Строк: {} | Повреждённых: {} | Дубликатов: {}",
            self.row_count, self.malformed_rows, self.duplicate_rows
        ));
        if self.columns.is_empty() {
            lines.push("Колонки: (файл пуст)".to_owned());
        } else {
            lines.push(format!("Колонки ({}):", self.columns.len()));
            for col in &self.columns {
                if col.kind == CsvColumnKind::Number
                    && let (Some(sum), Some(min), Some(max), Some(avg)) =
                        (col.sum, col.min, col.max, col.avg)
                {
                    lines.push(format!(
                        "- {} (number, n={}): sum={}, min={}, max={}, avg={}",
                        col.name,
                        col.non_empty,
                        format_number(sum),
                        format_number(min),
                        format_number(max),
                        format_number(avg)
                    ));
                } else {
                    lines.push(format!(
                        "- {} ({}, n={})",
                        col.name,
                        col.kind.as_str(),
                        col.non_empty
                    ));
                }
            }
        }
        if !self.sample_rows.is_empty() {
            lines.push(format!("Примеры (до {CSV_MAX_SAMPLE_ROWS}):"));
            for (idx, row) in self.sample_rows.iter().take(CSV_MAX_SAMPLE_ROWS).enumerate() {
                let joined = row
                    .iter()
                    .map(|cell| sanitize_sample_cell(cell))
                    .collect::<Vec<_>>()
                    .join(" | ");
                lines.push(format!("  {}. {joined}", idx + 1));
            }
        }
        truncate_utf8_chars(&lines.join("\n"), CSV_MAX_RENDER_CHARS)
    }
}

/// Parses and aggregates CSV/TSV bytes locally without any network or LLM calls.
pub fn analyze_csv_bytes(bytes: &[u8], rel_path: &str) -> CsvSummary {
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text_owned = String::from_utf8_lossy(stripped);
    let text = text_owned.strip_prefix('\u{feff}').unwrap_or(&text_owned);
    let delimiter = detect_delimiter(text);
    let records = parse_csv_records(text, delimiter);

    let Some(header_raw) = records.first() else {
        return CsvSummary {
            path: rel_path.to_owned(),
            delimiter,
            columns: Vec::new(),
            row_count: 0,
            malformed_rows: 0,
            duplicate_rows: 0,
            sample_rows: Vec::new(),
            truncated_bytes: false,
        };
    };

    let headers: Vec<String> = header_raw
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                format!("col_{}", idx + 1)
            } else {
                redact_secrets(trimmed)
            }
        })
        .collect();
    let col_count = headers.len();
    let mut accumulators: Vec<ColumnAccumulator> =
        (0..col_count).map(|_| ColumnAccumulator::default()).collect();
    let mut seen_rows: HashSet<String> = HashSet::new();
    let mut sample_rows: Vec<Vec<String>> = Vec::new();
    let mut row_count = 0usize;
    let mut malformed_rows = 0usize;
    let mut duplicate_rows = 0usize;

    for record in records.iter().skip(1) {
        row_count += 1;
        let row_key = record_fingerprint(record);
        if !seen_rows.insert(row_key) {
            duplicate_rows += 1;
        }
        if sample_rows.len() < CSV_MAX_SAMPLE_ROWS {
            sample_rows.push(
                record
                    .iter()
                    .map(|cell| sanitize_sample_cell(cell))
                    .collect(),
            );
        }
        if record.len() != col_count {
            malformed_rows += 1;
            continue;
        }
        for (idx, cell) in record.iter().enumerate() {
            accumulators[idx].push(cell);
        }
    }

    let columns = headers
        .into_iter()
        .zip(accumulators)
        .map(|(name, acc)| acc.finish(name))
        .collect();

    CsvSummary {
        path: rel_path.to_owned(),
        delimiter,
        columns,
        row_count,
        malformed_rows,
        duplicate_rows,
        sample_rows,
        truncated_bytes: false,
    }
}

/// Reads and analyzes a workspace CSV/TSV file under `ctx.jail` and read policy.
pub fn analyze_csv(ctx: &ToolContext<'_>, path: &str) -> Result<CsvSummary, ToolError> {
    let (resolved, rel) = resolve_read_path_for_tool(ctx, path)?;
    ensure_not_directory_for_read(&resolved, &rel)?;

    let file = File::open(&resolved).map_err(|err| ToolError::Other(err.to_string()))?;
    let mut bytes = Vec::new();
    file.take(CSV_MAX_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| ToolError::Other(err.to_string()))?;

    let mut truncated_bytes = false;
    if (bytes.len() as u64) > CSV_MAX_BYTES {
        truncated_bytes = true;
        bytes.truncate(CSV_MAX_BYTES as usize);
        if let Some(pos) = bytes.iter().rposition(|&b| b == b'\n') {
            bytes.truncate(pos + 1);
        }
    }

    if bytes.contains(&0) {
        return Err(ToolError::Other(format!(
            "файл `{rel}` похож на бинарный (содержит нулевые байты)"
        )));
    }

    let mut summary = analyze_csv_bytes(&bytes, &rel);
    summary.truncated_bytes = truncated_bytes;
    Ok(summary)
}

#[derive(Default)]
struct ColumnAccumulator {
    non_empty: usize,
    saw_text: bool,
    sum: f64,
    min: Option<f64>,
    max: Option<f64>,
}

impl ColumnAccumulator {
    fn push(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        self.non_empty += 1;
        if self.saw_text {
            return;
        }
        if let Some(val) = parse_csv_number(trimmed) {
            self.sum += val;
            self.min = Some(match self.min {
                Some(prev) => prev.min(val),
                None => val,
            });
            self.max = Some(match self.max {
                Some(prev) => prev.max(val),
                None => val,
            });
        } else {
            self.saw_text = true;
        }
    }

    fn finish(self, name: String) -> CsvColumnStats {
        if self.non_empty == 0 {
            return CsvColumnStats {
                name,
                kind: CsvColumnKind::Empty,
                non_empty: 0,
                sum: None,
                min: None,
                max: None,
                avg: None,
            };
        }
        if self.saw_text {
            return CsvColumnStats {
                name,
                kind: CsvColumnKind::Text,
                non_empty: self.non_empty,
                sum: None,
                min: None,
                max: None,
                avg: None,
            };
        }
        let avg = self.sum / (self.non_empty as f64);
        CsvColumnStats {
            name,
            kind: CsvColumnKind::Number,
            non_empty: self.non_empty,
            sum: Some(self.sum),
            min: self.min,
            max: self.max,
            avg: Some(avg),
        }
    }
}

fn detect_delimiter(text: &str) -> char {
    let mut first_line = "";
    for raw in text.split(['\r', '\n']) {
        if !raw.trim().is_empty() {
            first_line = raw;
            break;
        }
    }
    if first_line.is_empty() {
        return ',';
    }

    let mut in_quotes = false;
    let mut commas = 0usize;
    let mut semis = 0usize;
    let mut tabs = 0usize;
    let mut chars = first_line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    let _ = chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => commas += 1,
            ';' if !in_quotes => semis += 1,
            '\t' if !in_quotes => tabs += 1,
            _ => {}
        }
    }

    let candidates = [(',', commas), (';', semis), ('\t', tabs)];
    let mut best = (',', 0usize);
    for (delim, count) in candidates {
        if count > best.1 {
            best = (delim, count);
        }
    }
    best.0
}

fn parse_csv_records(text: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut chars = text.chars().peekable();

    while chars.peek().is_some() {
        let mut fields: Vec<String> = Vec::new();
        loop {
            let mut field = String::new();
            if chars.peek() == Some(&'"') {
                let _ = chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        if chars.peek() == Some(&'"') {
                            let _ = chars.next();
                            field.push('"');
                        } else {
                            break;
                        }
                    } else {
                        field.push(ch);
                    }
                }
                while let Some(&next) = chars.peek() {
                    if next == delimiter || next == '\r' || next == '\n' {
                        break;
                    }
                    let _ = chars.next();
                    field.push(next);
                }
            } else {
                while let Some(&next) = chars.peek() {
                    if next == delimiter || next == '\r' || next == '\n' {
                        break;
                    }
                    let _ = chars.next();
                    field.push(next);
                }
            }

            fields.push(field);

            match chars.peek().copied() {
                Some(ch) if ch == delimiter => {
                    let _ = chars.next();
                }
                Some('\r') => {
                    let _ = chars.next();
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    break;
                }
                Some('\n') => {
                    let _ = chars.next();
                    break;
                }
                None => break,
                Some(_) => break,
            }
        }

        let is_blank = fields.len() == 1 && fields[0].trim().is_empty();
        if !is_blank {
            records.push(fields);
        }
    }

    records
}

fn parse_csv_number(raw: &str) -> Option<f64> {
    let compact: String = raw
        .chars()
        .filter(|&ch| ch != ' ' && ch != '\u{00a0}')
        .collect();
    if compact.is_empty() {
        return None;
    }
    let has_dot = compact.contains('.');
    let has_comma = compact.contains(',');
    let normalized = match (has_dot, has_comma) {
        (true, true) => {
            let last_dot = compact.rfind('.').unwrap_or(0);
            let last_comma = compact.rfind(',').unwrap_or(0);
            if last_comma > last_dot {
                compact.replace('.', "").replace(',', ".")
            } else {
                compact.replace(',', "")
            }
        }
        (false, true) => {
            if compact.matches(',').count() == 1 {
                compact.replace(',', ".")
            } else {
                return None;
            }
        }
        _ => compact,
    };
    let val = normalized.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

fn record_fingerprint(record: &[String]) -> String {
    let mut buf = String::new();
    for field in record {
        buf.push_str(&field.len().to_string());
        buf.push(':');
        buf.push_str(field);
        buf.push('|');
    }
    sha256_hex(buf.as_bytes())
}

fn sanitize_sample_cell(raw: &str) -> String {
    let single_line = raw.replace(['\r', '\n'], " ");
    let redacted = redact_secrets(single_line.trim());
    truncate_utf8_chars(&redacted, MAX_SAMPLE_CELL_CHARS)
}

fn format_number(val: f64) -> String {
    if !val.is_finite() {
        return "0".to_owned();
    }
    let normalized = if val.abs() < 1e-12 { 0.0 } else { val };
    if (normalized - normalized.round()).abs() < 1e-9 && normalized.abs() < 1e15 {
        return format!("{}", normalized.round() as i64);
    }
    let formatted = format!("{normalized:.4}");
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_owned()
}

fn truncate_utf8_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    if max_chars == 0 {
        return String::new();
    }
    let suffix = "…";
    let mut out = String::new();
    out.extend(text.chars().take(max_chars.saturating_sub(1)));
    out.push_str(suffix);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_bom_semicolon_quotes_crlf_duplicates_and_redacts() {
        let secret = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
        let csv = format!(
            "\u{feff}Дата;Описание;Сумма\r\n\
             2026-01-01;\"Кофе, круассан\";\"150,50\"\r\n\
             2026-01-02;\"Обед \"\"Бизнес\"\"\";349.50\r\n\
             2026-01-01;\"Кофе, круассан\";\"150,50\"\r\n\
             2026-01-03;\"токен {secret}\";100\r\n"
        );
        let summary = analyze_csv_bytes(csv.as_bytes(), "expenses.csv");
        assert_eq!(summary.delimiter, ';');
        assert_eq!(summary.row_count, 4);
        assert_eq!(summary.malformed_rows, 0);
        assert_eq!(summary.duplicate_rows, 1);
        let amount = &summary.columns[2];
        assert_eq!(amount.kind, CsvColumnKind::Number);
        assert_eq!(amount.non_empty, 4);
        assert!((amount.sum.unwrap() - 750.5).abs() < 1e-6);
        assert!((amount.min.unwrap() - 100.0).abs() < 1e-6);
        assert!((amount.max.unwrap() - 349.5).abs() < 1e-6);
        assert!((amount.avg.unwrap() - 187.625).abs() < 1e-6);

        let rendered = summary.render();
        assert!(!rendered.contains(&secret));
        assert!(rendered.chars().count() <= CSV_MAX_RENDER_CHARS);
        assert!(summary.sample_rows.len() <= CSV_MAX_SAMPLE_ROWS);
    }

    #[test]
    fn detects_tabs_malformed_rows_and_caps_samples() {
        let mut csv = String::from("a\tb\n");
        for i in 0..8 {
            csv.push_str(&format!("item{i}\t{i}\n"));
        }
        csv.push_str("broken_only_one_col\n");
        let summary = analyze_csv_bytes(csv.as_bytes(), "data.tsv");
        assert_eq!(summary.delimiter, '\t');
        assert_eq!(summary.row_count, 9);
        assert_eq!(summary.malformed_rows, 1);
        assert_eq!(summary.sample_rows.len(), CSV_MAX_SAMPLE_ROWS);
        assert_eq!(summary.columns[1].sum, Some(28.0));
    }
}
