//! Bounded live stdout/stderr streaming, ANSI stripping, secret redaction,
//! and ring buffering for `run_command_live`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use crate::security::redact_secrets;

pub const COMMAND_STREAM_QUEUE_CAP: usize = 64;
pub const COMMAND_CHUNK_MAX_BYTES: usize = 4 * 1024;
pub const COMMAND_CHUNK_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
pub const COMMAND_MAX_LINE_BYTES: usize = 16 * 1024;
pub const COMMAND_UI_RING_MAX_LINES: usize = 600;
pub const COMMAND_UI_RING_MAX_BYTES: usize = 24 * 1024;

/// Output stream source for a live command chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pipe {
    Stdout,
    Stderr,
}

/// Sanitized live output chunk emitted while a command is still running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandChunk {
    pub turn: u64,
    pub call: String,
    pub seq: u64,
    pub pipe: Pipe,
    pub safe_text: String,
    pub dropped: usize,
}

/// Non-blocking bounded sink for live command chunks.
///
/// Full queues drop chunks and increment `dropped` so slow UI consumers never block
/// pipe draining or process cancellation.
#[derive(Clone)]
pub struct CommandSink {
    tx: mpsc::Sender<CommandChunk>,
    turn: u64,
    call: String,
    next_seq: Arc<AtomicU64>,
    dropped: Arc<AtomicUsize>,
}

impl CommandSink {
    pub fn new(tx: mpsc::Sender<CommandChunk>, turn: u64, call: impl Into<String>) -> Self {
        Self {
            tx,
            turn,
            call: call.into(),
            next_seq: Arc::new(AtomicU64::new(1)),
            dropped: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn try_emit(&self, pipe: Pipe, safe_text: String) {
        if safe_text.is_empty() {
            return;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let dropped_now = self.dropped.load(Ordering::Relaxed);
        let chunk = CommandChunk {
            turn: self.turn,
            call: self.call.clone(),
            seq,
            pipe,
            safe_text,
            dropped: dropped_now,
        };
        if self.tx.try_send(chunk).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dropped_count(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Create a bounded live chunk channel sized to [`COMMAND_STREAM_QUEUE_CAP`].
pub fn command_stream_channel(
    turn: u64,
    call: impl Into<String>,
) -> (CommandSink, mpsc::Receiver<CommandChunk>) {
    let (tx, rx) = mpsc::channel(COMMAND_STREAM_QUEUE_CAP);
    (CommandSink::new(tx, turn, call), rx)
}

/// Bounded UI ring buffer keeping at most 600 lines / 24 KiB plus the latest diagnostic line.
#[derive(Debug, Clone, Default)]
pub struct CommandRing {
    lines: VecDeque<String>,
    total_bytes: usize,
    last_diagnostic: Option<String>,
    dropped_lines: usize,
}

impl CommandRing {
    pub fn push_chunk(&mut self, safe_text: &str) {
        for raw_line in safe_text.lines() {
            let line = raw_line.to_owned();
            if !line.trim().is_empty() {
                self.last_diagnostic = Some(line.clone());
            }
            self.total_bytes = self.total_bytes.saturating_add(line.len());
            self.lines.push_back(line);
            while self.lines.len() > COMMAND_UI_RING_MAX_LINES
                || self.total_bytes > COMMAND_UI_RING_MAX_BYTES
            {
                if let Some(removed) = self.lines.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.len());
                    self.dropped_lines = self.dropped_lines.saturating_add(1);
                } else {
                    break;
                }
            }
        }
    }

    pub fn lines(&self) -> &VecDeque<String> {
        &self.lines
    }

    pub fn last_diagnostic(&self) -> Option<&str> {
        self.last_diagnostic.as_deref()
    }

    pub fn dropped_lines(&self) -> usize {
        self.dropped_lines
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

/// Stateful streaming decoder/sanitizer handling split UTF-8, split ANSI sequences,
/// CRLF normalization, binary suppression, >16 KiB single-line hiding, and secret redaction.
pub struct StreamingSanitizer {
    utf8_tail: Vec<u8>,
    ansi_state: AnsiState,
    pending_cr: bool,
    line_buf: String,
    hide_current_line: bool,
    hidden_line_bytes: usize,
    ready_out: String,
    last_flush: Instant,
}

impl Default for StreamingSanitizer {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSanitizer {
    pub fn new() -> Self {
        Self {
            utf8_tail: Vec::new(),
            ansi_state: AnsiState::Normal,
            pending_cr: false,
            line_buf: String::new(),
            hide_current_line: false,
            hidden_line_bytes: 0,
            ready_out: String::new(),
            last_flush: Instant::now(),
        }
    }

    /// Feed raw bytes from a pipe read and return a flushed safe chunk when complete lines
    /// exceed [`COMMAND_CHUNK_MAX_BYTES`] or [`COMMAND_CHUNK_FLUSH_INTERVAL`].
    pub fn push_bytes(&mut self, bytes: &[u8], now: Instant) -> Option<String> {
        self.utf8_tail.extend_from_slice(bytes);
        let mut decoded = String::new();
        loop {
            match std::str::from_utf8(&self.utf8_tail) {
                Ok(valid) => {
                    decoded.push_str(valid);
                    self.utf8_tail.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(prefix) = std::str::from_utf8(&self.utf8_tail[..valid_up_to]) {
                            decoded.push_str(prefix);
                        }
                        self.utf8_tail.drain(..valid_up_to);
                    }
                    if let Some(error_len) = err.error_len() {
                        // Invalid UTF-8 byte sequence (not an incomplete trailing sequence).
                        self.utf8_tail.drain(..error_len);
                        decoded.push('\u{FFFD}');
                    } else {
                        // Wait for remaining UTF-8 bytes in the next read.
                        break;
                    }
                }
            }
        }
        self.push_str(&decoded);
        if self.ready_out.len() >= COMMAND_CHUNK_MAX_BYTES
            || (!self.ready_out.is_empty()
                && now.duration_since(self.last_flush) >= COMMAND_CHUNK_FLUSH_INTERVAL)
        {
            self.last_flush = now;
            return Some(std::mem::take(&mut self.ready_out));
        }
        None
    }

    /// Flush any remaining line buffer on EOF (never leaking binary/oversized/raw secrets).
    pub fn finish(&mut self) -> Option<String> {
        if !self.utf8_tail.is_empty() {
            self.utf8_tail.clear();
            self.push_char('\u{FFFD}');
        }
        if self.pending_cr {
            self.pending_cr = false;
            self.commit_line();
        } else if self.hide_current_line || !self.line_buf.is_empty() {
            self.commit_line();
        }
        if self.ready_out.is_empty() {
            None
        } else {
            self.last_flush = Instant::now();
            Some(std::mem::take(&mut self.ready_out))
        }
    }

    /// Flush only already-complete sanitized lines when the chunk interval has elapsed.
    ///
    /// Never finishes the stream and never drains `line_buf` or `utf8_tail`: an incomplete
    /// line (including a partial secret) stays buffered until a newline or EOF arrives.
    pub fn flush_ready(&mut self, now: Instant) -> Option<String> {
        if self.ready_out.is_empty()
            || now.saturating_duration_since(self.last_flush) < COMMAND_CHUNK_FLUSH_INTERVAL
        {
            return None;
        }
        self.last_flush = now;
        Some(std::mem::take(&mut self.ready_out))
    }

    fn push_str(&mut self, text: &str) {
        for ch in text.chars() {
            self.push_char(ch);
        }
    }

    fn push_char(&mut self, ch: char) {
        match self.ansi_state {
            AnsiState::Normal => {
                if ch == '\x1b' {
                    self.ansi_state = AnsiState::Esc;
                    return;
                }
            }
            AnsiState::Esc => {
                self.ansi_state = match ch {
                    '[' => AnsiState::Csi,
                    ']' => AnsiState::Osc,
                    _ => AnsiState::Normal,
                };
                return;
            }
            AnsiState::Csi => {
                if ('@'..='~').contains(&ch) {
                    self.ansi_state = AnsiState::Normal;
                }
                return;
            }
            AnsiState::Osc => {
                if ch == '\x07' {
                    self.ansi_state = AnsiState::Normal;
                } else if ch == '\x1b' {
                    self.ansi_state = AnsiState::OscEsc;
                }
                return;
            }
            AnsiState::OscEsc => {
                self.ansi_state = if ch == '\\' {
                    AnsiState::Normal
                } else {
                    AnsiState::Osc
                };
                return;
            }
        }

        if self.pending_cr {
            self.pending_cr = false;
            if ch == '\n' {
                self.commit_line();
                return;
            }
            self.commit_line();
        }

        match ch {
            '\r' => {
                self.pending_cr = true;
            }
            '\n' => {
                self.commit_line();
            }
            '\0' => {
                self.hide_current_line = true;
                self.hidden_line_bytes = self.hidden_line_bytes.saturating_add(1);
                self.line_buf.clear();
            }
            c if c.is_control() && c != '\t' => {}
            c => {
                if self.hide_current_line {
                    self.hidden_line_bytes = self.hidden_line_bytes.saturating_add(c.len_utf8());
                } else if self.line_buf.len().saturating_add(c.len_utf8()) > COMMAND_MAX_LINE_BYTES
                {
                    self.hide_current_line = true;
                    self.hidden_line_bytes = self
                        .line_buf
                        .len()
                        .saturating_add(c.len_utf8());
                    self.line_buf.clear();
                } else {
                    self.line_buf.push(c);
                }
            }
        }
    }

    fn commit_line(&mut self) {
        if self.hide_current_line {
            let hidden = self.hidden_line_bytes;
            self.hide_current_line = false;
            self.hidden_line_bytes = 0;
            self.line_buf.clear();
            self.ready_out
                .push_str(&format!("[длинная или бинарная строка скрыта ({hidden} Б)]\n"));
        } else {
            let raw = std::mem::take(&mut self.line_buf);
            let safe = redact_secrets(&raw);
            self.ready_out.push_str(&safe);
            self.ready_out.push('\n');
        }
    }
}

/// Captured live pipe summary distinguishing read errors from clean EOF.
#[derive(Debug, Default)]
pub struct LivePipeCapture {
    pub bytes: Vec<u8>,
    pub total_bytes: usize,
    pub read_error: Option<String>,
}

/// Drain a pipe completely until EOF, forwarding sanitized chunks to `sink` before process exit
/// while retaining bounded bytes for the final model summary.
pub async fn drain_pipe_live<R: AsyncRead + Unpin>(
    mut reader: R,
    pipe: Pipe,
    max_capture_bytes: usize,
    sink: Option<CommandSink>,
) -> LivePipeCapture {
    let mut cap = LivePipeCapture::default();
    let mut sanitizer = StreamingSanitizer::new();
    let mut buf = [0u8; 4096];

    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                cap.total_bytes = cap.total_bytes.saturating_add(n);
                let remaining = max_capture_bytes.saturating_sub(cap.bytes.len());
                if remaining > 0 {
                    let take = remaining.min(n);
                    cap.bytes.extend_from_slice(&slice[..take]);
                }
                if let Some(ref s) = sink
                    && let Some(chunk) = sanitizer.push_bytes(slice, Instant::now())
                {
                    s.try_emit(pipe, chunk);
                }
            }
            Err(err) => {
                cap.read_error = Some(err.to_string());
                break;
            }
        }
    }

    if let Some(ref s) = sink
        && let Some(tail) = sanitizer.finish()
    {
        s.try_emit(pipe, tail);
    }
    cap
}
