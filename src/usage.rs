//! Exact per-`<harness>:<model>` token, cache, and latency extraction.
//!
//! Reads real token telemetry from native runtime transcripts (Claude Code
//! JSONL, Codex JSONL `token_count`, OpenCode JSON) and direct JSON streams
//! (Antigravity `stream-json`, external `constant-adapter-*` plugins) so every
//! `constant ask`, `constant replay`, and `constant apply` receipt surfaces
//! real input/output/cache-hit deltas without external API proxies.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::runtime::Runtime;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Token & prompt-cache usage for a single consultation or aggregated target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cache_read_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cache_creation_tokens: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub reasoning_tokens: u64,
}

impl TokenUsage {
    pub fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_read_tokens == 0
            && self.cache_creation_tokens == 0
            && self.reasoning_tokens == 0
    }

    /// Total billed prompt + completion tokens (`input + output + cache_read + cache_creation`).
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_creation_tokens)
    }

    /// Prompt cache hit rate (`cache_read / total_prompt_tokens * 100.0`).
    /// Returns `None` when no prompt tokens were recorded.
    pub fn cache_hit_pct(&self) -> Option<f64> {
        let prompt_total = self
            .input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_creation_tokens);
        if prompt_total == 0 {
            return None;
        }
        Some((self.cache_read_tokens as f64 / prompt_total as f64) * 100.0)
    }

    /// Saturating delta (`self - before`) used to isolate the exact tokens
    /// spent by a single headless invocation on a resumed native session.
    pub fn delta_since(&self, before: &Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_sub(before.input_tokens),
            output_tokens: self.output_tokens.saturating_sub(before.output_tokens),
            cache_read_tokens: self
                .cache_read_tokens
                .saturating_sub(before.cache_read_tokens),
            cache_creation_tokens: self
                .cache_creation_tokens
                .saturating_sub(before.cache_creation_tokens),
            reasoning_tokens: self
                .reasoning_tokens
                .saturating_sub(before.reasoning_tokens),
        }
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(other.cache_creation_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(other.reasoning_tokens);
    }

    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_creation_tokens": self.cache_creation_tokens,
            "total_tokens": self.total_tokens(),
        });
        if self.reasoning_tokens > 0 {
            out["reasoning_tokens"] = json!(self.reasoning_tokens);
        }
        if let Some(pct) = self.cache_hit_pct() {
            let rounded = (pct * 10.0).round() / 10.0;
            out["cache_hit_pct"] = json!(rounded);
        }
        out
    }

    /// Concise human display, e.g. `12.4k in / 1.1k out (82.3% cache)` or `420 in / 110 out`.
    pub fn format_short(&self) -> String {
        let total_in = self
            .input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_creation_tokens);
        let base = format!(
            "{} in / {} out",
            fmt_count(total_in),
            fmt_count(self.output_tokens)
        );
        if self.cache_read_tokens > 0
            && let Some(pct) = self.cache_hit_pct()
        {
            format!("{base} ({pct:.1}% cache)")
        } else {
            base
        }
    }
}

fn fmt_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Extract cumulative token usage directly from a native runtime session file
/// on disk (best-effort; returns `None` if unreadable or no usage records exist).
pub fn extract_from_native_session(rt: Runtime, path: &Path) -> Option<TokenUsage> {
    if !path.is_file() {
        return None;
    }
    match rt {
        Runtime::Claude => extract_claude_jsonl(&fs::read_to_string(path).ok()?),
        Runtime::Codex => codex_usage(crate::alembic::formats::rollout::lines(path).ok()?),
        Runtime::OpenCode => extract_opencode_json(&fs::read_to_string(path).ok()?),
        Runtime::Gemini | Runtime::Antigravity => None,
    }
}

/// Parse cumulative usage from a Claude Code `.jsonl` transcript.
/// Deduplicates streaming updates by `message.id` (taking the max counter per
/// message ID) so chunked assistant events are never double-counted.
pub fn extract_claude_jsonl(text: &str) -> Option<TokenUsage> {
    let mut by_msg_id: HashMap<String, TokenUsage> = HashMap::new();
    let mut anon = TokenUsage::default();
    let mut saw_any = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let usage_obj = v
            .get("message")
            .and_then(|m| m.get("usage"))
            .or_else(|| v.get("usage"));
        let Some(u) = usage_obj.and_then(extract_from_json_value) else {
            continue;
        };
        if u.is_empty() {
            continue;
        }
        saw_any = true;
        if let Some(msg_id) = v
            .get("message")
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let entry = by_msg_id.entry(msg_id.to_string()).or_default();
            entry.input_tokens = entry.input_tokens.max(u.input_tokens);
            entry.output_tokens = entry.output_tokens.max(u.output_tokens);
            entry.cache_read_tokens = entry.cache_read_tokens.max(u.cache_read_tokens);
            entry.cache_creation_tokens =
                entry.cache_creation_tokens.max(u.cache_creation_tokens);
            entry.reasoning_tokens = entry.reasoning_tokens.max(u.reasoning_tokens);
        } else {
            anon.add_assign(&u);
        }
    }

    if !saw_any {
        return None;
    }
    // When message-ID-keyed records are present, prefer them strictly so
    // anonymous summary frames don't double-count turn usage (F-021c).
    let mut total = if by_msg_id.is_empty() {
        anon
    } else {
        TokenUsage::default()
    };
    for u in by_msg_id.values() {
        total.add_assign(u);
    }
    (!total.is_empty()).then_some(total)
}

/// Parse cumulative usage from a Codex `.jsonl` rollout transcript.
/// Prefers the latest `payload.info.total_token_usage` snapshot (exact session
/// cumulative meter) and falls back to summing `last_token_usage` frames.
pub fn extract_codex_jsonl(text: &str) -> Option<TokenUsage> {
    codex_usage(text.lines().map(Ok))
}

fn codex_usage<S: AsRef<str>>(
    lines: impl Iterator<Item = std::io::Result<S>>,
) -> Option<TokenUsage> {
    let mut last_total: Option<TokenUsage> = None;
    let mut summed_last = TokenUsage::default();
    let mut saw_last = false;

    for line in lines {
        let line = line.ok()?;
        let trimmed = line.as_ref().trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if v.get("type").and_then(Value::as_str) != Some("event_msg") {
            continue;
        }
        let Some(payload) = v.get("payload") else {
            continue;
        };
        if payload.get("type").and_then(Value::as_str) != Some("token_count") {
            continue;
        }
        let info = payload.get("info").unwrap_or(payload);
        if let Some(tot) = info
            .get("total_token_usage")
            .and_then(extract_from_json_value)
            && !tot.is_empty()
        {
            last_total = Some(tot);
            continue;
        }
        if let Some(delta) = info
            .get("last_token_usage")
            .and_then(extract_from_json_value)
            && !delta.is_empty()
        {
            saw_last = true;
            summed_last.add_assign(&delta);
        }
    }

    last_total.or_else(|| (saw_last && !summed_last.is_empty()).then_some(summed_last))
}

/// Parse cumulative usage from an OpenCode 1.x or 2.x export JSON document.
pub fn extract_opencode_json(text: &str) -> Option<TokenUsage> {
    let v: Value = serde_json::from_str(text).ok()?;
    let mut total = TokenUsage::default();
    let mut saw_any = false;
    if let Some(messages) = v.get("messages").and_then(Value::as_array) {
        for msg in messages {
            if let Some(tokens) = msg
                .get("info")
                .and_then(|i| i.get("tokens"))
                .and_then(extract_from_json_value)
                && !tokens.is_empty()
            {
                saw_any = true;
                total.add_assign(&tokens);
            }
        }
    }
    if saw_any && !total.is_empty() {
        return Some(total);
    }
    // OpenCode 2.x stores cumulative session usage at top-level `info.tokens`.
    v.get("info")
        .and_then(|i| i.get("tokens"))
        .and_then(extract_from_json_value)
        .filter(|u| !u.is_empty())
}

/// Parse a flexible token usage JSON object returned by Antigravity NDJSON,
/// external `constant-adapter-*` plugins, Claude/Codex/OpenCode records, or
/// OpenAI/Anthropic-compatible envelopes.
pub fn extract_from_json_value(v: &Value) -> Option<TokenUsage> {
    let obj = v.as_object()?;
    let u64_of = |keys: &[&str]| -> u64 {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_u64))
            .unwrap_or(0)
    };
    let raw_input = u64_of(&[
        "input_tokens",
        "prompt_tokens",
        "input",
        "promptTokenCount",
        "uncached_input_tokens",
    ]);
    let output_tokens = u64_of(&[
        "output_tokens",
        "completion_tokens",
        "output",
        "candidatesTokenCount",
    ]);
    let mut cache_read_tokens = u64_of(&[
        "cache_read_tokens",
        "cache_read_input_tokens",
        "cached_input_tokens",
        "cached_tokens",
        "cachedContentTokenCount",
    ]);
    let nested_openai_cached = obj
        .get("prompt_tokens_details")
        .or_else(|| obj.get("input_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64);
    if cache_read_tokens == 0
        && let Some(c) = nested_openai_cached
    {
        cache_read_tokens = c;
    }
    let mut cache_creation_tokens = u64_of(&[
        "cache_creation_tokens",
        "cache_creation_input_tokens",
        "cache_write_tokens",
    ]);
    if let Some(cache) = obj.get("cache").and_then(Value::as_object) {
        if cache_read_tokens == 0 {
            cache_read_tokens = cache.get("read").and_then(Value::as_u64).unwrap_or(0);
        }
        if cache_creation_tokens == 0 {
            cache_creation_tokens = cache.get("write").and_then(Value::as_u64).unwrap_or(0);
        }
    }
    // Gemini (`promptTokenCount` + `cachedContentTokenCount`), OpenAI Chat
    // Completions (`prompt_tokens` + `cached_tokens` / `prompt_tokens_details.cached_tokens`),
    // and OpenAI Responses / Codex (`input_tokens` + `cached_input_tokens` /
    // `cached_tokens` / `input_tokens_details.cached_tokens`) report cached
    // reads INSIDE the total input/prompt count; subtract cached reads in one
    // place so `total_tokens()` and `cache_hit_pct()` never 2x-inflate (F-021b).
    // Anthropic's `cache_read_input_tokens` and OpenCode's `cache.read` are
    // already excluded from `input_tokens` / `input`.
    let input_includes_cached = obj.contains_key("cachedContentTokenCount")
        || obj.contains_key("cached_input_tokens")
        || nested_openai_cached.is_some()
        || ((obj.contains_key("prompt_tokens") || obj.contains_key("input_tokens"))
            && obj.contains_key("cached_tokens"));
    let input_tokens = if input_includes_cached {
        raw_input.saturating_sub(cache_read_tokens)
    } else {
        raw_input
    };
    let reasoning_tokens = u64_of(&[
        "reasoning_tokens",
        "reasoning_output_tokens",
        "reasoning",
        "thoughtsTokenCount",
    ]);

    let usage = TokenUsage {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_creation_tokens,
        reasoning_tokens,
    };
    (!usage.is_empty()).then_some(usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_jsonl_deduplicates_streaming_usage_by_message_id() {
        let log = r#"{"type":"assistant","message":{"id":"msg_1","usage":{"input_tokens":100,"output_tokens":10,"cache_read_input_tokens":900,"cache_creation_input_tokens":50}}}
{"type":"assistant","message":{"id":"msg_1","usage":{"input_tokens":100,"output_tokens":45,"cache_read_input_tokens":900,"cache_creation_input_tokens":50}}}
{"type":"assistant","message":{"id":"msg_2","usage":{"input_tokens":200,"output_tokens":80,"cache_read_input_tokens":1200,"cache_creation_input_tokens":0}}}
"#;
        let u = extract_claude_jsonl(log).expect("usage extracted");
        assert_eq!(u.input_tokens, 300);
        assert_eq!(u.output_tokens, 125);
        assert_eq!(u.cache_read_tokens, 2100);
        assert_eq!(u.cache_creation_tokens, 50);
        // 2100 / (300 + 2100 + 50) = 85.7%
        let pct = u.cache_hit_pct().unwrap();
        assert!((pct - 85.71).abs() < 0.2, "got {pct}");
    }

    #[test]
    fn codex_jsonl_extracts_latest_total_without_double_counting_cached() {
        let log = r#"{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":800,"output_tokens":120,"reasoning_output_tokens":40}}}}
{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":2500,"cached_input_tokens":2000,"output_tokens":300,"reasoning_output_tokens":90}}}}
"#;
        let u = extract_codex_jsonl(log).expect("usage extracted");
        assert_eq!(u.input_tokens, 500);
        assert_eq!(u.cache_read_tokens, 2000);
        assert_eq!(u.output_tokens, 300);
        assert_eq!(u.reasoning_tokens, 90);
        assert_eq!(u.total_tokens(), 2800);
        assert!((u.cache_hit_pct().unwrap() - 80.0).abs() < 0.1);
    }

    #[test]
    fn opencode_and_delta_math_work() {
        let doc = r#"{"messages":[{"info":{"tokens":{"input":400,"output":90,"reasoning":20,"cache":{"read":1600,"write":100}}}}]}"#;
        let after = extract_opencode_json(doc).expect("opencode usage");
        let before = TokenUsage {
            input_tokens: 100,
            output_tokens: 20,
            cache_read_tokens: 600,
            cache_creation_tokens: 0,
            reasoning_tokens: 0,
        };
        let d = after.delta_since(&before);
        assert_eq!(d.input_tokens, 300);
        assert_eq!(d.output_tokens, 70);
        assert_eq!(d.cache_read_tokens, 1000);
        assert_eq!(d.cache_creation_tokens, 100);
        assert_eq!(d.reasoning_tokens, 20);
        assert!(d.format_short().contains("cache"));
    }

    #[test]
    fn gemini_and_openai_cached_tokens_do_not_double_count_total() {
        let gemini = serde_json::json!({
            "promptTokenCount": 1000,
            "cachedContentTokenCount": 800,
            "candidatesTokenCount": 100
        });
        let u = extract_from_json_value(&gemini).expect("gemini usage");
        assert_eq!(u.input_tokens, 200);
        assert_eq!(u.cache_read_tokens, 800);
        assert_eq!(u.output_tokens, 100);
        assert_eq!(u.total_tokens(), 1100);
        assert!((u.cache_hit_pct().unwrap() - 80.0).abs() < 0.1);

        let openai = serde_json::json!({
            "prompt_tokens": 2000,
            "cached_tokens": 1500,
            "completion_tokens": 200
        });
        let u2 = extract_from_json_value(&openai).expect("openai usage");
        assert_eq!(u2.input_tokens, 500);
        assert_eq!(u2.cache_read_tokens, 1500);
        assert_eq!(u2.total_tokens(), 2200);

        // Claude summary record without message.id should not double-count message-id rows.
        let claude = r#"{"type":"assistant","message":{"id":"msg_1","usage":{"input_tokens":100,"output_tokens":40}}}
{"type":"summary","usage":{"input_tokens":100,"output_tokens":40}}
"#;
        let u3 = extract_claude_jsonl(claude).expect("claude usage");
        assert_eq!(u3.input_tokens, 100);
        assert_eq!(u3.output_tokens, 40);

        // OpenAI nested `prompt_tokens_details.cached_tokens` & Responses `input_tokens + cached_tokens`
        let openai_nested = serde_json::json!({
            "prompt_tokens": 1000,
            "completion_tokens": 150,
            "prompt_tokens_details": { "cached_tokens": 700 }
        });
        let u4 = extract_from_json_value(&openai_nested).expect("nested openai usage");
        assert_eq!(u4.input_tokens, 300);
        assert_eq!(u4.cache_read_tokens, 700);
        assert_eq!(u4.total_tokens(), 1150);

        let responses = serde_json::json!({
            "input_tokens": 1000,
            "output_tokens": 100,
            "cached_tokens": 600
        });
        let u5 = extract_from_json_value(&responses).expect("responses usage");
        assert_eq!(u5.input_tokens, 400);
        assert_eq!(u5.cache_read_tokens, 600);
        assert_eq!(u5.total_tokens(), 1100);
    }

    #[test]
    fn opencode_v2_top_level_tokens_and_v1_per_message_tokens_both_extract() {
        let v2 = r#"{
            "info": {
                "id": "ses_v2demo",
                "tokens": { "input": 320, "output": 85, "reasoning": 40, "cache": { "read": 600, "write": 25 } }
            },
            "messages": [
                { "id": "msg_1", "type": "user", "text": "hello" }
            ]
        }"#;
        let u2 = extract_opencode_json(v2).expect("opencode 2.x usage");
        assert_eq!(u2.input_tokens, 320);
        assert_eq!(u2.output_tokens, 85);
        assert_eq!(u2.reasoning_tokens, 40);
        assert_eq!(u2.cache_read_tokens, 600);
        assert_eq!(u2.cache_creation_tokens, 25);

        let v1 = r#"{
            "info": { "id": "ses_v1demo" },
            "messages": [
                { "info": { "tokens": { "input": 100, "output": 20, "cache": { "read": 50, "write": 10 } } } },
                { "info": { "tokens": { "input": 150, "output": 30, "cache": { "read": 75, "write": 0 } } } }
            ]
        }"#;
        let u1 = extract_opencode_json(v1).expect("opencode 1.x usage");
        assert_eq!(u1.input_tokens, 250);
        assert_eq!(u1.output_tokens, 50);
        assert_eq!(u1.cache_read_tokens, 125);
        assert_eq!(u1.cache_creation_tokens, 10);
    }
}
