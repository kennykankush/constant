//! Conservative evidence parsing. Preserve exact inputs in the redacted
//! Dry Master. Compare digests here, never reconstruct or execute a command.
use crate::alembic::{self, sha256};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::LazyLock;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Check {
    pub family: String,
    pub fingerprint: String,
    pub directory_sha256: String,
    pub environment_sha256: Option<String>,
    pub tests: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResultKind {
    Failed,
    Passed,
    NoTests,
    Conflicting,
    Unknown,
}

pub(crate) fn check(name: &str, args: &Value, cwd: &Path) -> Option<Check> {
    if !matches!(
        name.to_ascii_lowercase().as_str(),
        "bash" | "shell" | "exec_command" | "run_command" | "shell_command" | "terminal"
    ) {
        return None;
    }
    let command = args
        .as_str()
        .or_else(|| {
            ["command", "cmd", "CommandLine"]
                .iter()
                .find_map(|k| args.get(k)?.as_str())
        })?
        .trim();
    // An aggregate shell exit status does not verify the individual commands.
    if command.is_empty()
        || command.contains(['\n', '\r', ';', '|', '&', '>', '<', '\u{60}', '$'])
        || command.contains("[redacted")
        || !crate::hook::is_verifier_tool_call(name, args)
    {
        return None;
    }
    let mut parts = command.split_whitespace().peekable();
    let mut assignments = Vec::new();
    while let Some(token) = parts.next_if(|s| s.contains('=') && !s.starts_with('-')) {
        assignments.push(token);
    }
    let exe = Path::new(parts.next()?).file_name()?.to_str()?;
    if !exe
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        return None;
    }
    let words = parts.collect::<Vec<_>>();
    let tests = matches!(
        exe,
        "pytest" | "jest" | "vitest" | "phpunit" | "rspec" | "playwright"
    ) || words.iter().any(|w| {
        matches!(
            *w,
            "test" | "tests" | "nextest" | "pytest" | "jest" | "vitest" | "unittest" | "playwright"
        )
    }) || words.iter().any(|w| w.starts_with("test:"));
    let family = if tests {
        format!("{exe} test")
    } else {
        format!("{exe} check")
    };
    let mut dirs = Vec::new();
    let mut env = Vec::new();
    for k in [
        "cwd",
        "workdir",
        "working_directory",
        "work_dir",
        "workDir",
        "WorkingDir",
        "workingDirectory",
        "Cwd",
        "WorkingDirectory",
        "directory",
    ] {
        if let Some(v) = args.get(k) {
            dirs.push((k, v))
        }
    }
    for k in [
        "env",
        "environment",
        "env_vars",
        "envVars",
        "Environment",
        "env_variables",
        "environment_variables",
        "Env",
    ] {
        if let Some(v) = args.get(k) {
            env.push((k, v))
        }
    }
    let directory = serde_json::to_string(&(cwd, dirs)).ok()?;
    if directory.contains("[redacted") {
        return None;
    }
    let directory_sha256 = sha256::hex(&directory);
    let environment_sha256 = if assignments.is_empty() && env.is_empty() {
        None
    } else {
        let data = serde_json::to_string(&(assignments, env)).ok()?;
        if data.contains("[redacted") {
            return None;
        }
        Some(sha256::hex(&data))
    };
    // Preserve quoting, argument order, selectors, workspace filters and flags.
    // A false miss is safer than conflating two distinct checks.
    let options = args.as_object().map(|o| {
        o.iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "command"
                        | "cmd"
                        | "CommandLine"
                        | "description"
                        | "timeout"
                        | "timeout_ms"
                        | "yield_time_ms"
                        | "max_output_tokens"
                        | "justification"
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    });
    let encoded_options = serde_json::to_string(&options).ok()?;
    if encoded_options.contains("[redacted") {
        return None;
    }
    let fingerprint = sha256::hex_bytes(
        &serde_json::to_vec(&(
            command,
            &directory_sha256,
            &environment_sha256,
            encoded_options,
        ))
        .ok()?,
    );
    Some(Check {
        family,
        fingerprint,
        directory_sha256,
        environment_sha256,
        tests,
    })
}

pub(crate) fn output_text(value: &Value) -> String {
    if let Some(s) = value.as_str() {
        return s.to_owned();
    }
    if let Some(a) = value.as_array() {
        return a.iter().map(output_text).collect::<Vec<_>>().join("\n");
    }
    [
        "stdout", "stderr", "output", "text", "content", "error", "message", "result",
    ]
    .iter()
    .filter_map(|k| value.get(k))
    .map(output_text)
    .collect::<Vec<_>>()
    .join("\n")
}

static PASSED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(\d+)\s+(?:tests?\s+)?passed\b").unwrap());
static FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)\b[1-9]\d*\s+(?:tests?\s+)?(?:failed|errors?)\b|(?:^|\n)\s*(?:error(?:\[|:)|failed\b|traceback |fail\s)|test result:\s*failed|panicked at|assertion failed|exit (?:code|status):?\s*[1-9]").unwrap()
});
static EMPTY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:no (?:matching )?tests? (?:ran|found|collected)|ran 0 tests|running 0 tests|0 tests? collected|no test files)\b").unwrap()
});
static NEGATIVE_EDIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:failed|failure|denied|not found|not updated|not modified|not successful|no changes|not ok|did not match|rejected|cancelled|canceled|not applied|unable to|timed out|unchanged)\b").unwrap()
});

fn flags(value: &Value) -> (bool, bool) {
    let code = value
        .get("exit_code")
        .or_else(|| value.get("exitCode"))
        .or_else(|| value.get("exit_status"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
    let failed = code.is_some_and(|c| c != 0)
        || ["is_error", "isError", "timed_out", "timedOut"]
            .iter()
            .any(|k| value[*k] == true)
        || ["success", "ok", "applied"]
            .iter()
            .any(|k| value[*k] == false)
        || value
            .get("error")
            .is_some_and(|e| !e.is_null() && e != false && e != "")
        || matches!(
            value["status"].as_str(),
            Some("error" | "failed" | "failure" | "timeout")
        );
    let success = code == Some(0)
        || value["success"] == true
        || value["ok"] == true
        || value["applied"] == true;
    (failed, success)
}

pub(crate) fn edit_succeeded(failed: bool, output: &Value) -> bool {
    let (bad, ok) = flags(output);
    let text = output_text(output).to_ascii_lowercase();
    !failed
        && !bad
        && !NEGATIVE_EDIT.is_match(&text)
        && !FAILURE.is_match(&text)
        && (ok
            || [
                "ok", "done", "updated", "modified", "applied", "wrote", "fixed", "created",
                "success", "patched", "replaced", "edited", "saved",
            ]
            .iter()
            .any(|v| text.split(|c: char| !c.is_alphanumeric()).any(|w| w == *v)))
}

pub(crate) fn classify(check: &Check, failed: bool, output: &Value) -> ResultKind {
    let text = output_text(output);
    let (bad, ok) = flags(output);
    let lower = text.to_ascii_lowercase();
    let counts = PASSED
        .captures_iter(&text)
        .filter_map(|cap| cap[1].parse::<u64>().ok())
        .collect::<Vec<_>>();
    let positive = counts.iter().any(|n| *n > 0)
        || text
            .lines()
            .any(|s| s.starts_with("ok  \t") || s.starts_with("ok\t"))
        || (lower.contains("ran ")
            && lower.contains(" test")
            && lower.lines().any(|l| l.trim() == "ok")
            && !EMPTY.is_match(&text));
    let zero = counts.contains(&0) || EMPTY.is_match(&text);
    let negative = failed
        || bad
        || FAILURE.is_match(&text)
        || lower
            .lines()
            .any(|line| line.trim_end().ends_with("... failed"))
        || lower.contains("process exited with code 1");
    if negative {
        if positive && (lower.contains("test result: ok") || (!bad && !failed)) {
            return ResultKind::Conflicting;
        }
        return ResultKind::Failed;
    }
    if lower.contains("timed out")
        || lower.contains("timeout exceeded")
        || lower.contains("[truncated")
        || lower.contains("cancelled")
        || lower.contains("canceled")
    {
        return ResultKind::Unknown;
    }
    if check.tests {
        if positive && !zero {
            ResultKind::Passed
        } else if zero {
            ResultKind::NoTests
        } else {
            ResultKind::Unknown
        }
    } else if ok
        || lower.contains("exit code: 0")
        || lower.contains("finished ")
        || lower.contains("build succeeded")
    {
        ResultKind::Passed
    } else {
        ResultKind::Unknown
    }
}

pub(crate) fn safe_path(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("[redacted")
        && !s.chars().any(char::is_control)
        && alembic::redact_text(s).1 == 0
}

pub const MAX_EVIDENCE_TEST_IDS: usize = 4_096;

pub(crate) fn deserialize_bounded_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedSeqVisitor<T, const MAX: usize>(std::marker::PhantomData<T>);
    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for BoundedSeqVisitor<T, MAX>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "a JSON array with at most {MAX} elements")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX).min(1024));
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::custom(format!(
                        "array cardinality exceeds hard limit ({MAX} elements)"
                    )));
                }
                out.push(item);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedSeqVisitor::<T, MAX>(std::marker::PhantomData))
}

fn deserialize_bounded_test_ids<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<D, String, MAX_EVIDENCE_TEST_IDS>(deserializer)
}

/// Named tests give stronger evidence than aggregate exit status. Keep their
/// digests rather than embedding test arguments or failure text in a chip.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tests {
    pub passed: Option<u64>,
    pub failed: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_bounded_test_ids")]
    pub passed_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_bounded_test_ids")]
    pub failed_ids: Vec<String>,
    #[serde(default)]
    pub names_truncated: bool,
}

static FAILED_COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(\d+)\s+(?:tests?\s+)?failed\b").unwrap());
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?m)^(?:test\s+([^\s]+)\s+\.\.\.\s+(ok|FAILED)|([^\s]+::[^\s]+)\s+(PASSED|FAILED))(?:\s|$)"
).unwrap()
});

impl Tests {
    pub(crate) fn parse(value: &Value, required: &[String]) -> Self {
        let text = output_text(value);
        let count = |re: &Regex| {
            re.captures_iter(&text)
                .filter_map(|c| c[1].parse::<u64>().ok())
                .reduce(u64::saturating_add)
        };
        let mut tests = Self {
            passed: count(&PASSED),
            failed: count(&FAILED_COUNT),
            ..Self::default()
        };
        for hit in NAMED.captures_iter(&text) {
            let offset = if hit.get(1).is_some() { 1 } else { 3 };
            let failed = &hit[offset + 1] == "FAILED";
            // Do not fill the identity budget with unrelated successes.
            if !failed && required.is_empty() {
                continue;
            }
            if hit[offset].contains("[redacted") {
                tests.names_truncated = true;
                break;
            }
            let digest = sha256::hex(&hit[offset]);
            if failed {
                if tests.failed_ids.len() >= 64 {
                    tests.names_truncated = true;
                    break;
                }
                tests.failed_ids.push(digest);
            } else if required.contains(&digest) && !tests.passed_ids.contains(&digest) {
                tests.passed_ids.push(digest);
            }
        }
        tests
    }

    pub(crate) fn covers(&self, initial: &Self) -> bool {
        !initial.names_truncated
            && !self.names_truncated
            && self.failed_ids.is_empty()
            && initial
                .failed_ids
                .iter()
                .all(|id| self.passed_ids.contains(id))
    }
}
