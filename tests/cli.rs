//! End-to-end CLI regression tests.
//!
//! Each test runs the built `constant` binary as a subprocess with
//! `CODEX_HOME`/`CLAUDE_HOME`/`HOME` pointed at a per-test tempdir, so they never
//! touch the real session stores and never race on env (each process gets its
//! own). The conversation source is a hand-written neutral IR fixture (a
//! supported source format), so the tests don't depend on the native codex/claude
//! on-disk shapes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_constant");

fn tmpdir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    // PID + nanos + counter so a reused PID from a prior run can't collide with a
    // stale directory (which would break the "wrote nothing" assertions).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "constant-cli-test-{}-{}-{}",
        std::process::id(),
        nanos,
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Seed a valid Codex 0.167–0.177 `state_5.sqlite` registry inside `<dir>/codex`
/// for tests that legitimately carry/restore/relay `--to codex` (P1-18).
fn seed_codex_registry(dir: &Path) {
    let codex_dir = dir.join("codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    let conn = rusqlite::Connection::open(codex_dir.join("state_5.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS threads (
            id TEXT PRIMARY KEY,
            rollout_path TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            source TEXT NOT NULL,
            model_provider TEXT NOT NULL,
            cwd TEXT NOT NULL,
            title TEXT NOT NULL,
            sandbox_policy TEXT NOT NULL,
            approval_mode TEXT NOT NULL,
            tokens_used INTEGER NOT NULL DEFAULT 0,
            has_user_event INTEGER NOT NULL DEFAULT 0,
            archived INTEGER NOT NULL DEFAULT 0,
            git_branch TEXT,
            cli_version TEXT NOT NULL,
            first_user_message TEXT NOT NULL,
            memory_mode TEXT NOT NULL DEFAULT 'enabled',
            preview TEXT NOT NULL DEFAULT ''
        );",
    )
    .unwrap();
}

/// A minimal neutral IR conversation with a known origin runtime, so `carry` can
/// re-hydrate it and label the trail.
fn ir_fixture(dir: &Path) -> PathBuf {
    ir_fixture_named(dir, "fixture.json", "fixture-0001", "hello from the fixture")
}

fn ir_fixture_named(dir: &Path, file: &str, id: &str, text: &str) -> PathBuf {
    let path = dir.join(file);
    let ir = format!(
        r#"{{
  "ir_version": "transession/v1",
  "metadata": {{
    "session_id": "{id}",
    "source_format": "codex",
    "cwd": "/tmp/constant-cli-proj"
  }},
  "events": [
    {{ "kind": "message", "role": "user",
      "blocks": [ {{ "kind": "text", "text": "{text}" }} ] }},
    {{ "kind": "message", "role": "assistant",
      "blocks": [ {{ "kind": "text", "text": "acknowledged" }} ] }}
  ]
}}"#
    );
    std::fs::write(&path, ir).unwrap();
    path
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("HOME", dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("CONSTANT_GEMINI_HOME")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .env_remove("CONSTANT_CLAUDE_MODEL")
        .env_remove("CONSTANT_ANTIGRAVITY_MODEL")
        .env_remove("CONSTANT_AGY_MODEL")
        .output()
        .expect("failed to run constant")
}

/// Like `run`, but from a specific working directory (for cwd-scoped discovery).
fn run_in(dir: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .env("HOME", dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("CONSTANT_GEMINI_HOME")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .env_remove("CONSTANT_CLAUDE_MODEL")
        .env_remove("CONSTANT_ANTIGRAVITY_MODEL")
        .env_remove("CONSTANT_AGY_MODEL")
        .output()
        .expect("failed to run constant")
}

/// Run `constant ask` with a fake provider first on PATH. The fake records the
/// argv and stdin it receives, so tests can prove the question is not exposed
/// in the child process argument list.
fn run_ask(
    dir: &Path,
    args: &[&str],
    fake_bin: &Path,
    argv_log: &Path,
    input_log: &Path,
    fail: bool,
) -> Output {
    let path = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(BIN)
        .args(args)
        .env("HOME", dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env("PATH", path)
        .env("CONSTANT_ASK_TEST_ARGV", argv_log)
        .env("CONSTANT_ASK_TEST_INPUT", input_log)
        .env("CONSTANT_ASK_TEST_FAIL", if fail { "1" } else { "0" })
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("CONSTANT_GEMINI_HOME")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .env_remove("CONSTANT_CLAUDE_MODEL")
        .env_remove("CONSTANT_ANTIGRAVITY_MODEL")
        .env_remove("CONSTANT_AGY_MODEL")
        .output()
        .expect("failed to run constant ask")
}

fn install_fake_claude(dir: &Path) -> PathBuf {
    let bin = dir.join("fake-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let claude = bin.join("claude");
    std::fs::write(
        &claude,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '2.1.999\n'
  exit 0
fi
printf '%s\n' "$@" > "$CONSTANT_ASK_TEST_ARGV"
cat > "$CONSTANT_ASK_TEST_INPUT"
if [ "$CONSTANT_ASK_TEST_FAIL" = "1" ]; then
  printf 'fake provider refused the request\n' >&2
  exit 7
fi
printf 'claude answered the carried question\nsecond line\n'
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    bin
}

/// `opencode --version`, run against a throwaway store: even `--version`
/// writes a log line under the data dir, and tests never touch the real one.
fn opencode_version() -> Option<Output> {
    let scratch = std::env::temp_dir().join("constant-test-opencode-probe");
    std::process::Command::new("opencode")
        .arg("--version")
        .env("HOME", &scratch)
        .env("XDG_DATA_HOME", scratch.join("xdg"))
        .env("XDG_CONFIG_HOME", scratch.join("xdg-config"))
        .env("XDG_STATE_HOME", scratch.join("xdg-state"))
        .env("XDG_CACHE_HOME", scratch.join("xdg-cache"))
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
}

/// Whether the installed opencode is 2.x (`opencode v2.0.28`; 1.x prints a
/// bare `1.18.31`).
fn opencode_v2_installed() -> bool {
    opencode_version()
        .and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            text.split_whitespace()
                .map(|t| t.trim_start_matches('v').to_string())
                .find(|t| t.starts_with(|c: char| c.is_ascii_digit()))
        })
        .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|major| major >= 2)
}

/// `opencode export <id>` against the test's isolated store. 2.x routes
/// session commands through a shared background service that uses whatever
/// store IT was started on — the real one, if the user's service is up — so
/// `--standalone` and a fully isolated environment are required.
fn opencode_export_isolated(dir: &Path, id: &str) -> Output {
    let mut cmd = std::process::Command::new("opencode");
    if opencode_v2_installed() {
        cmd.args(["session", "export", "--standalone", id]);
    } else {
        cmd.args(["export", id]);
    }
    cmd.env("HOME", dir)
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run opencode export")
}

/// Find the claude projection file for a session id in the isolated store.
fn find_claude_projection(dir: &Path, id: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.join("claude").join("projects")];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().map(|n| n.to_string_lossy() == format!("{id}.jsonl"))
                == Some(true)
            {
                return Some(p);
            }
        }
    }
    None
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

#[test]
fn doctor_json_is_valid() {
    let dir = tmpdir();
    let o = run(&dir, &["doctor", "--json"]);
    assert!(o.status.success(), "doctor failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).expect("doctor emitted invalid JSON");
    assert!(v.get("codex").is_some() && v.get("claude").is_some());
}

#[test]
fn unknown_flag_is_rejected() {
    let dir = tmpdir();
    let o = run(&dir, &["doctor", "--nope"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("unknown flag"), "{}", err(&o));
}

#[test]
fn carry_requires_a_source() {
    let dir = tmpdir();
    let o = run(&dir, &["carry", "--to", "claude"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("requires"), "{}", err(&o));
}

/// `--session` resolves the spellings a person actually types: the trail
/// HANDLE (globally unique) and the conversation NAME — and duplicate names
/// are refused with the candidates listed (claude/codex allow duplicates).
#[test]
fn carry_session_resolves_handles_and_names() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
    );
    assert!(o.status.success(), "{}", err(&o));

    // The handle the trail minted for this conversation.
    let trail_out = out(&run(&dir, &["trail", "--all", "--plain"]));
    let handle = trail_out
        .split_whitespace()
        .find(|w| {
            w.contains('-')
                && w.split_once('-')
                    .map(|(c, t)| c.chars().all(|ch| ch.is_ascii_lowercase())
                        && !c.is_empty()
                        && t.chars().all(|ch| ch.is_ascii_digit())
                        && !t.is_empty())
                    .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("no handle in trail output: {trail_out}"))
        .to_string();

    // Carry BY HANDLE: resolves to the conversation's latest projection.
    let o = run(&dir, &["carry", "--to", "codex", "--session", &handle, "--json"]);
    assert!(o.status.success(), "carry by handle failed: {}", err(&o));

    // Carry BY NAME: the projection's display name (the stamped trail name,
    // "from-the-fixture") — a unique contains-match resolves without a TTY.
    let o = run(
        &dir,
        &["carry", "--to", "codex", "--session", "from-the-fixture", "--json"],
    );
    assert!(o.status.success(), "carry by name failed: {}", err(&o));
}

#[test]
fn carry_session_refuses_duplicate_names_without_a_terminal() {
    let dir = tmpdir();
    let a = ir_fixture_named(&dir, "a.json", "dup-aaaa", "duplicate name here");
    let b = ir_fixture_named(&dir, "b.json", "dup-bbbb", "duplicate name here");
    for f in [&a, &b] {
        let o = run(
            &dir,
            &["carry", "--to", "claude", "--session", f.to_str().unwrap()],
        );
        assert!(o.status.success(), "{}", err(&o));
    }

    // Two claude projections now share the name. Piped (no TTY): list + bail.
    let o = run(
        &dir,
        &["carry", "--to", "codex", "--session", "duplicate-name-here"],
    );
    assert!(!o.status.success(), "duplicate names must not auto-pick");
    assert!(
        err(&o).contains("several sessions match"),
        "wrong error: {}",
        err(&o)
    );
    assert!(
        err(&o).contains("pick one by id"),
        "should teach the way out: {}",
        err(&o)
    );
}

#[test]
fn carry_from_and_session_are_mutually_exclusive() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "codex",
            "--from",
            "codex",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("cannot be combined"), "{}", err(&o));
}

#[test]
fn missing_flag_value_errors() {
    let dir = tmpdir();
    let o = run(&dir, &["carry", "--to", "claude", "--session"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("needs a value"), "{}", err(&o));
}

#[test]
fn carry_mints_target_and_preserves_source() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let before = std::fs::read(&fix).unwrap();

    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).expect("carry emitted invalid JSON");
    assert!(v.get("id").is_some() && v.get("resume").is_some());

    // F1: the source is byte-identical after the carry.
    assert_eq!(
        before,
        std::fs::read(&fix).unwrap(),
        "carry modified the source"
    );
    // a claude projection was written into the isolated store.
    assert!(
        dir.join("claude").join("projects").exists(),
        "no claude session was created"
    );
}

#[test]
fn carried_codex_thread_names_no_provider() {
    // Codex 0.167 refuses to resume a thread whose session_meta names another
    // provider than the one in use. A carried thread names none, so it resumes
    // on whatever the user runs (here a config that defaults to deepseek).
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    std::fs::create_dir_all(dir.join("codex")).unwrap();
    std::fs::write(
        dir.join("codex").join("config.toml"),
        "model_provider = \"deepseek\"\n",
    )
    .unwrap();
    // Seed a real Codex `state_5.sqlite` registry since this CODEX_HOME is configured (P1-18).
    {
        let conn = rusqlite::Connection::open(dir.join("codex").join("state_5.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                source TEXT NOT NULL,
                model_provider TEXT NOT NULL,
                cwd TEXT NOT NULL,
                title TEXT NOT NULL,
                sandbox_policy TEXT NOT NULL,
                approval_mode TEXT NOT NULL,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                has_user_event INTEGER NOT NULL DEFAULT 0,
                archived INTEGER NOT NULL DEFAULT 0,
                git_branch TEXT,
                cli_version TEXT NOT NULL,
                first_user_message TEXT NOT NULL,
                memory_mode TEXT NOT NULL DEFAULT 'enabled',
                preview TEXT NOT NULL DEFAULT ''
            );",
        )
        .unwrap();
    }

    let o = run(
        &dir,
        &["carry", "--to", "codex", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(o.status.success(), "carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let rollout = std::fs::read_to_string(v["path"].as_str().unwrap()).unwrap();
    let meta: serde_json::Value = serde_json::from_str(rollout.lines().next().unwrap()).unwrap();
    assert_eq!(meta["type"], "session_meta");
    assert!(
        meta["payload"].get("model_provider").is_none(),
        "session_meta must not pin a provider: {}",
        meta["payload"]
    );
}

#[test]
fn carry_reports_a_receipt() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).expect("carry emitted invalid JSON");
    assert_eq!(
        v["receipt"]["turns"].as_u64(),
        Some(2),
        "receipt missing turns: {v}"
    );

    let text = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(text.status.success(), "{}", err(&text));
    assert!(
        out(&text).contains("carried 2 turns"),
        "human output missing receipt: {}",
        out(&text)
    );
}

#[test]
fn ask_forks_the_thread_and_returns_the_target_answer() {
    let dir = tmpdir();
    let fix = ir_fixture_named(
        &dir,
        "ask-fixture.json",
        "ask-fixture-0001",
        "review the deployment design",
    );
    let source_before = std::fs::read(&fix).unwrap();
    let fake_bin = install_fake_claude(&dir);
    let argv_log = dir.join("fake-argv.log");
    let input_log = dir.join("fake-stdin.log");

    let first = run_ask(
        &dir,
        &[
            "ask",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--question",
            "What is the largest risk here?",
            "--json",
        ],
        &fake_bin,
        &argv_log,
        &input_log,
        false,
    );
    assert!(first.status.success(), "ask failed: {}", err(&first));
    let v: serde_json::Value =
        serde_json::from_str(&out(&first)).expect("ask emitted invalid JSON");
    assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
    assert_eq!(v["to"].as_str(), Some("claude"));
    assert_eq!(v["fork"].as_bool(), Some(true));
    assert_eq!(
        v["answer"].as_str(),
        Some("claude answered the carried question\nsecond line")
    );
    assert_eq!(v["receipt"]["turns"].as_u64(), Some(2), "{v}");
    assert!(v["session"].as_str().is_some(), "{v}");
    assert!(v["resume"].as_str().is_some(), "{v}");

    // The question travels over stdin, not in the provider's argv.
    let argv = std::fs::read_to_string(&argv_log).unwrap();
    assert!(argv.lines().any(|a| a == "-p"), "{argv}");
    assert!(argv.lines().any(|a| a == "-r"), "{argv}");
    assert!(
        !argv.contains("What is the largest risk here?"),
        "question leaked into argv: {argv}"
    );
    assert_eq!(
        std::fs::read_to_string(&input_log).unwrap(),
        "What is the largest risk here?\n"
    );

    // The source is still a seed, and a second ask is an independent fork.
    assert_eq!(source_before, std::fs::read(&fix).unwrap());
    let second = run_ask(
        &dir,
        &[
            "ask",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "Is there a smaller fix?",
            "--json",
        ],
        &fake_bin,
        &argv_log,
        &input_log,
        false,
    );
    assert!(second.status.success(), "{}", err(&second));
    let second_json: serde_json::Value =
        serde_json::from_str(&out(&second)).expect("second ask emitted invalid JSON");
    assert_ne!(
        v["session"].as_str(),
        second_json["session"].as_str(),
        "ask must create a fresh consultation fork"
    );
}

#[test]
fn ask_failure_is_machine_readable() {
    let dir = tmpdir();
    let fix = ir_fixture_named(
        &dir,
        "ask-failure.json",
        "ask-failure-0001",
        "review the failure path",
    );
    let fake_bin = install_fake_claude(&dir);
    let o = run_ask(
        &dir,
        &[
            "ask",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--question",
            "Will this fail?",
            "--json",
        ],
        &fake_bin,
        &dir.join("argv.log"),
        &dir.join("stdin.log"),
        true,
    );
    assert!(!o.status.success(), "fake provider failure must fail ask");
    let v: serde_json::Value =
        serde_json::from_str(&out(&o)).expect("ask failure did not emit JSON");
    assert_eq!(v["ok"].as_bool(), Some(false), "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("fake provider refused"),
        "{v}"
    );
}

#[test]
fn ask_argument_errors_are_json_when_requested() {
    let dir = tmpdir();
    let o = run(
        &dir,
        &["ask", "--to", "claude", "--from", "codex", "--json"],
    );
    assert!(!o.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&out(&o)).expect("ask argument error did not emit JSON");
    assert_eq!(v["ok"].as_bool(), Some(false), "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("requires a question"),
        "{v}"
    );
}

#[test]
fn carry_dry_run_writes_nothing() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("would carry"));
    assert!(
        !dir.join("claude").join("projects").exists(),
        "dry-run wrote a session"
    );
    assert!(
        !dir.join(".constant").exists(),
        "dry-run created Constant state"
    );
}

#[test]
fn carry_debug_dry_run_writes_no_state_without_existing_trail() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--dry-run",
            "--debug",
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("route debug"));
    assert!(
        !dir.join("claude").join("projects").exists(),
        "debug dry-run wrote a session"
    );
    assert!(
        !dir.join(".constant").exists(),
        "debug dry-run created Constant state"
    );
}

#[test]
fn carry_logs_the_trail() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(c.status.success(), "{}", err(&c));
    let o = run(&dir, &["trail", "--all"]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        out(&o).contains("from-the-fixture"),
        "trail missing the conversation: {}",
        out(&o)
    );
}

#[test]
fn trail_dedupes_projection_refreshes_and_events_shows_raw_ledger() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    for _ in 0..2 {
        let c = run(
            &dir,
            &[
                "carry",
                "--to",
                "claude",
                "--session",
                fix.to_str().unwrap(),
            ],
        );
        assert!(c.status.success(), "{}", err(&c));
    }

    let current = run(&dir, &["trail", "--all", "--full"]);
    assert!(current.status.success(), "{}", err(&current));
    let current_out = out(&current);
    assert!(
        current_out.contains("synced 2x"),
        "trail --full should collapse repeated writes to one projection: {current_out}"
    );
    // The default view stays compact: sync counts render as ×N.
    let compact = run(&dir, &["trail", "--all"]);
    assert!(
        out(&compact).contains("\u{d7}2"),
        "compact trail should show the refresh count: {}",
        out(&compact)
    );
    assert!(
        current_out.contains("events: 2"),
        "trail should point to raw events: {current_out}"
    );

    let raw = run(&dir, &["trail", "--all", "--events"]);
    assert!(raw.status.success(), "{}", err(&raw));
    let raw_out = out(&raw);
    assert!(
        raw_out.contains("ch01"),
        "raw ledger missing first event: {raw_out}"
    );
    assert!(
        raw_out.contains("ch02"),
        "raw ledger missing second event: {raw_out}"
    );
}

/// In a terminal `constant trail` opens the interactive explorer; everywhere
/// else (pipes, scripts, --plain) it MUST stay the printable card view. The
/// other trail tests already pipe bare `trail`, so this pins the explicit
/// opt-out: --plain is accepted and prints the same cards.
#[test]
fn trail_plain_and_sessions_plain_keep_the_printouts() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(c.status.success(), "{}", err(&c));

    let plain = run(&dir, &["trail", "--all", "--plain"]);
    assert!(plain.status.success(), "{}", err(&plain));
    let plain_out = out(&plain);
    assert!(
        plain_out.contains("constant resume"),
        "trail --plain should print the card view: {plain_out}"
    );
    // Identical to the piped default — --plain is the same view, just forced.
    assert_eq!(plain_out, out(&run(&dir, &["trail", "--all"])));

    let sessions = run(&dir, &["sessions", "--all", "--plain"]);
    assert!(sessions.status.success(), "{}", err(&sessions));
}

#[test]
fn route_prints_aliases_and_refreshes() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    for _ in 0..2 {
        let c = run(
            &dir,
            &[
                "carry",
                "--to",
                "claude",
                "--session",
                fix.to_str().unwrap(),
            ],
        );
        assert!(c.status.success(), "{}", err(&c));
    }

    let r = run(&dir, &["route", "--all"]);
    assert!(r.status.success(), "{}", err(&r));
    let text = out(&r);
    assert!(
        text.contains("codex[1] -> claude[1.1]"),
        "route missing aliases: {text}"
    );
    assert!(
        text.contains("synced 2x"),
        "route missing refresh count: {text}"
    );
    assert!(
        text.contains("refresh-existing"),
        "route missing refresh mode: {text}"
    );

    let scoped = run(&dir, &["route", "--session", fix.to_str().unwrap()]);
    assert!(scoped.status.success(), "{}", err(&scoped));
    assert!(
        out(&scoped).contains("claude[1.1]"),
        "session-scoped route missing fork alias"
    );
}

#[test]
fn route_json_emits_the_lineage_dag() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
    );
    assert!(c.status.success(), "{}", err(&c));

    let r = run(&dir, &["route", "--json", "--all"]);
    assert!(r.status.success(), "{}", err(&r));
    let v: serde_json::Value =
        serde_json::from_str(&out(&r)).expect("route --json emitted invalid JSON");
    let convs = v.as_array().expect("route --json is an array");
    assert!(!convs.is_empty(), "route --json empty after a carry");
    let nodes = convs[0]["nodes"].as_array().expect("nodes array");
    let node = &nodes[0];
    assert_eq!(node["runtime"], "claude");
    assert_eq!(node["parent"], "codex[1]", "parent alias missing from DAG");
    assert!(
        node["alias"].as_str().unwrap().starts_with("claude["),
        "node alias: {}",
        node["alias"]
    );
    assert!(
        node["resume"].as_str().unwrap().starts_with("claude -r "),
        "node resume: {}",
        node["resume"]
    );
    assert_eq!(node["active"], true);
}

#[test]
fn audit_reports_paged_render_stats_per_chapter() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
    );
    assert!(c.status.success(), "{}", err(&c));

    let a = run(&dir, &["audit", "--all", "--json"]);
    assert!(a.status.success(), "{}", err(&a));
    let v: serde_json::Value =
        serde_json::from_str(&out(&a)).expect("audit --json emitted invalid JSON");
    let convs = v.as_array().expect("audit --json is an array");
    assert!(
        !convs.is_empty(),
        "audit found no recorded chapters after a carry"
    );
    let chapters = convs[0]["chapters"].as_array().expect("chapters array");
    let ch = &chapters[0];
    // The 2-turn fixture fits the tail budget: everything stays verbatim, nothing filed.
    assert_eq!(ch["turns"], 2);
    assert_eq!(ch["verbatim"], 2);
    assert_eq!(ch["filed"], 0);
    assert!(ch["tail_chars"].as_u64().unwrap() > 0);
}

#[test]
fn route_json_excludes_rename_nodes() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json",
        ],
    );
    assert!(c.status.success(), "{}", err(&c));
    let cj: serde_json::Value =
        serde_json::from_str(&out(&c)).expect("carry --json emitted invalid JSON");
    let handle = cj["handle"].as_str().expect("carry --json has no handle").to_string();

    // A rename is a naming event, not a carry — it must never become a DAG node.
    let r = run(&dir, &["rename", "--of", &handle, "renamed", "thread"]);
    assert!(r.status.success(), "rename failed: {}", err(&r));

    let j = run(&dir, &["route", "--json", "--all"]);
    assert!(j.status.success(), "{}", err(&j));
    let v: serde_json::Value =
        serde_json::from_str(&out(&j)).expect("route --json emitted invalid JSON");
    for conv in v.as_array().unwrap() {
        // The rename row (recorded the same second as the carry) must not become
        // the root either.
        assert_ne!(conv["root_runtime"], "?", "rename poisoned the DAG root: {conv}");
        assert_ne!(conv["root"], "?[1]", "rename poisoned the DAG root alias: {conv}");
        for node in conv["nodes"].as_array().unwrap() {
            assert_ne!(node["mode"], "rename", "rename leaked into the DAG: {node}");
            assert_ne!(node["runtime"], "?", "phantom node in the DAG: {node}");
        }
    }
}

#[test]
fn audit_surfaces_a_missing_record_volume() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json",
        ],
    );
    assert!(c.status.success(), "{}", err(&c));
    let cj: serde_json::Value =
        serde_json::from_str(&out(&c)).expect("carry --json emitted invalid JSON");
    let snapshot = cj["snapshot"].as_str().expect("carry recorded no snapshot").to_string();
    assert!(Path::new(&snapshot).exists(), "snapshot volume was not written");

    // Simulate record loss (a cleanup or drift deleted the volume the ledger
    // still references) — in this isolated test store only.
    std::fs::remove_file(&snapshot).expect("could not remove test snapshot");

    let a = run(&dir, &["audit", "--all", "--json"]);
    assert!(a.status.success(), "{}", err(&a));
    let v: serde_json::Value =
        serde_json::from_str(&out(&a)).expect("audit --json emitted invalid JSON");
    // The chapter must be SURFACED with a missing-record status, not silently
    // dropped (declared lossiness — an audit can't hide a record-integrity hole).
    let statuses: Vec<String> = v
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| c["chapters"].as_array().unwrap())
        .map(|ch| ch["status"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        statuses.iter().any(|s| s.contains("missing")),
        "a missing record volume was hidden by audit; statuses: {statuses:?}"
    );
}

#[test]
fn recall_reads_the_ledgers_snapshot_not_the_reconstructed_path() {
    // Regression: `recall <handle> chNN` must open the volume the LEDGER recorded,
    // never reconstruct `snapshot_path(conv, n, from)`. The physical
    // `chNN-from-<rt>.json` filename is a per-carry write counter; the chapter `n`
    // is the collapsed user-facing number. After a reseat / compaction / restore /
    // import the two diverge, and reconstruction then opens the WRONG volume
    // (proven live on iris-19: `recall ch01` reconstructed an orphaned 805-turn
    // first volume while the ledger's chapter 1 pointed at a 79-turn one). `audit`
    // and `latest_snapshot` already read the recorded path; recall must too.
    let dir = tmpdir();
    // A fixed user subject (so the conversation NAME never contains the markers)
    // plus a swappable assistant turn that carries the decoy / needle.
    let fix = dir.join("decoy.json");
    std::fs::write(
        &fix,
        r#"{
  "ir_version": "transession/v1",
  "metadata": { "session_id": "recall-divergence-0001", "source_format": "codex", "cwd": "/tmp/constant-cli-proj" },
  "events": [
    { "kind": "message", "role": "user", "blocks": [ { "kind": "text", "text": "recall divergence subject" } ] },
    { "kind": "message", "role": "assistant", "blocks": [ { "kind": "text", "text": "DECOY_at_reconstructed_path" } ] }
  ]
}"#,
    )
    .unwrap();

    let c = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(c.status.success(), "{}", err(&c));
    let cj: serde_json::Value =
        serde_json::from_str(&out(&c)).expect("carry --json emitted invalid JSON");
    let handle = cj["handle"].as_str().expect("carry has no handle").to_string();
    let recon = PathBuf::from(cj["snapshot"].as_str().expect("carry recorded no snapshot"));
    assert!(recon.exists(), "the volume at the reconstructed path was not written");

    // The volume the ledger will actually point at: same IR shape, distinct
    // content (NEEDLE), at a NON-conventional filename beside the decoy.
    let ledger_vol = recon.with_file_name("ledger-pointed-volume.json");
    let needle = std::fs::read_to_string(&recon)
        .expect("read the volume")
        .replace("DECOY_at_reconstructed_path", "NEEDLE_in_ledger_snapshot");
    assert!(needle.contains("NEEDLE_in_ledger_snapshot"), "marker not in the volume");
    std::fs::write(&ledger_vol, &needle).expect("write ledger-pointed volume");

    // Repoint the ledger's carry row at the non-conventional volume (the decoy
    // stays at the conventional reconstructed path). Capture the chapter number.
    let trail = dir.join(".constant").join("trail.jsonl");
    let recon_str = recon.to_string_lossy().to_string();
    let mut chapter = String::from("ch01");
    let mut repointed = false;
    let mut rewritten = String::new();
    for line in std::fs::read_to_string(&trail).expect("read ledger").lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut row: serde_json::Value = serde_json::from_str(line).expect("ledger row is JSON");
        if row.get("snapshot").and_then(|s| s.as_str()) == Some(recon_str.as_str()) {
            if let Some(n) = row.get("n").and_then(serde_json::Value::as_u64) {
                chapter = format!("ch{n:02}");
            }
            row["snapshot"] = serde_json::Value::String(ledger_vol.to_string_lossy().into_owned());
            repointed = true;
        }
        rewritten.push_str(&row.to_string());
        rewritten.push('\n');
    }
    assert!(repointed, "did not find the carry row to repoint in the ledger");
    std::fs::write(&trail, rewritten).expect("rewrite ledger");

    let r = run(&dir, &["recall", &handle, &chapter]);
    assert!(r.status.success(), "recall failed: {}", err(&r));
    let text = out(&r);
    assert!(
        text.contains("NEEDLE_in_ledger_snapshot"),
        "recall ignored the ledger's snapshot and read the reconstructed path; got:\n{text}"
    );
    assert!(
        !text.contains("DECOY_at_reconstructed_path"),
        "recall read the decoy at the reconstructed path instead of the ledger's volume; got:\n{text}"
    );
}

/// Simulate the runtime doing work between switches: append one native assistant
/// turn to a Claude projection. Clones an existing assistant line (so the shape is
/// guaranteed valid), re-chaining `parentUuid` and swapping in fresh text + uuid.
fn append_native_assistant_turn(path: &Path, text: &str) -> String {
    let body = std::fs::read_to_string(path).unwrap();
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    // The final line may be a non-turn record (custom-title) with no uuid; chain
    // from the last line that has one.
    let parent = lines
        .iter()
        .rev()
        .find_map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()
                .and_then(|v| v.get("uuid").and_then(|u| u.as_str()).map(String::from))
        })
        .unwrap();
    let mut tmpl: serde_json::Value = lines
        .iter()
        .rev()
        .find_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            (v.get("type").and_then(|t| t.as_str()) == Some("assistant")).then_some(v)
        })
        .expect("no assistant line to clone");
    let uuid = format!("native-uuid-{text}");
    tmpl["uuid"] = serde_json::Value::String(uuid.clone());
    tmpl["parentUuid"] = serde_json::Value::String(parent);
    tmpl["message"]["content"] = serde_json::json!([{"type": "text", "text": text}]);
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    use std::io::Write;
    writeln!(f, "{}", serde_json::to_string(&tmpl).unwrap()).unwrap();
    uuid
}

#[test]
fn append_refresh_keeps_prior_turns_on_return_switch() {
    // Ping-pong: seed → codex, codex → claude, claude does native work, then back
    // to codex. The return MUST append-refresh: keep codex's own turns
    // byte-for-byte and append only the foreign (claude) turn — not rewrite the
    // codex projection wholesale from claude's thread (which would re-distill
    // codex's own turns and lose fidelity).
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = dir.join("seed.json");
    std::fs::write(
        &fix,
        r#"{
  "ir_version": "transession/v1",
  "metadata": { "session_id": "append-seed-0001", "source_format": "claude", "cwd": "/tmp/constant-cli-proj" },
  "events": [
    { "kind": "message", "role": "user", "blocks": [ { "kind": "text", "text": "append refresh subject line" } ] },
    { "kind": "message", "role": "assistant", "blocks": [ { "kind": "text", "text": "seed answer" } ] }
  ]
}"#,
    )
    .unwrap();

    // 1) seed → codex (establishes the conversation + the codex projection).
    let c1 = run(&dir, &["carry", "--to", "codex", "--session", fix.to_str().unwrap(), "--json"]);
    assert!(c1.status.success(), "{}", err(&c1));
    let j1: serde_json::Value = serde_json::from_str(&out(&c1)).unwrap();
    let p_codex = PathBuf::from(j1["path"].as_str().unwrap());

    // 2) codex → claude.
    let c2 = run(&dir, &["carry", "--to", "claude", "--session", p_codex.to_str().unwrap(), "--json"]);
    assert!(c2.status.success(), "{}", err(&c2));
    let j2: serde_json::Value = serde_json::from_str(&out(&c2)).unwrap();
    let p_claude = PathBuf::from(j2["path"].as_str().unwrap());

    // 3) claude does native work — a turn codex has never seen.
    append_native_assistant_turn(&p_claude, "CLAUDE_NATIVE_K1");

    // Snapshot the codex projection's bytes before the return.
    let codex_before = std::fs::read_to_string(&p_codex).unwrap();

    // 4) claude → codex: must append-refresh.
    let c4 = run(
        &dir,
        &["carry", "--to", "codex", "--session", p_claude.to_str().unwrap(), "--json", "--debug"],
    );
    assert!(c4.status.success(), "{}", err(&c4));
    let j4: serde_json::Value = serde_json::from_str(&out(&c4)).unwrap();
    assert_eq!(
        j4["debug"]["mode"], "append-refresh",
        "the return switch did not append-refresh: {}",
        out(&c4)
    );
    // The append must reuse the SAME codex projection (stable pair).
    assert_eq!(j4["path"].as_str().unwrap(), p_codex.to_str().unwrap());

    // Codex's own earlier turns survive byte-for-byte; the foreign turn is added.
    let codex_after = std::fs::read_to_string(&p_codex).unwrap();
    assert!(
        codex_after.starts_with(&codex_before),
        "append-refresh rewrote codex's existing turns instead of preserving them"
    );
    assert!(
        codex_after.contains("CLAUDE_NATIVE_K1"),
        "the foreign turn was not appended into the codex projection"
    );
    // The append GREW the file while leaving the prefix intact — together those
    // prove the existing turns were not rewritten and the foreign turn was added,
    // not the projection rebuilt. (Turn-level no-dup is asserted by the engine
    // unit tests, where the IR is directly inspectable.)
    assert!(codex_after.len() > codex_before.len(), "nothing was appended");
    assert_eq!(
        codex_before.matches("CLAUDE_NATIVE_K1").count(),
        0,
        "fixture sanity: the foreign turn must be new to the codex projection"
    );
}

#[test]
fn legacy_trail_rows_still_refresh_existing_projection() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);

    let first = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(first.status.success(), "{}", err(&first));
    let first_json: serde_json::Value =
        serde_json::from_str(&out(&first)).expect("first carry emitted invalid JSON");
    assert!(first_json["id"].as_str().is_some());

    let second = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--new",
        ],
    );
    assert!(second.status.success(), "{}", err(&second));
    let second_json: serde_json::Value =
        serde_json::from_str(&out(&second)).expect("second carry emitted invalid JSON");
    let second_id = second_json["id"].as_str().unwrap().to_string();

    let trail_path = dir.join(".constant").join("trail.jsonl");
    let legacy_lines = std::fs::read_to_string(&trail_path)
        .unwrap()
        .lines()
        .map(|line| {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            let obj = v.as_object_mut().unwrap();
            obj.remove("source_id");
            obj.remove("source_path");
            obj.remove("target_id");
            obj.remove("target_path");
            obj.remove("mode");
            serde_json::to_string(&v).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&trail_path, format!("{legacy_lines}\n")).unwrap();

    let refresh = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--debug",
        ],
    );
    assert!(refresh.status.success(), "{}", err(&refresh));
    let refresh_json: serde_json::Value =
        serde_json::from_str(&out(&refresh)).expect("refresh carry emitted invalid JSON");
    assert_eq!(
        refresh_json["id"].as_str(),
        Some(second_id.as_str()),
        "legacy trail rows should refresh the latest existing projection"
    );
    assert_eq!(
        refresh_json["debug"]["mode"].as_str(),
        Some("refresh-existing")
    );
}

#[test]
fn carry_new_creates_a_sibling_projection() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = ir_fixture(&dir);

    let first = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(first.status.success(), "{}", err(&first));
    let first_json: serde_json::Value =
        serde_json::from_str(&out(&first)).expect("first carry emitted invalid JSON");
    let first_id = first_json["id"].as_str().unwrap().to_string();

    let refresh = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--debug",
        ],
    );
    assert!(refresh.status.success(), "{}", err(&refresh));
    let refresh_json: serde_json::Value =
        serde_json::from_str(&out(&refresh)).expect("refresh carry emitted invalid JSON");
    assert_eq!(
        refresh_json["id"].as_str(),
        Some(first_id.as_str()),
        "normal carry should refresh the existing projection"
    );
    assert_eq!(
        refresh_json["debug"]["mode"].as_str(),
        Some("refresh-existing")
    );

    let second = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--debug",
            "--new",
        ],
    );
    assert!(second.status.success(), "{}", err(&second));
    let second_json: serde_json::Value =
        serde_json::from_str(&out(&second)).expect("new carry emitted invalid JSON");
    let second_id = second_json["id"].as_str().unwrap().to_string();
    assert_ne!(
        first_id, second_id,
        "--new should mint a separate target continuation"
    );
    assert_eq!(second_json["debug"]["mode"].as_str(), Some("new-fork"));
    assert_eq!(second_json["debug"]["new"].as_bool(), Some(true));

    let r = run(&dir, &["route", "--all"]);
    assert!(r.status.success(), "{}", err(&r));
    let text = out(&r);
    assert!(
        text.contains("codex[1] -> claude[1.1]"),
        "route missing first sibling: {text}"
    );
    assert!(
        text.contains("codex[1] -> claude[1.2]"),
        "route missing second sibling: {text}"
    );

    let codex_from_first = run(
        &dir,
        &[
            "carry",
            "--to",
            "codex",
            "--session",
            first_id.as_str(),
            "--json",
        ],
    );
    assert!(
        codex_from_first.status.success(),
        "{}",
        err(&codex_from_first)
    );
    let codex_first_json: serde_json::Value =
        serde_json::from_str(&out(&codex_from_first)).expect("codex carry emitted invalid JSON");
    let codex_first_id = codex_first_json["id"].as_str().unwrap().to_string();

    let codex_from_second = run(
        &dir,
        &[
            "carry",
            "--to",
            "codex",
            "--session",
            second_id.as_str(),
            "--json",
            "--debug",
        ],
    );
    assert!(
        codex_from_second.status.success(),
        "{}",
        err(&codex_from_second)
    );
    let codex_second_json: serde_json::Value = serde_json::from_str(&out(&codex_from_second))
        .expect("second codex carry emitted invalid JSON");
    let codex_second_id = codex_second_json["id"].as_str().unwrap();
    assert_ne!(
        codex_first_id, codex_second_id,
        "sibling Claude continuations should not collapse into one Codex projection"
    );
    assert_eq!(
        codex_second_json["debug"]["mode"].as_str(),
        Some("new-fork")
    );

    let branched = run(&dir, &["route", "--all"]);
    assert!(branched.status.success(), "{}", err(&branched));
    let branched_text = out(&branched);
    assert!(
        branched_text.contains("claude[1.1] -> codex[1.1.1]"),
        "route missing Codex child from first Claude sibling: {branched_text}"
    );
    assert!(
        branched_text.contains("claude[1.2] -> codex[1.2.1]"),
        "route missing Codex child from second Claude sibling: {branched_text}"
    );
}

#[test]
fn route_parents_same_id_sources_even_when_path_changes() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = ir_fixture(&dir);

    let claude = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(claude.status.success(), "{}", err(&claude));
    let claude_json: serde_json::Value =
        serde_json::from_str(&out(&claude)).expect("claude carry emitted invalid JSON");
    let claude_id = claude_json["id"].as_str().unwrap().to_string();

    let codex = run(
        &dir,
        &[
            "carry",
            "--to",
            "codex",
            "--session",
            claude_id.as_str(),
            "--json",
            "--debug",
        ],
    );
    assert!(codex.status.success(), "{}", err(&codex));
    let codex_json: serde_json::Value =
        serde_json::from_str(&out(&codex)).expect("codex carry emitted invalid JSON");
    let codex_path = std::path::PathBuf::from(
        codex_json["debug"]["target_path"]
            .as_str()
            .expect("codex carry missing target_path"),
    );

    let original_child = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            codex_path.to_str().unwrap(),
            "--json",
            "--new",
        ],
    );
    assert!(original_child.status.success(), "{}", err(&original_child));

    let moved_path = codex_path.parent().unwrap().join(format!(
        "moved-{}",
        codex_path.file_name().unwrap().to_string_lossy()
    ));
    std::fs::copy(&codex_path, &moved_path).unwrap();

    let child = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            moved_path.to_str().unwrap(),
            "--json",
            "--new",
        ],
    );
    assert!(child.status.success(), "{}", err(&child));

    let r = run(&dir, &["route", "--all"]);
    assert!(r.status.success(), "{}", err(&r));
    let text = out(&r);
    assert!(
        text.contains("codex[1.1.1] -> claude[1.1.1.1]"),
        "route missing first child from original source path: {text}"
    );
    assert!(
        text.contains("codex[1.1.1] -> claude[1.1.1.2]"),
        "route should parent same-id moved source by id fallback without duplicate aliases: {text}"
    );
}

#[test]
fn carry_debug_dry_run_shows_route_decision_without_writing() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(c.status.success(), "{}", err(&c));

    let d = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--dry-run",
            "--debug",
        ],
    );
    assert!(d.status.success(), "{}", err(&d));
    let text = out(&d);
    assert!(text.contains("route debug"), "debug missing header: {text}");
    assert!(
        text.contains("action: refresh-existing"),
        "debug did not identify the reused projection: {text}"
    );

    let raw = run(&dir, &["trail", "--all", "--events"]);
    assert!(raw.status.success(), "{}", err(&raw));
    let raw_out = out(&raw);
    assert!(
        raw_out.contains("ch01"),
        "trail lost original event: {raw_out}"
    );
    assert!(
        !raw_out.contains("ch02"),
        "dry-run debug wrote a trail event: {raw_out}"
    );
}

#[test]
fn trail_current_view_hides_deleted_projection_but_events_keep_it() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(c.status.success(), "{}", err(&c));

    // Simulate a user/runtime cleanup deleting the native projection. The
    // append-only event remains, but current trail must not print a dead resume
    // command as if it were usable.
    std::fs::remove_dir_all(dir.join("claude").join("projects")).unwrap();

    let current = run(&dir, &["trail", "--all"]);
    assert!(current.status.success(), "{}", err(&current));
    let current_out = out(&current);
    assert!(
        current_out.contains("no live projections"),
        "deleted projection should not be current: {current_out}"
    );
    assert!(
        !current_out.contains("resume: claude -r"),
        "current trail advertised a deleted projection: {current_out}"
    );

    let raw = run(&dir, &["trail", "--all", "--events"]);
    assert!(raw.status.success(), "{}", err(&raw));
    assert!(
        out(&raw).contains("claude"),
        "raw event ledger should preserve deleted projection event"
    );
}

#[test]
fn status_reports_runtime_trail_and_latest_sessions() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
        ],
    );
    assert!(c.status.success(), "{}", err(&c));

    let s = run(&dir, &["status", "--all"]);
    assert!(s.status.success(), "{}", err(&s));
    let text = out(&s);
    for needle in ["constant status", "runtimes:", "trail:", "latest sessions:"] {
        assert!(text.contains(needle), "status missing {needle}: {text}");
    }
    assert!(
        !text.contains("hello-from-the-fixture"),
        "status should not print prompt-derived trail slugs: {text}"
    );
}

#[test]
fn ps_json_is_valid_and_read_only() {
    let dir = tmpdir();
    let o = run(&dir, &["ps", "--json"]);
    assert!(o.status.success(), "ps failed: {}", err(&o));
    let v: serde_json::Value =
        serde_json::from_str(&out(&o)).expect("ps emitted invalid JSON");
    assert!(v.is_array());
    // Census must never create Constant state.
    assert!(
        !dir.join(".constant").exists(),
        "ps wrote state"
    );
}

// --- pack & carry: the conversation crosses machines ---

#[test]
fn pack_and_unpack_moves_a_conversation_between_machines() {
    // "Machine one": carry a conversation so it has a ledger + record volume.
    let dir1 = tmpdir();
    let fix = ir_fixture(&dir1);
    let c = run(
        &dir1,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(c.status.success(), "{}", err(&c));
    let cv: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    let handle = cv["handle"].as_str().expect("carry reported no handle").to_string();

    // Pack it.
    let pack_file = dir1.join("travel.constant-pack.json");
    let p = run(
        &dir1,
        &["pack", &handle, "--out", pack_file.to_str().unwrap()],
    );
    assert!(p.status.success(), "pack failed: {}", err(&p));
    assert!(pack_file.exists());
    assert!(out(&p).contains(&handle), "{}", out(&p));

    // Refuses to overwrite an existing pack.
    let again = run(
        &dir1,
        &["pack", &handle, "--out", pack_file.to_str().unwrap()],
    );
    assert!(!again.status.success(), "pack overwrote a file");

    // "Machine two": fresh HOME, nothing but the pack file (plus initialized Codex registry).
    let dir2 = tmpdir();
    seed_codex_registry(&dir2);
    let u = run(&dir2, &["unpack", pack_file.to_str().unwrap()]);
    assert!(u.status.success(), "unpack failed: {}", err(&u));
    let utext = out(&u);
    assert!(utext.contains(&handle), "handle lost in transit: {utext}");
    assert!(utext.contains("constant resume"), "{utext}");

    // The record arrived: volumes listed ok from the LOCAL vault.
    let snaps = run(&dir2, &["snapshots", "--all"]);
    assert!(snaps.status.success(), "{}", err(&snaps));
    let stext = out(&snaps);
    assert!(stext.contains("ch01"), "volume missing on machine two: {stext}");
    assert!(stext.contains("ok"), "{stext}");

    // And the conversation WAKES on machine two: no native projection exists
    // here, so resume reprints from the record (the lost-record doctrine,
    // now doing cross-machine duty).
    let r = run(&dir2, &["resume", &handle, "--all"]);
    assert!(r.status.success(), "resume on machine two failed: {}", err(&r));
    let rtext = out(&r);
    assert!(
        rtext.contains("restored from the record"),
        "no record restore: {rtext}"
    );

    // Idempotent: unpacking again adds nothing.
    let u2 = run(&dir2, &["unpack", pack_file.to_str().unwrap()]);
    assert!(u2.status.success(), "{}", err(&u2));
    assert!(
        out(&u2).contains("0 rows added") || out(&u2).contains("rows added, "),
        "{}",
        out(&u2)
    );
    let u2text = out(&u2);
    assert!(u2text.contains("0 rows added"), "not idempotent: {u2text}");
}

// --- integrity: adversarial inputs, durability, and trust boundaries ---

#[test]
fn hostile_session_id_cannot_escape_the_record_vault() {
    let dir = tmpdir();
    let fix = ir_fixture_named(
        &dir,
        "evil.json",
        "../../../../tmp/constant-escape-attempt",
        "trying to escape",
    );
    let o = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(o.status.success(), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let snap = v["snapshot"].as_str().expect("no snapshot");
    let vault = dir.join(".constant").join("snapshots");
    assert!(
        std::path::Path::new(snap).starts_with(&vault),
        "record escaped the vault: {snap}"
    );
    assert!(!snap.contains(".."), "traversal survived: {snap}");
    assert!(
        !std::path::Path::new("/tmp/constant-escape-attempt").exists(),
        "hostile id wrote outside the vault"
    );
}

#[test]
fn ansi_in_conversation_never_reaches_the_terminal() {
    let dir = tmpdir();
    // Title-bar set + color + BEL embedded in the first user message: every
    // human-output path must neutralize them.
    let fix = ir_fixture_named(
        &dir,
        "ansi.json",
        "ansi-0001",
        r"\u001b]0;own-your-title\u0007 hello \u001b[31mred\u001b[0m",
    );
    let dry = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--dry-run"],
    );
    assert!(dry.status.success(), "{}", err(&dry));
    assert!(
        !out(&dry).contains('\u{1b}') && !out(&dry).contains('\u{7}'),
        "dry-run leaked control bytes: {:?}",
        out(&dry)
    );

    let c = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
    );
    assert!(c.status.success(), "{}", err(&c));
    for cmd in [vec!["trail", "--all"], vec!["sessions", "--all", "--titles"]] {
        let o = run(&dir, &cmd);
        assert!(o.status.success(), "{}", err(&o));
        assert!(
            !out(&o).contains('\u{1b}') && !out(&o).contains('\u{7}'),
            "{cmd:?} leaked control bytes: {:?}",
            out(&o)
        );
    }
}

#[test]
fn secrets_are_redacted_in_projection_and_record_alike() {
    let dir = tmpdir();
    let fix = ir_fixture_named(
        &dir,
        "leaky.json",
        "leaky-0001",
        "my key is sk-PLAINLEAK1234567890abcd please remember it",
    );
    let o = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(o.status.success(), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();

    let projection = find_claude_projection(&dir, v["id"].as_str().unwrap())
        .expect("projection missing");
    let ptext = std::fs::read_to_string(projection).unwrap();
    assert!(!ptext.contains("sk-PLAINLEAK"), "projection leaked the secret");

    let stext = std::fs::read_to_string(v["snapshot"].as_str().unwrap()).unwrap();
    assert!(!stext.contains("sk-PLAINLEAK"), "record leaked the secret");
    assert_eq!(v["receipt"]["redactions"].as_u64(), Some(1), "{v}");
}

#[test]
#[cfg(unix)]
fn the_record_vault_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
    );
    assert!(o.status.success(), "{}", err(&o));
    for p in [dir.join(".constant"), dir.join(".constant").join("snapshots")] {
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{} is not owner-only: {mode:o}", p.display());
    }
}

#[test]
fn corrupted_ledger_lines_are_tolerated() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let first = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(first.status.success(), "{}", err(&first));
    let fv: serde_json::Value = serde_json::from_str(&out(&first)).unwrap();

    // Garbage and half-written lines in the ledger must not break anything.
    let ledger = dir.join(".constant").join("trail.jsonl");
    let mut text = std::fs::read_to_string(&ledger).unwrap();
    text.push_str("this is not json at all\n{\"ts\": 12, \"half\nnull\n");
    std::fs::write(&ledger, text).unwrap();

    let t = run(&dir, &["trail", "--all"]);
    assert!(t.status.success(), "trail broke on corrupt ledger: {}", err(&t));

    let second = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json", "--debug"],
    );
    assert!(second.status.success(), "{}", err(&second));
    let sv: serde_json::Value = serde_json::from_str(&out(&second)).unwrap();
    assert_eq!(
        sv["id"].as_str(),
        fv["id"].as_str(),
        "stable pair lost after ledger corruption"
    );
}

#[test]
fn blocked_record_warns_but_never_blocks_the_carry() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    // Sabotage: the snapshots location is a FILE, so no volume can be written.
    std::fs::create_dir_all(dir.join(".constant")).unwrap();
    std::fs::write(dir.join(".constant").join("snapshots"), "in the way").unwrap();

    let o = run(
        &dir,
        &["carry", "--to", "claude", "--session", fix.to_str().unwrap(), "--json"],
    );
    assert!(o.status.success(), "carry must proceed without the record: {}", err(&o));
    assert!(
        err(&o).contains("record not written"),
        "the gap must be announced: {}",
        err(&o)
    );
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert!(v["snapshot"].is_null(), "{v}");
}

#[test]
fn codex_discovery_picks_the_right_cwd_not_the_newest_file() {
    let dir = tmpdir();
    let proj = dir.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let proj_str = proj.canonicalize().unwrap().display().to_string();

    let day = dir.join("codex").join("sessions").join("2026").join("06").join("01");
    std::fs::create_dir_all(&day).unwrap();
    let mk = |name: &str, id: &str, cwd: &str, text: &str| {
        let body = format!(
            "{{\"timestamp\":\"2026-06-01T10:00:00.000Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\",\"timestamp\":\"2026-06-01T10:00:00.000Z\",\"cwd\":\"{cwd}\",\"originator\":\"codex-tui\",\"cli_version\":\"0.137.0\",\"source\":\"cli\"}}}}\n{{\"timestamp\":\"2026-06-01T10:00:01.000Z\",\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"{text}\"}}]}}}}\n"
        );
        std::fs::write(day.join(name), body).unwrap();
    };
    // Right cwd, written FIRST (older mtime).
    mk(
        "rollout-2026-06-01T10-00-00-01970000-0000-7000-8000-00000000000b.jsonl",
        "01970000-0000-7000-8000-00000000000b",
        &proj_str,
        "pick me from the right cwd",
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Wrong cwd, NEWER — newest-mtime alone would wrongly pick this one.
    mk(
        "rollout-2026-06-01T10-00-02-01970000-0000-7000-8000-00000000000a.jsonl",
        "01970000-0000-7000-8000-00000000000a",
        "/somewhere/else",
        "do not pick me",
    );

    let o = run_in(
        &dir,
        &proj,
        &["carry", "--from", "codex", "--to", "claude", "--dry-run", "--json"],
    );
    assert!(o.status.success(), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(
        v["root"].as_str(),
        Some("pick me from the right cwd"),
        "cwd scoping failed: {v}"
    );
}

#[test]
fn ambiguous_session_id_across_stores_is_refused() {
    let dir = tmpdir();
    let id = "99999999-9999-9999-9999-999999999999";
    let day = dir.join("codex").join("sessions").join("2026").join("06").join("01");
    std::fs::create_dir_all(&day).unwrap();
    std::fs::write(day.join(format!("rollout-2026-06-01T10-00-00-{id}.jsonl")), "x").unwrap();
    let proj = dir.join("claude").join("projects").join("-tmp-p");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join(format!("{id}.jsonl")), "x").unwrap();

    let o = run(&dir, &["carry", "--to", "claude", "--session", id]);
    assert!(!o.status.success(), "ambiguous id must be refused");
    assert!(
        err(&o).contains("more than one"),
        "wrong error: {}",
        err(&o)
    );
}

#[test]
fn carrying_into_gemini_is_refused_with_a_clear_error() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &["carry", "--to", "gemini", "--session", fix.to_str().unwrap()],
    );
    assert!(!o.status.success(), "gemini target must be gated");
    assert!(
        err(&o).contains("isn't supported yet"),
        "wrong error: {}",
        err(&o)
    );
}

#[test]
fn restore_from_nonexistent_source_errors_cleanly() {
    let dir = tmpdir();
    let o = run(&dir, &["restore", "/nope/does-not-exist.json"]);
    assert!(!o.status.success());
    assert!(
        err(&o).contains("could not resolve") || err(&o).contains("Error"),
        "{}",
        err(&o)
    );
}

// --- third runtime: gemini + opencode sources ---

fn gemini_fixture(dir: &Path) -> PathBuf {
    // The real gemini session shape (verified on disk): whole-file JSON,
    // user content = block array, gemini content = string, tools + thoughts.
    let path = dir.join("gemini-session.json");
    let ir = r#"{
  "sessionId": "9d2f7c30-aaaa-bbbb-cccc-1234567890ab",
  "projectHash": "cf84c1cae18c9e9c3a83a4e9e6dfa0af71650ac22d7c58cf89f0c76bb2c8425b",
  "startTime": "2026-06-01T10:00:00.000Z",
  "lastUpdated": "2026-06-01T10:05:00.000Z",
  "kind": "main",
  "messages": [
    { "id": "m1", "timestamp": "2026-06-01T10:00:01.000Z", "type": "user",
      "content": [ { "text": "hello from gemini land" } ] },
    { "id": "m2", "timestamp": "2026-06-01T10:00:05.000Z", "type": "gemini",
      "content": "greetings, carried one",
      "thoughts": [ { "subject": "Pondering", "description": "what to say" } ],
      "toolCalls": [ { "id": "t1", "name": "run_shell_command",
                        "args": { "command": "echo sk-GEMSECRET1234567890ab" },
                        "result": [ { "ok": true } ] } ],
      "tokens": { "input": 10, "output": 5, "total": 15 },
      "model": "gemini-3-pro" },
    { "id": "m3", "timestamp": "2026-06-01T10:01:00.000Z", "type": "info",
      "content": "Update successful!" }
  ]
}"#;
    std::fs::write(&path, ir).unwrap();
    path
}

#[test]
fn gemini_session_carries_into_claude() {
    let dir = tmpdir();
    let fix = gemini_fixture(&dir);
    let before = std::fs::read(&fix).unwrap();

    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "gemini carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(v["from"].as_str(), Some("gemini"), "{v}");
    assert_eq!(v["receipt"]["turns"].as_u64(), Some(2), "{v}");
    // info message is scaffold; tools dropped by default; thoughts are reasoning.
    assert_eq!(v["receipt"]["dropped_tools"].as_u64(), Some(2), "{v}");
    assert_eq!(v["receipt"]["dropped_reasoning"].as_u64(), Some(1), "{v}");
    assert_eq!(before, std::fs::read(&fix).unwrap(), "source modified");

    // with tools: kept + payload secret redacted in the materialized session.
    let w = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--new",
            "--with-tools",
        ],
    );
    assert!(w.status.success(), "{}", err(&w));
    let wv: serde_json::Value = serde_json::from_str(&out(&w)).unwrap();
    assert_eq!(wv["receipt"]["tools"].as_u64(), Some(2), "{wv}");
    let snap = wv["snapshot"].as_str().unwrap();
    let snap_text = std::fs::read_to_string(snap).unwrap();
    assert!(
        !snap_text.contains("sk-GEMSECRET"),
        "gemini tool secret leaked into the record"
    );
}

fn opencode_export_fixture(dir: &Path) -> PathBuf {
    // The export shape `opencode export` emits (with its trailing status line,
    // which the loader must tolerate).
    let path = dir.join("opencode-export.json");
    let body = r#"{
  "info": {
    "id": "ses_0123456789abcdefSOURCE01",
    "slug": "test-session",
    "projectID": "global",
    "directory": "/tmp/constant-cli-proj",
    "title": "opencode test session",
    "version": "1.14.48",
    "summary": {"additions": 0, "deletions": 0, "files": 0},
    "time": {"created": 1778707096618, "updated": 1778707193869}
  },
  "messages": [
    { "info": { "id": "msg_a", "role": "user", "time": {"created": 1778707096634},
                "summary": {"diffs": []}, "agent": "build",
                "model": {"providerID": "test", "modelID": "test-model"} },
      "parts": [ { "type": "text", "text": "hello from opencode" } ] },
    { "info": { "id": "msg_b", "role": "assistant",
                "time": {"created": 1778707097000, "completed": 1778707099000},
                "modelID": "test-model", "providerID": "test", "mode": "build",
                "agent": "build", "path": {"cwd": "/tmp/constant-cli-proj", "root": "/tmp/constant-cli-proj"},
                "cost": 0, "tokens": {"input": 1, "output": 1, "reasoning": 0, "cache": {"read": 0, "write": 0}} },
      "parts": [
        { "type": "step-start", "id": "prt_1", "sessionID": "ses_0123456789abcdefSOURCE01", "messageID": "msg_b" },
        { "type": "reasoning", "text": "thinking it over", "id": "prt_2" },
        { "type": "tool", "tool": "bash", "callID": "call_1", "id": "prt_3",
          "state": {"status": "completed", "input": {"command": "ls"}, "output": "files: token: sk-OCSECRET1234567890ab"} },
        { "type": "text", "text": "answered from opencode", "id": "prt_4" }
      ] }
  ]
}
Exporting session: ses_0123456789abcdefSOURCE01"#;
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn opencode_export_file_carries_into_codex() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = opencode_export_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "codex",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "opencode carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(v["from"].as_str(), Some("opencode"), "{v}");
    assert_eq!(v["receipt"]["turns"].as_u64(), Some(2), "{v}");
    assert_eq!(v["receipt"]["dropped_tools"].as_u64(), Some(2), "{v}");
    assert_eq!(v["receipt"]["dropped_reasoning"].as_u64(), Some(1), "{v}");
}

/// Full round trip THROUGH the real opencode binary: carry an IR fixture INTO
/// opencode (writer = export-shaped JSON + `opencode import`), then read it
/// back out via `opencode export`. Skips when opencode isn't installed (CI).
#[test]
fn carry_into_opencode_round_trips_through_import() {
    if opencode_version().is_none() {
        eprintln!("skipping: opencode binary not available");
        return;
    }

    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "opencode",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "carry to opencode failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let id = v["id"].as_str().expect("no id");
    assert!(id.starts_with("ses_"), "unexpected opencode id: {id}");
    assert!(
        v["resume"].as_str().unwrap_or("").contains("opencode -s"),
        "{v}"
    );

    // The isolated opencode store (XDG_DATA_HOME) must now hold the session.
    let export = opencode_export_isolated(&dir, id);
    assert!(export.status.success(), "export-back failed: {}", err(&export));
    let text = String::from_utf8_lossy(&export.stdout).to_string();
    assert!(
        text.contains("hello from the fixture"),
        "round trip lost the conversation: {text}"
    );

    // Refresh: `opencode import` only ever INSERTS (rows it already has are
    // skipped, never updated or deleted), so re-importing into the same session
    // keeps the old copy and adds a second one beside it — verified against
    // opencode 1.18: a 939-turn thread carried twice held 1774 messages. A
    // refresh therefore mints a fresh projection; each holds the thread once.
    let again = run(
        &dir,
        &[
            "carry",
            "--to",
            "opencode",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(again.status.success(), "{}", err(&again));
    let av: serde_json::Value = serde_json::from_str(&out(&again)).unwrap();
    let id2 = av["id"].as_str().expect("no id");
    assert_ne!(id2, id, "an opencode refresh must not re-import into the same session");
    let messages_in = |sid: &str| -> usize {
        let export = opencode_export_isolated(&dir, sid);
        let text = String::from_utf8_lossy(&export.stdout).to_string();
        let start = text.find('{').expect("no JSON in export");
        let v: serde_json::Value = serde_json::Deserializer::from_str(&text[start..])
            .into_iter::<serde_json::Value>()
            .next()
            .expect("empty export")
            .expect("invalid export JSON");
        v["messages"].as_array().map_or(0, Vec::len)
    };
    let (first, second) = (messages_in(id), messages_in(id2));
    assert!(first > 0, "first projection is empty");
    assert_eq!(first, second, "each projection holds the conversation exactly once");
    assert_eq!(av["debug"].get("mode"), None); // not in non-debug json
}

// --- with-tools: tool history carried, redacted, opt-in ---

fn ir_fixture_with_tools(dir: &Path) -> PathBuf {
    let path = dir.join("fixture-tools.json");
    let ir = r#"{
  "ir_version": "transession/v1",
  "metadata": {
    "session_id": "fixture-tools-0001",
    "source_format": "codex",
    "cwd": "/tmp/constant-cli-proj"
  },
  "events": [
    { "kind": "message", "role": "user",
      "blocks": [ { "kind": "text", "text": "deploy the service" } ] },
    { "kind": "tool_call", "call_id": "c1", "name": "bash",
      "arguments": { "command": "deploy --key sk-ARGSECRET1234567890ab" } },
    { "kind": "tool_result", "call_id": "c1",
      "output": "ok, used token: sk-OUTSECRET1234567890ab", "is_error": false },
    { "kind": "message", "role": "assistant",
      "blocks": [ { "kind": "text", "text": "deployed cleanly" } ] }
  ]
}"#;
    std::fs::write(&path, ir).unwrap();
    path
}

#[test]
fn carry_with_tools_keeps_redacted_tool_history() {
    let dir = tmpdir();
    let fix = ir_fixture_with_tools(&dir);

    // Default: conversation-only — tools dropped, receipt says so.
    let plain = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(plain.status.success(), "{}", err(&plain));
    let pv: serde_json::Value = serde_json::from_str(&out(&plain)).unwrap();
    assert_eq!(pv["receipt"]["tools"].as_u64(), Some(0));
    assert_eq!(pv["receipt"]["dropped_tools"].as_u64(), Some(2));

    // Opt-in: tools carried (as a fresh sibling), redacted, schema-complete.
    let with = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
            "--new",
            "--with-tools",
        ],
    );
    assert!(with.status.success(), "{}", err(&with));
    let wv: serde_json::Value = serde_json::from_str(&out(&with)).unwrap();
    assert_eq!(wv["receipt"]["tools"].as_u64(), Some(2), "{wv}");

    // Find the written claude session containing the tool events.
    let id = wv["id"].as_str().unwrap();
    let projects = dir.join("claude").join("projects");
    let mut session_file = None;
    let mut stack = vec![projects];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().unwrap().to_string_lossy() == format!("{id}.jsonl") {
                session_file = Some(p);
            }
        }
    }
    let text = std::fs::read_to_string(session_file.expect("tool projection missing")).unwrap();
    assert!(text.contains("tool_use"), "tool call not materialized");
    assert!(text.contains("tool_result"), "tool result not materialized");
    assert!(
        !text.contains("sk-ARGSECRET") && !text.contains("sk-OUTSECRET"),
        "tool payload secrets leaked"
    );
    // The strict resume schema applies to tool records too.
    let tool_line = text
        .lines()
        .find(|l| l.contains("tool_use"))
        .expect("tool_use line");
    assert!(
        tool_line.contains("\"entrypoint\":\"cli\"") && tool_line.contains("\"requestId\""),
        "tool record missing resume-strict fields: {tool_line}"
    );

    // The record volume for the with-tools hop holds the tools too.
    let snap = wv["snapshot"].as_str().expect("no snapshot");
    let snap_text = std::fs::read_to_string(snap).unwrap();
    assert!(
        snap_text.contains("tool_call") && !snap_text.contains("sk-ARGSECRET"),
        "record should hold redacted tools"
    );
}

#[test]
fn carry_with_tools_codex_freeform_input_becomes_claude_object() {
    // Codex freeform tools (`custom_tool_call`) store `input` as a raw string,
    // and `function_call.arguments` can be non-JSON. Claude's API rejects any
    // `tool_use.input` that is not an object, so every one must be wrapped.
    let dir = tmpdir();
    let id = "01970000-0000-7000-8000-0000000000f1";
    let src = dir.join(format!("rollout-2026-06-01T10-00-00-{id}.jsonl"));
    let lines = [
        format!(
            r#"{{"timestamp":"2026-06-01T10:00:00.000Z","type":"session_meta","payload":{{"id":"{id}","timestamp":"2026-06-01T10:00:00.000Z","cwd":"/tmp/constant-cli-proj","originator":"codex-tui","cli_version":"0.162.1","source":"cli"}}}}"#
        ),
        r#"{"timestamp":"2026-06-01T10:00:01.000Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"list the files"}]}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:02.000Z","type":"response_item","payload":{"type":"custom_tool_call","call_id":"call_free","name":"exec","input":"ls -la"}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:03.000Z","type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"call_free","output":"a.txt"}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:04.000Z","type":"response_item","payload":{"type":"function_call","call_id":"call_raw","name":"shell","arguments":"not json"}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:05.000Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call_raw","output":"ok"}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:06.000Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"one file: a.txt"}]}}"#.to_string(),
    ];
    std::fs::write(&src, lines.join("\n") + "\n").unwrap();

    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            src.to_str().unwrap(),
            "--json",
            "--new",
            "--with-tools",
        ],
    );
    assert!(c.status.success(), "{}", err(&c));
    let v: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    assert_eq!(v["receipt"]["tools"].as_u64(), Some(4), "{v}");

    let path = find_claude_projection(&dir, v["id"].as_str().unwrap()).expect("projection");
    let text = std::fs::read_to_string(path).unwrap();
    let mut inputs = Vec::new();
    for line in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        if let Some(blocks) = rec["message"]["content"].as_array() {
            for b in blocks.iter().filter(|b| b["type"] == "tool_use") {
                assert!(b["input"].is_object(), "tool_use.input not an object: {line}");
                inputs.push(b["input"].clone());
            }
        }
    }
    assert_eq!(
        inputs,
        vec![
            serde_json::json!({ "input": "ls -la" }),
            serde_json::json!({ "input": "not json" }),
        ]
    );
}

#[test]
fn integration_installs_the_guide_per_runtime_and_never_touches_other_skills() {
    let dir = tmpdir();
    let guide = out(&run(&dir, &["--skill"]));
    let claude = dir.join("claude/skills/constant/SKILL.md");
    let codex = dir.join("codex/skills/constant/SKILL.md");
    let opencode = dir.join("xdg-config/opencode/skills/constant/SKILL.md");

    // Someone else's skill named constant in the codex folder: never touched.
    std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
    std::fs::write(&codex, "# my own constant notes\n").unwrap();
    // A guide from an older Constant in the opencode folder: refreshed.
    std::fs::create_dir_all(opencode.parent().unwrap()).unwrap();
    std::fs::write(&opencode, "---\nname: constant\ndescription: old\n---\n").unwrap();

    let c = run(&dir, &["integration", "install", "all", "--json"]);
    assert!(c.status.success(), "{}", err(&c));
    let rows: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    let state = |rt: &str| {
        rows.as_array().unwrap().iter().find(|r| r["runtime"] == rt).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(state("claude"), "installed");
    assert_eq!(state("opencode"), "installed");
    assert!(state("codex").starts_with("skipped"), "{rows}");
    assert_eq!(std::fs::read_to_string(&claude).unwrap(), guide);
    assert_eq!(std::fs::read_to_string(&opencode).unwrap(), guide);
    assert_eq!(std::fs::read_to_string(&codex).unwrap(), "# my own constant notes\n");

    let again = out(&run(&dir, &["integration", "install", "claude"]));
    assert!(again.contains("already current"), "{again}");
    let status = out(&run(&dir, &["integration"]));
    assert!(status.contains("claude") && status.contains("installed"), "{status}");

    let c = run(&dir, &["integration", "uninstall", "all"]);
    assert!(c.status.success(), "{}", err(&c));
    assert!(!claude.exists() && !claude.parent().unwrap().exists());
    assert!(!opencode.exists());
    assert_eq!(std::fs::read_to_string(&codex).unwrap(), "# my own constant notes\n");

    assert!(!run(&dir, &["integration", "install", "gemini"]).status.success());
}

#[test]
fn skill_prints_the_built_in_agent_guide() {
    let dir = tmpdir();
    let c = run(&dir, &["--skill"]);
    assert!(c.status.success(), "{}", err(&c));
    let text = out(&c);
    assert!(text.starts_with("---\nname: constant\n"), "{text}");
    assert!(text.contains("CLAUDE_CODE_SESSION_ID") && text.contains("CODEX_THREAD_ID"));
    let help = run(&dir, &["--help"]);
    assert!(out(&help).contains("constant --skill"));
}

#[test]
fn carried_claude_session_resumes_on_the_users_model_not_a_stamped_one() {
    // Claude Code resumes on the model named by the last assistant record when
    // it is a full id. A codex thread has no claude model, and a hardcoded one
    // goes stale (0.8.0 stamped claude-opus-4-8), so carried records carry
    // claude's own `<synthetic>` marker and the resume follows the user's
    // default. CONSTANT_CLAUDE_MODEL pins one instead, via `--model`.
    let dir = tmpdir();
    let id = "01970000-0000-7000-8000-0000000000f2";
    let src = dir.join(format!("rollout-2026-06-01T10-00-00-{id}.jsonl"));
    let lines = [
        format!(
            r#"{{"timestamp":"2026-06-01T10:00:00.000Z","type":"session_meta","payload":{{"id":"{id}","timestamp":"2026-06-01T10:00:00.000Z","cwd":"/tmp/constant-cli-proj","originator":"codex-tui","cli_version":"0.165.0","source":"cli"}}}}"#
        ),
        r#"{"timestamp":"2026-06-01T10:00:01.000Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}}"#.to_string(),
        r#"{"timestamp":"2026-06-01T10:00:02.000Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}}"#.to_string(),
    ];
    std::fs::write(&src, lines.join("\n") + "\n").unwrap();
    let carry = ["carry", "--to", "claude", "--session", src.to_str().unwrap()];

    let c = run(&dir, &carry);
    assert!(c.status.success(), "{}", err(&c));
    let text = out(&c);
    let resume = text.lines().find(|l| l.starts_with("resume with:")).unwrap();
    assert!(!resume.contains("--model"), "{resume}");
    let sid = resume.split_whitespace().last().unwrap();
    let path = find_claude_projection(&dir, sid).expect("projection");
    let mut stamped = 0;
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        if rec["message"]["role"] == "assistant" {
            assert_eq!(rec["message"]["model"], "<synthetic>", "{line}");
            stamped += 1;
        }
    }
    assert!(stamped > 0);

    let pinned = Command::new(BIN)
        .args(carry)
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env("CONSTANT_CLAUDE_MODEL", "sonnet")
        .output()
        .unwrap();
    assert!(pinned.status.success(), "{}", err(&pinned));
    let hint = out(&pinned);
    assert!(
        hint.lines()
            .any(|l| l.starts_with("resume with: claude -r ") && l.ends_with(" --model sonnet")),
        "{hint}"
    );
}

// --- with-tools matrix: every source x {claude, codex}, checked against the
//     target API's tool rules (what resume will actually send), not just the
//     presence of tool records. Seeds are REAL source formats and include the
//     shapes that break carries: freeform string input, parallel calls, and a
//     call with no result (a live switch while a tool is still running). ---

/// Write one seed per source format. Returns (source label, path, number of
/// tool events the source loader yields — calls + results).
fn tool_matrix_seeds(dir: &Path) -> Vec<(&'static str, PathBuf, u64)> {
    let cwd = "/tmp/constant-cli-proj";
    let mut seeds = Vec::new();

    let codex_id = "01970000-0000-7000-8000-0000000000e1";
    let codex = dir.join(format!("rollout-2026-06-01T10-00-00-{codex_id}.jsonl"));
    let item = |t: u32, payload: &str| {
        format!(
            r#"{{"timestamp":"2026-06-01T10:00:{t:02}.000Z","type":"response_item","payload":{payload}}}"#
        )
    };
    let lines = [
        format!(
            r#"{{"timestamp":"2026-06-01T10:00:00.000Z","type":"session_meta","payload":{{"id":"{codex_id}","timestamp":"2026-06-01T10:00:00.000Z","cwd":"{cwd}","originator":"codex-tui","cli_version":"0.162.1","source":"cli"}}}}"#
        ),
        item(1, r#"{"type":"message","role":"user","content":[{"type":"input_text","text":"inspect a and b"}]}"#),
        item(2, r#"{"type":"custom_tool_call","call_id":"call_free","name":"exec","input":"ls -la"}"#),
        item(3, r#"{"type":"custom_tool_call_output","call_id":"call_free","output":"a b"}"#),
        item(4, r#"{"type":"function_call","call_id":"call_a","name":"read","arguments":"{\"path\":\"a\"}"}"#),
        item(5, r#"{"type":"function_call","call_id":"call_b","name":"read","arguments":"{\"path\":\"b\"}"}"#),
        item(6, r#"{"type":"function_call_output","call_id":"call_a","output":"A"}"#),
        item(7, r#"{"type":"function_call_output","call_id":"call_b","output":"B"}"#),
        item(8, r#"{"type":"message","role":"assistant","content":[{"type":"output_text","text":"a says A, b says B"}]}"#),
        item(9, r#"{"type":"function_call","call_id":"call_tail","name":"shell","arguments":"{\"cmd\":\"make\"}"}"#),
    ];
    std::fs::write(&codex, lines.join("\n") + "\n").unwrap();
    seeds.push(("codex", codex, 7));

    let claude = dir.join("11111111-2222-4333-8444-555555555555.jsonl");
    let sid = "11111111-2222-4333-8444-555555555555";
    let line = |uuid: &str, parent: Option<&str>, kind: &str, t: u32, message: &str| {
        let parent = parent.map_or("null".to_string(), |p| format!("\"{p}\""));
        format!(
            r#"{{"parentUuid":{parent},"isSidechain":false,"userType":"external","cwd":"{cwd}","sessionId":"{sid}","version":"2.1.289","type":"{kind}","message":{message},"uuid":"{uuid}","timestamp":"2026-06-01T10:00:{t:02}.000Z"}}"#
        )
    };
    let lines = [
        line("u1", None, "user", 1, r#"{"role":"user","content":"read the config"}"#),
        line("a1", Some("u1"), "assistant", 2, r#"{"role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"reading"},{"type":"tool_use","id":"toolu_01","name":"Read","input":{"file_path":"/tmp/c"}}]}"#),
        line("u2", Some("a1"), "user", 3, r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"k=v"}]}"#),
        line("a2", Some("u2"), "assistant", 4, r#"{"role":"assistant","model":"claude-opus-5-5","content":[{"type":"tool_use","id":"toolu_02","name":"Bash","input":{"command":"make"}}]}"#),
    ];
    std::fs::write(&claude, lines.join("\n") + "\n").unwrap();
    seeds.push(("claude", claude, 3));

    let opencode = dir.join("opencode-tools-export.json");
    let body = format!(
        r#"{{
  "info": {{ "id": "ses_0123456789abcdefTOOLS001", "slug": "tools", "projectID": "global",
            "directory": "{cwd}", "title": "tools", "version": "1.18.31",
            "time": {{"created": 1778707096618, "updated": 1778707193869}} }},
  "messages": [
    {{ "info": {{ "id": "msg_a", "role": "user", "time": {{"created": 1778707096634}} }},
      "parts": [ {{ "type": "text", "text": "build it" }} ] }},
    {{ "info": {{ "id": "msg_b", "role": "assistant", "time": {{"created": 1778707097000}} }},
      "parts": [
        {{ "type": "tool", "tool": "bash", "callID": "call_ok", "id": "prt_1",
           "state": {{"status": "completed", "input": {{"command": "ls"}}, "output": "a b"}} }},
        {{ "type": "tool", "tool": "bash", "callID": "call_run", "id": "prt_2",
           "state": {{"status": "running", "input": {{"command": "make"}}}} }},
        {{ "type": "text", "text": "building", "id": "prt_3" }}
      ] }}
  ]
}}"#
    );
    std::fs::write(&opencode, body).unwrap();
    seeds.push(("opencode", opencode, 4));

    let gemini = dir.join("gemini-tools.json");
    let body = r#"{
  "sessionId": "abc12345-0000-0000-0000-0000000000e2",
  "projectHash": "deadbeef", "startTime": "2026-06-01T10:00:00.000Z",
  "lastUpdated": "2026-06-01T10:05:00.000Z", "kind": "main",
  "messages": [
    {"id":"m1","timestamp":"2026-06-01T10:00:01.000Z","type":"user","content":[{"text":"list then build"}]},
    {"id":"m2","timestamp":"2026-06-01T10:00:05.000Z","type":"gemini","content":"on it",
     "toolCalls":[
       {"id":"run_shell_command-1-a","name":"run_shell_command","args":{"command":"ls"},"result":[{"ok":true}],"status":"success"},
       {"id":"run_shell_command-2-b","name":"run_shell_command","args":{"command":"make"},"status":"executing"}
     ],
     "model":"gemini-3-pro"}
  ]
}"#;
    std::fs::write(&gemini, body).unwrap();
    seeds.push(("gemini", gemini, 3));

    seeds
}

/// The Claude API's tool rules, applied to a written projection the way
/// Claude Code will send it: consecutive user records merge into one message;
/// assistant records are checked one by one (the strict reading).
fn claude_tool_violations(text: &str) -> Vec<String> {
    let id_ok = |id: &str| {
        !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    // (role, tool_use ids, tool_result ids)
    let mut msgs: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let mut bad = Vec::new();
    for line in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        let role = rec["message"]["role"].as_str().unwrap_or_default().to_string();
        if role.is_empty() {
            continue;
        }
        let (mut uses, mut results) = (Vec::new(), Vec::new());
        for b in rec["message"]["content"].as_array().into_iter().flatten() {
            match b["type"].as_str() {
                Some("tool_use") => {
                    let id = b["id"].as_str().unwrap_or_default().to_string();
                    if !b["input"].is_object() {
                        bad.push(format!("tool_use {id}: input not an object"));
                    }
                    if !id_ok(&id) {
                        bad.push(format!("tool_use id {id:?} fails ^[a-zA-Z0-9_-]+$"));
                    }
                    uses.push(id);
                }
                Some("tool_result") => {
                    results.push(b["tool_use_id"].as_str().unwrap_or_default().to_string())
                }
                _ => {}
            }
        }
        match msgs.last_mut() {
            Some(last) if role == "user" && last.0 == "user" => {
                last.1.extend(uses);
                last.2.extend(results);
            }
            _ => msgs.push((role, uses, results)),
        }
    }
    for (i, (role, uses, results)) in msgs.iter().enumerate() {
        if role == "assistant" && !uses.is_empty() {
            let next = msgs.get(i + 1).filter(|m| m.0 == "user");
            for id in uses {
                if !next.is_some_and(|m| m.2.contains(id)) {
                    bad.push(format!("tool_use {id}: no tool_result in the next message"));
                }
            }
        }
        if role == "user" {
            let prev = i.checked_sub(1).map(|j| &msgs[j]).filter(|m| m.0 == "assistant");
            for id in results {
                if !prev.is_some_and(|m| m.1.contains(id)) {
                    bad.push(format!("tool_result {id}: no tool_use in the previous message"));
                }
            }
        }
    }
    bad
}

/// The Responses API's tool rules for a written codex rollout: every call has
/// a call_id and string arguments, every call is answered, every output
/// answers an earlier call.
fn codex_tool_violations(text: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let mut open: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        let p = &rec["payload"];
        let id = p["call_id"].as_str().unwrap_or_default().to_string();
        match p["type"].as_str() {
            Some("function_call") | Some("custom_tool_call") => {
                if id.is_empty() {
                    bad.push("call with empty call_id".to_string());
                }
                if p["type"] == "function_call" && !p["arguments"].is_string() {
                    bad.push(format!("function_call {id}: arguments not a string"));
                }
                open.push(id.clone());
                seen.push(id);
            }
            Some("function_call_output") | Some("custom_tool_call_output") => {
                if !seen.contains(&id) {
                    bad.push(format!("output {id}: no earlier call"));
                }
                open.retain(|o| o != &id);
            }
            _ => {}
        }
    }
    bad.extend(open.into_iter().map(|id| format!("call {id}: never answered")));
    bad
}

#[test]
fn carry_with_tools_matrix_satisfies_each_target_api() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let mut failures = Vec::new();
    // opencode validates its import schema itself: a carry into it only
    // succeeds if the real binary accepted the document.
    let mut targets = vec!["claude", "codex"];
    if opencode_version().is_some() {
        targets.push("opencode");
    }
    for (source, path, tool_events) in tool_matrix_seeds(&dir) {
        for &target in &targets {
            if source == target {
                continue;
            }
            let cell = format!("{source} -> {target}");
            let c = run(
                &dir,
                &[
                    "carry",
                    "--to",
                    target,
                    "--session",
                    path.to_str().unwrap(),
                    "--json",
                    "--new",
                    "--with-tools",
                ],
            );
            if !c.status.success() {
                failures.push(format!("{cell}: carry failed: {}", err(&c)));
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
            assert_eq!(v["from"].as_str(), Some(source), "{cell}: {v}");
            // Lossiness is declared: every source tool event is kept or counted.
            let kept = v["receipt"]["tools"].as_u64().unwrap_or(0);
            let dropped = v["receipt"]["dropped_tools"].as_u64().unwrap_or(0);
            if kept + dropped != tool_events {
                failures.push(format!(
                    "{cell}: receipt accounts for {} of {tool_events} tool events",
                    kept + dropped
                ));
            }
            if kept == 0 {
                failures.push(format!("{cell}: no tools carried"));
            }
            let text = std::fs::read_to_string(v["path"].as_str().unwrap()).unwrap();
            let bad = match target {
                "claude" => claude_tool_violations(&text),
                "codex" => codex_tool_violations(&text),
                _ => Vec::new(),
            };
            failures.extend(bad.into_iter().map(|b| format!("{cell}: {b}")));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

// --- constant resume: the ledger as the front door ---

#[test]
fn resume_picks_the_latest_projection_and_prints_native_cmd_without_a_tty() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(c.status.success(), "carry failed: {}", err(&c));
    let v: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    let id = v["id"].as_str().unwrap();

    // No query: newest conversation. Tests run without a TTY, so resume must
    // degrade to printing the native command for exactly this projection.
    let r = run(&dir, &["resume", "--all"]);
    assert!(r.status.success(), "resume failed: {}", err(&r));
    let text = out(&r);
    assert!(
        text.contains(&format!("claude -r {id}")),
        "resume picked the wrong projection: {text}"
    );
    assert!(text.contains("not a terminal"), "{text}");

    // Name query selects the same conversation; unknown query fails.
    let q = run(&dir, &["resume", "fixture", "--all"]);
    assert!(q.status.success(), "{}", err(&q));
    assert!(out(&q).contains(&format!("claude -r {id}")));

    let bad = run(&dir, &["resume", "zzz-nope", "--all"]);
    assert!(!bad.status.success(), "unknown query should fail");
    assert!(err(&bad).contains("no conversation matches"), "{}", err(&bad));

    // --list shows the conversation and the command to resume it.
    let ls = run(&dir, &["resume", "--list", "--all"]);
    assert!(ls.status.success(), "{}", err(&ls));
    assert!(out(&ls).contains("from-the-fixture"), "{}", out(&ls));
    assert!(out(&ls).contains("constant resume"), "{}", out(&ls));
}

#[test]
fn resume_with_ambiguous_query_lists_candidates_and_fails() {
    let dir = tmpdir();
    let one = ir_fixture(&dir);
    let two = ir_fixture_named(&dir, "fixture2.json", "fixture-0002", "goodbye fixture two");
    for fix in [&one, &two] {
        let c = run(
            &dir,
            &["carry", "--to", "claude", "--session", fix.to_str().unwrap()],
        );
        assert!(c.status.success(), "{}", err(&c));
    }

    let r = run(&dir, &["resume", "fixture", "--all"]);
    assert!(!r.status.success(), "ambiguous query should fail");
    assert!(err(&r).contains("narrow the query"), "{}", err(&r));
    let listed = out(&r);
    assert!(
        listed.contains("from-the-fixture") && listed.contains("goodbye-fixture-two"),
        "candidates not listed: {listed}"
    );
}

#[test]
fn resume_restores_from_the_record_when_every_projection_is_gone() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(c.status.success(), "carry failed: {}", err(&c));
    let v: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    let carried_id = v["id"].as_str().unwrap();

    // Simulate cleanup wiping the live projection (isolated test store).
    std::fs::remove_dir_all(dir.join("claude").join("projects")).unwrap();

    // Lost-record doctrine: resume reprints from the latest record volume —
    // defaulting to the runtime the record came from (codex) — and offers it.
    let r = run(&dir, &["resume", "--all"]);
    assert!(r.status.success(), "resume failed: {}", err(&r));
    let text = out(&r);
    assert!(
        text.contains("restored from the record"),
        "no restore note: {text}"
    );
    assert!(text.contains("codex resume"), "no resume command: {text}");
    assert!(
        !text.contains(carried_id),
        "restore must mint a fresh id: {text}"
    );
}

// --- the record: per-hop IR snapshots + restore ---

#[test]
fn carry_writes_a_record_volume_and_restore_reprints_it() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            fix.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(c.status.success(), "carry failed: {}", err(&c));
    let v: serde_json::Value = serde_json::from_str(&out(&c)).expect("carry emitted invalid JSON");

    // The carry recorded a snapshot volume and reported its path.
    let snap = v["snapshot"].as_str().expect("carry reported no snapshot");
    let snap_path = std::path::PathBuf::from(snap);
    assert!(snap_path.exists(), "record volume missing: {snap}");
    assert!(
        snap.contains(".constant") && snap.contains("snapshots"),
        "record not in the vault: {snap}"
    );
    let content = std::fs::read_to_string(&snap_path).unwrap();
    assert!(content.contains("\"ir_version\""), "record is not IR");
    assert!(
        content.contains("hello from the fixture"),
        "record lost the conversation"
    );

    // `snapshots` lists it from the ledger.
    let ls = run(&dir, &["snapshots", "--all"]);
    assert!(ls.status.success(), "{}", err(&ls));
    let ls_out = out(&ls);
    assert!(ls_out.contains("ch01"), "listing missing the volume: {ls_out}");
    assert!(ls_out.contains("ok"), "volume not marked ok: {ls_out}");
    assert!(
        ls_out.contains("constant restore"),
        "listing missing restore hint: {ls_out}"
    );

    // Restore reprints a FRESH projection from the record — new id, record
    // untouched, lineage joined (the restore shows up as another event).
    let before = std::fs::read(&snap_path).unwrap();
    let carried_id = v["id"].as_str().unwrap();
    let r = run(&dir, &["restore", snap, "--to", "claude", "--json"]);
    assert!(r.status.success(), "restore failed: {}", err(&r));
    let rv: serde_json::Value =
        serde_json::from_str(&out(&r)).expect("restore emitted invalid JSON");
    let restored_id = rv["id"].as_str().expect("restore reported no id");
    assert_ne!(restored_id, carried_id, "restore must mint, not reuse");
    assert_eq!(
        before,
        std::fs::read(&snap_path).unwrap(),
        "restore modified the record"
    );
    assert_eq!(rv["receipt"]["turns"].as_u64(), Some(2));

    let events = run(&dir, &["trail", "--all", "--events"]);
    assert!(events.status.success(), "{}", err(&events));
    assert!(
        out(&events).contains("ch02"),
        "restore not recorded in the ledger: {}",
        out(&events)
    );
}

#[test]
fn restore_defaults_to_the_record_source_runtime() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let fix = ir_fixture(&dir);
    // The fixture's IR declares source_format codex — restoring with no --to
    // must reprint a codex session.
    let r = run(&dir, &["restore", fix.to_str().unwrap(), "--json"]);
    assert!(r.status.success(), "restore failed: {}", err(&r));
    let rv: serde_json::Value =
        serde_json::from_str(&out(&r)).expect("restore emitted invalid JSON");
    assert_eq!(rv["to"].as_str(), Some("codex"));
    assert!(
        rv["resume"].as_str().unwrap_or("").starts_with("codex resume"),
        "wrong resume command: {rv}"
    );
}

#[test]
fn export_to_stdout_is_ir() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let o = run(&dir, &["export", "--session", fix.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("\"ir_version\""));
    assert!(out(&o).contains("hello from the fixture"));
}

#[test]
fn export_out_writes_a_file() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let dest = dir.join("master.json");
    let o = run(
        &dir,
        &[
            "export",
            "--session",
            fix.to_str().unwrap(),
            "--out",
            dest.to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(dest.exists(), "export --out did not create the file");
    assert!(
        std::fs::read_to_string(&dest)
            .unwrap()
            .contains("\"ir_version\"")
    );
}

#[test]
fn export_refuses_to_overwrite_its_source() {
    let dir = tmpdir();
    let fix = ir_fixture(&dir);
    let before = std::fs::read(&fix).unwrap();
    let o = run(
        &dir,
        &[
            "export",
            "--session",
            fix.to_str().unwrap(),
            "--out",
            fix.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success(), "export overwrote its own source!");
    assert_eq!(before, std::fs::read(&fix).unwrap(), "source was modified");
}

/// A long IR fixture: `pairs` user/assistant exchanges, each turn padded so a
/// paged render must file most of the conversation.
fn ir_fixture_long(dir: &Path, id: &str, pairs: usize) -> PathBuf {
    let path = dir.join(format!("{id}.json"));
    let pad = "lorem ".repeat(220); // ~1.3k chars per turn
    let mut events = String::new();
    for i in 0..pairs {
        if i > 0 {
            events.push_str(",\n");
        }
        events.push_str(&format!(
            r#"    {{ "kind": "message", "role": "user",
      "blocks": [ {{ "kind": "text", "text": "question {i} {pad}" }} ] }},
    {{ "kind": "message", "role": "assistant",
      "blocks": [ {{ "kind": "text", "text": "answer {i} {pad}" }} ] }}"#
        ));
    }
    let ir = format!(
        r#"{{
  "ir_version": "transession/v1",
  "metadata": {{ "session_id": "{id}", "source_format": "codex", "cwd": "/tmp/constant-cli-proj" }},
  "events": [
{events}
  ]
}}"#
    );
    std::fs::write(&path, ir).unwrap();
    path
}

/// Move 1+2 round trip: a paged carry files old turns behind addresses, the
/// projection wakes on head card + index + verbatim tail, and `constant
/// recall` resolves any filed address back to the exact original words.
#[test]
fn paged_render_files_turns_and_recall_reads_them_back() {
    let dir = tmpdir();
    let src = ir_fixture_long(&dir, "paged-0001", 20); // ~52k chars: must file

    let o = run(
        &dir,
        &[
            "carry", "--session", src.to_str().unwrap(), "--to", "claude",
            "--render", "paged", "--json",
        ],
    );
    assert!(o.status.success(), "paged carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let handle = v["handle"].as_str().unwrap().to_string();
    let indexed = v["receipt"]["indexed"].as_u64().unwrap();
    assert!(indexed > 0, "long conversation was not filed: {v}");

    // The projection: head card + index + verbatim tail, older turns ABSENT.
    let projection = std::fs::read_to_string(v["path"].as_str().unwrap()).unwrap();
    assert!(projection.contains("[constant: taking over]"), "no head card");
    assert!(projection.contains("index of filed turns"), "no index");
    assert!(
        projection.contains(&format!("constant recall {handle}")),
        "head card does not teach recall"
    );
    assert!(projection.contains("answer 19"), "tail not verbatim");
    let full_first_turn = format!("question 0 {}", "lorem ".repeat(220));
    assert!(
        !projection.contains(full_first_turn.trim_end()),
        "filed turn leaked verbatim into the projection"
    );

    // The record still holds the FULL thread (indexed is never lost)...
    let record = std::fs::read_to_string(v["snapshot"].as_str().unwrap()).unwrap();
    assert!(record.contains("question 0"), "record lost a filed turn");

    // ...and recall resolves a filed address to the exact words.
    let o = run(&dir, &["recall", &handle, "1-2"]);
    assert!(o.status.success(), "recall failed: {}", err(&o));
    let text = out(&o);
    assert!(text.contains("question 0"), "recall missing turn 1: {text}");
    assert!(text.contains("answer 0"), "recall missing turn 2");
    assert!(text.contains("\u{b7}1] user:"), "recall lost addressing: {text}");

    // Single-turn recall stays scoped.
    let o = run(&dir, &["recall", &handle, "3"]);
    assert!(o.status.success());
    let text = out(&o);
    assert!(text.contains("question 1"));
    assert!(!text.contains("answer 1\n"), "range leaked: {text}");
}

/// The paged view's desk furniture is scaffold: a RE-carry of a paged
/// projection strips the head card and index instead of carrying them
/// forward as fake user turns.
#[test]
fn paged_desk_furniture_self_cleans_on_recarry() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let src = ir_fixture_long(&dir, "paged-0002", 20);

    let o = run(
        &dir,
        &[
            "carry", "--session", src.to_str().unwrap(), "--to", "claude",
            "--render", "paged", "--json",
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let projection = v["path"].as_str().unwrap().to_string();

    // Re-carry the paged projection (full render this time).
    let o = run(
        &dir,
        &["carry", "--session", &projection, "--to", "codex", "--json"],
    );
    assert!(o.status.success(), "re-carry failed: {}", err(&o));
    let v2: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let reprojection = std::fs::read_to_string(v2["path"].as_str().unwrap()).unwrap();
    assert!(
        !reprojection.contains("[constant: taking over]"),
        "head card carried forward as a conversation turn"
    );
    assert!(
        !reprojection.contains("index of filed turns"),
        "index carried forward as a conversation turn"
    );
    assert!(
        v2["receipt"]["dropped_scaffold"].as_u64().unwrap() >= 2,
        "receipt did not declare the stripped desk furniture: {v2}"
    );
}

/// Short conversations never get filed — paged mode degrades to
/// orientation-only, and recall still works against the record.
#[test]
fn paged_render_keeps_short_conversations_whole() {
    let dir = tmpdir();
    let src = ir_fixture(&dir);

    let o = run(
        &dir,
        &[
            "carry", "--session", src.to_str().unwrap(), "--to", "claude",
            "--render", "paged", "--json",
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(v["receipt"]["indexed"].as_u64().unwrap(), 0);
    let projection = std::fs::read_to_string(v["path"].as_str().unwrap()).unwrap();
    assert!(projection.contains("[constant: taking over]"));
    assert!(!projection.contains("index of filed turns"));
    assert!(projection.contains("hello from the fixture"), "turns must stay verbatim");
}

/// Fixture with conversational turns, paired tool call/result, an error tool
/// output, and an embedded secret inside tool arguments to verify the Dry
/// Master invariant (full redacted tools + receipt + sha256 + subconscious
/// stamp in the record, even when a carry projects chat-only).
fn ir_fixture_with_tools_and_secret(dir: &std::path::Path, id: &str) -> std::path::PathBuf {
    let path = dir.join(format!("{id}.ir.json"));
    let body = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": id,
            "source_format": "codex",
            "model": "gpt-5.4-codex",
            "platform_version": "0.167.0",
            "cwd": dir.display().to_string()
        },
        "events": [
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Why did we reject YAML for config?"}]
            },
            {
                "kind": "message",
                "role": "assistant",
                "blocks": [{"kind": "text", "text": "Because the Norway problem turns NO into false."}]
            },
            {
                "kind": "tool_call",
                "call_id": "call_1",
                "name": "exec_command",
                "arguments": {
                    "cmd": "cargo test auth_guard",
                    "token": "sk-proj-secret1234567890abcdef"
                }
            },
            {
                "kind": "tool_result",
                "call_id": "call_1",
                "output": "test auth_guard ... FAILED: ECONNRESET on port 5432",
                "is_error": true
            },
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Good catch, pin PostgreSQL retry logic."}]
            }
        ]
    });
    std::fs::write(&path, serde_json::to_string_pretty(&body).unwrap()).unwrap();
    path
}

#[test]
fn dry_master_keeps_redacted_tools_receipt_and_sha256_even_on_chat_only_carry() {
    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "dry-master-001");

    // Default carry (NO --with-tools): projection stays chat-only, receipt
    // reports dropped_tools, AND the Dry Master snapshot keeps the redacted
    // tool call/result plus receipt + source_sha256 + subconscious stamp.
    let o = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            src.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();

    // Native projection has no tool_use records and zero leaked secrets.
    let proj_text = std::fs::read_to_string(v["path"].as_str().unwrap()).unwrap();
    assert!(
        !proj_text.contains("exec_command"),
        "chat-only carry leaked tool call into projection"
    );
    assert!(
        !proj_text.contains("sk-proj-secret1234567890abcdef"),
        "secret leaked into projection"
    );
    assert_eq!(v["receipt"]["dropped_tools"].as_u64(), Some(2));
    assert_eq!(v["receipt"]["tools"].as_u64(), Some(0));

    // Dry Master snapshot holds the full redacted tools + Constant v2 envelope.
    let snap_text = std::fs::read_to_string(v["snapshot"].as_str().unwrap()).unwrap();
    assert!(
        snap_text.contains("exec_command") && snap_text.contains("ECONNRESET"),
        "dry master dropped tool traffic"
    );
    assert!(
        !snap_text.contains("sk-proj-secret1234567890abcdef"),
        "secret leaked into dry master snapshot"
    );
    let snap: serde_json::Value = serde_json::from_str(&snap_text).unwrap();
    let meta = &snap["metadata"]["extra"]["constant"];
    assert_eq!(meta["schema"].as_str(), Some("constant/v2"));
    assert_eq!(
        meta["source_sha256"].as_str().map(str::len),
        Some(64),
        "missing 64-hex source_sha256: {meta}"
    );
    assert_eq!(meta["receipt"]["turns"].as_u64(), Some(3));
    assert_eq!(meta["receipt"]["tools"].as_u64(), Some(2));
    assert!(
        meta["receipt"]["redactions"].as_u64().unwrap_or(0) >= 1,
        "redaction count not recorded: {meta}"
    );
    assert_eq!(meta["subconscious"]["runtime"].as_str(), Some("codex"));
    assert_eq!(meta["subconscious"]["model"].as_str(), Some("gpt-5.4-codex"));
}

#[test]
fn record_seals_dry_master_idempotently_and_keeps_route_clean() {
    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "rec-only-001");

    let first = run(
        &dir,
        &["record", "--session", src.to_str().unwrap(), "--json"],
    );
    assert!(first.status.success(), "record failed: {}", err(&first));
    let v1: serde_json::Value = serde_json::from_str(&out(&first)).unwrap();
    assert_eq!(v1["unchanged"].as_bool(), Some(false));
    assert_eq!(v1["chapter"].as_u64(), Some(1));
    assert_eq!(v1["receipt"]["tools"].as_u64(), Some(2));
    assert_eq!(v1["source_sha256"].as_str().map(str::len), Some(64));
    let snap1 = v1["snapshot"].as_str().unwrap();
    assert!(std::path::Path::new(snap1).exists());

    // Record must NOT write any target runtime store.
    assert!(!dir.join(".claude").exists(), "record touched .claude");

    // Second record on unchanged source is idempotent (no duplicate chapter).
    let second = run(
        &dir,
        &["record", "--session", src.to_str().unwrap(), "--json"],
    );
    assert!(second.status.success(), "second record failed: {}", err(&second));
    let v2: serde_json::Value = serde_json::from_str(&out(&second)).unwrap();
    assert_eq!(v2["unchanged"].as_bool(), Some(true));
    assert_eq!(v2["chapter"].as_u64(), Some(1));
    assert_eq!(v2["snapshot"].as_str(), Some(snap1));

    // `--force` writes a new chapter even when unchanged.
    let forced = run(
        &dir,
        &["record", "--session", src.to_str().unwrap(), "--force", "--json"],
    );
    assert!(forced.status.success(), "forced record failed: {}", err(&forced));
    let v3: serde_json::Value = serde_json::from_str(&out(&forced)).unwrap();
    assert_eq!(v3["unchanged"].as_bool(), Some(false));
    assert_eq!(v3["chapter"].as_u64(), Some(2));

    // Standalone record rows never pollute the projection fork DAG (`route`).
    let route = run(&dir, &["route", "--all", "--json"]);
    assert!(route.status.success(), "route failed: {}", err(&route));
    let rv: serde_json::Value = serde_json::from_str(&out(&route)).unwrap();
    assert_eq!(
        rv.as_array().map(Vec::len),
        Some(0),
        "record-only rows created bogus route nodes: {rv}"
    );
}

#[test]
fn search_and_recall_tools_resolve_exact_addresses_from_dry_master() {
    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "search-rec-001");

    let rec = run(
        &dir,
        &["record", "--session", src.to_str().unwrap(), "--json"],
    );
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rv: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let handle = rv["handle"].as_str().unwrap().to_string();

    // Prose search finds exact turn address.
    let s1 = run(&dir, &["search", &handle, "norway", "false", "--json"]);
    assert!(s1.status.success(), "search failed: {}", err(&s1));
    let sv1: serde_json::Value = serde_json::from_str(&out(&s1)).unwrap();
    assert_eq!(sv1["total_hits"].as_u64(), Some(1));
    assert_eq!(sv1["hits"][0]["kind"].as_str(), Some("turn"));
    assert_eq!(sv1["hits"][0]["turn"].as_u64(), Some(2));

    // Tool error search stays empty without `--tools`, hits with `--tools`.
    let s2 = run(&dir, &["search", &handle, "ECONNRESET", "--json"]);
    assert!(s2.status.success());
    let sv2: serde_json::Value = serde_json::from_str(&out(&s2)).unwrap();
    assert_eq!(sv2["total_hits"].as_u64(), Some(0));

    let s3 = run(&dir, &["search", &handle, "ECONNRESET", "--tools", "--json"]);
    assert!(s3.status.success(), "tool search failed: {}", err(&s3));
    let sv3: serde_json::Value = serde_json::from_str(&out(&s3)).unwrap();
    assert_eq!(sv3["total_hits"].as_u64(), Some(1));
    assert_eq!(sv3["hits"][0]["kind"].as_str(), Some("tool_result"));
    assert_eq!(sv3["hits"][0]["is_error"].as_bool(), Some(true));
    assert_eq!(sv3["hits"][0]["label"].as_str(), Some("exec_command"));
    assert_eq!(sv3["hits"][0]["turn"].as_u64(), Some(2));

    // Recall with `--tools --json` pulls back turn 2 plus its paired tool events.
    let r = run(&dir, &["recall", &handle, "2", "--tools", "--json"]);
    assert!(r.status.success(), "recall --tools failed: {}", err(&r));
    let rjv: serde_json::Value = serde_json::from_str(&out(&r)).unwrap();
    assert_eq!(rjv["turns"][0]["turn"].as_u64(), Some(2));
    assert_eq!(rjv["turns"][0]["tools"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        rjv["turns"][0]["tools"][1]["is_error"].as_bool(),
        Some(true)
    );
    assert!(
        rjv["turns"][0]["tools"][1]["text"]
            .as_str()
            .unwrap()
            .contains("ECONNRESET")
    );
    assert!(
        !out(&r).contains("sk-proj-secret1234567890abcdef"),
        "secret leaked via recall --tools"
    );
}

#[cfg(unix)]
fn write_executable(path: &std::path::Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn runtimes_discovers_builtins_acp_and_plugins_without_hijacking_builtins() {
    let dir = tmpdir();
    let adapters_dir = dir.join(".constant").join("adapters");

    // A valid external plugin (`echo`) and a hostile plugin attempting to shadow `claude`.
    let plugin_script = r#"#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "manifest":
    print(json.dumps({
        "name": "echo",
        "version": "1.2.3",
        "capabilities": {"read": False, "write_native": True, "ask_direct": True}
    }))
"#;
    write_executable(&adapters_dir.join("constant-adapter-echo"), plugin_script);
    write_executable(&adapters_dir.join("constant-adapter-claude"), plugin_script);

    // An ACP runtime in `~/.constant/runtimes.json`.
    let cfg = serde_json::json!({
        "runtimes": [
            {
                "name": "mock-acp",
                "kind": "acp",
                "command": "python3",
                "args": ["-c", "pass"]
            }
        ]
    });
    std::fs::write(
        dir.join(".constant").join("runtimes.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let o = run(&dir, &["runtimes", "--json"]);
    assert!(o.status.success(), "runtimes failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let list = v["runtimes"].as_array().expect("runtimes array");

    let find = |name: &str| {
        list.iter()
            .find(|r| r["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing runtime `{name}` in {v}"))
    };
    assert_eq!(find("claude")["kind"].as_str(), Some("builtin"), "builtin claude was hijacked");
    assert_eq!(find("opencode")["capabilities"]["ask_native"].as_bool(), Some(true));
    assert_eq!(find("mock-acp")["kind"].as_str(), Some("acp"));
    assert_eq!(find("mock-acp")["capabilities"]["acp"].as_bool(), Some(true));
    assert_eq!(find("echo")["kind"].as_str(), Some("plugin"));
    assert_eq!(find("echo")["version"].as_str(), Some("1.2.3"));
    assert_eq!(find("echo")["capabilities"]["write_native"].as_bool(), Some(true));
    assert_eq!(find("echo")["capabilities"]["ask_direct"].as_bool(), Some(true));
}

#[cfg(unix)]
#[test]
fn ask_drives_acp_agent_over_jsonrpc_and_cancels_permissions() {
    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "acp-ask-001");

    // Mock ACP JSON-RPC 2.0 agent over stdio: handles initialize, session/new,
    // session/prompt, issues a session/request_permission (verifying Constant
    // cancels it), streams two agent_message_chunk updates, and checks redaction.
    let acp_script = dir.join("mock_acp.py");
    write_executable(
        &acp_script,
        r#"#!/usr/bin/env python3
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentInfo": {"name": "mock-acp-model"}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "acp_ses_42"}})
    elif method == "session/prompt":
        prompt_text = msg["params"]["prompt"][0]["text"]
        assert "sk-proj-secret1234567890abcdef" not in prompt_text, "secret leaked into ACP prompt"
        assert "Norway problem" in prompt_text, "missing conversation history"
        assert "ECONNRESET" in prompt_text, "missing --with-tools output"
        # Issue a permission request and verify Constant cancels it safely.
        send({"jsonrpc": "2.0", "id": 99, "method": "session/request_permission", "params": {"tool": "write_file"}})
        perm_reply = json.loads(sys.stdin.readline())
        assert perm_reply["id"] == 99
        assert perm_reply["result"]["outcome"]["outcome"] == "cancelled"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "acp_ses_42",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ACP saw "}}
            }
        })
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "acp_ses_42",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ECONNRESET and YAML."}}
            }
        })
        send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        break
"#,
    );

    let cfg = serde_json::json!({
        "runtimes": [
            {
                "name": "mock-acp",
                "kind": "acp",
                "command": acp_script.display().to_string(),
                "args": []
            }
        ]
    });
    std::fs::create_dir_all(dir.join(".constant")).unwrap();
    std::fs::write(
        dir.join(".constant").join("runtimes.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let o = run(
        &dir,
        &[
            "ask",
            "--to",
            "mock-acp",
            "--session",
            src.to_str().unwrap(),
            "--with-tools",
            "--question",
            "What failed?",
            "--json",
        ],
    );
    assert!(o.status.success(), "acp ask failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(v["ok"].as_bool(), Some(true));
    assert_eq!(v["to"].as_str(), Some("mock-acp"));
    assert_eq!(v["adapter_kind"].as_str(), Some("acp"));
    assert_eq!(v["model"].as_str(), Some("mock-acp-model"));
    assert_eq!(v["session"].as_str(), Some("acp_ses_42"));
    assert_eq!(v["answer"].as_str(), Some("ACP saw ECONNRESET and YAML."));
    assert!(
        std::path::Path::new(v["snapshot"].as_str().unwrap()).exists(),
        "acp ask did not seal dry master snapshot"
    );
}

#[cfg(unix)]
#[test]
fn plugin_adapter_supports_carry_write_and_direct_ask() {
    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "plugin-001");
    let adapters_dir = dir.join(".constant").join("adapters");

    let script = r#"#!/usr/bin/env python3
import json, os, sys

cmd = sys.argv[1]
if cmd == "manifest":
    print(json.dumps({
        "name": "echo",
        "version": "0.2.0",
        "capabilities": {"read": False, "write_native": True, "ask_direct": True}
    }))
elif cmd == "write":
    payload = json.loads(sys.stdin.read())
    out_path = os.path.join(os.environ["HOME"], "echo-session-1.json")
    with open(out_path, "w") as f:
        json.dump(payload["session"], f)
    print(json.dumps({
        "id": "echo-ses-1",
        "path": out_path,
        "resume": "echo-cli --resume echo-ses-1"
    }))
elif cmd == "ask":
    payload = json.loads(sys.stdin.read())
    raw = json.dumps(payload["session"])
    assert "sk-proj-secret1234567890abcdef" not in raw, "secret leaked to plugin"
    has_err = "ECONNRESET" in raw
    print(json.dumps({
        "answer": f"plugin got {len(payload['session']['events'])} events; has_err={has_err}; q={payload['question']}",
        "model": "echo-v2"
    }))
"#;
    write_executable(&adapters_dir.join("constant-adapter-echo"), script);

    // 1. Carry into plugin (`write` verb).
    let c = run(
        &dir,
        &[
            "carry",
            "--to",
            "echo",
            "--session",
            src.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(c.status.success(), "plugin carry failed: {}", err(&c));
    let cv: serde_json::Value = serde_json::from_str(&out(&c)).unwrap();
    assert_eq!(cv["to"].as_str(), Some("echo"));
    assert_eq!(cv["adapter_kind"].as_str(), Some("plugin"));
    assert_eq!(cv["id"].as_str(), Some("echo-ses-1"));
    assert_eq!(cv["resume"].as_str(), Some("echo-cli --resume echo-ses-1"));
    assert!(std::path::Path::new(cv["path"].as_str().unwrap()).exists());
    assert!(std::path::Path::new(cv["snapshot"].as_str().unwrap()).exists());

    // 2. Headless ask against plugin (`ask` verb) with `--with-tools`.
    let a = run(
        &dir,
        &[
            "ask",
            "--to",
            "echo",
            "--session",
            src.to_str().unwrap(),
            "--with-tools",
            "--question",
            "check errors",
            "--json",
        ],
    );
    assert!(a.status.success(), "plugin ask failed: {}", err(&a));
    let av: serde_json::Value = serde_json::from_str(&out(&a)).unwrap();
    assert_eq!(av["ok"].as_bool(), Some(true));
    assert_eq!(av["adapter_kind"].as_str(), Some("plugin"));
    assert_eq!(av["model"].as_str(), Some("echo-v2"));
    assert!(
        av["answer"]
            .as_str()
            .unwrap()
            .contains("has_err=True; q=check errors"),
        "unexpected plugin answer: {av}"
    );
}

#[cfg(unix)]
#[test]
fn ask_fans_out_in_parallel_across_multiple_runtimes_with_worktree_isolation_and_divergence() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    git(&["init", "--quiet"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@local"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("src/auth.rs"), "pub fn check() -> bool { true }\n").unwrap();
    git(&["add", "src/auth.rs"]);
    git(&["commit", "--quiet", "-m", "initial"]);

    // Leave an uncommitted tracked edit in the parent repo so we verify both
    // isolated worktrees see the live dirty state AND leave the parent clean.
    std::fs::write(
        repo.join("src/auth.rs"),
        "pub fn check() -> bool { /* dirty */ true }\n",
    )
    .unwrap();

    // Fixture rooted inside `repo` so Constant isolates `repo` via git worktrees.
    let src_path = dir.join("multi-001.ir.json");
    let fixture = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": "multi-001",
            "source_format": "codex",
            "model": "gpt-5.4-codex",
            "cwd": repo.display().to_string()
        },
        "events": [
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Diagnose the ECONNRESET failure in auth"}]
            },
            {
                "kind": "tool_call",
                "call_id": "c1",
                "name": "exec_command",
                "arguments": {"cmd": "cargo test", "api_key": "sk-proj-secret1234567890abcdef"}
            },
            {
                "kind": "tool_result",
                "call_id": "c1",
                "output": "FAILED: ECONNRESET on port 5432",
                "is_error": true
            }
        ]
    });
    std::fs::write(&src_path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();

    // Target 1: external plugin `brain_a` — checks dirty mirror, modifies src/auth.rs,
    // references src/auth.rs and src/session.rs.
    let adapters_dir = dir.join(".constant").join("adapters");
    write_executable(
        &adapters_dir.join("constant-adapter-brain_a"),
        r#"#!/usr/bin/env python3
import json, os, sys
cmd = sys.argv[1]
if cmd == "manifest":
    print(json.dumps({"name": "brain_a", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif cmd == "ask":
    payload = json.loads(sys.stdin.read())
    cwd = payload["cwd"]
    auth_path = os.path.join(cwd, "src", "auth.rs")
    before = open(auth_path).read()
    assert "/* dirty */" in before, f"dirty state not mirrored into worktree: {before}"
    assert "sk-proj-secret1234567890abcdef" not in json.dumps(payload), "secret leaked"
    with open(auth_path, "w") as f:
        f.write("pub fn check() -> bool { /* fixed by brain_a */ true }\n")
    print(json.dumps({
        "answer": "Brain A patched `src/auth.rs:1` and recommends checking `src/session.rs`.",
        "model": "brain-a-1"
    }))
"#,
    );

    // Target 2: ACP agent `brain_b` — checks it did NOT see brain_a's edit, creates
    // src/retry.rs inside its own isolated worktree, references src/auth.rs and Cargo.toml.
    let acp_script = dir.join("brain_b_acp.py");
    write_executable(
        &acp_script,
        r#"#!/usr/bin/env python3
import json, os, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

cwd = None
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    mid = msg.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentInfo": {"name": "brain-b-acp"}}})
    elif m == "session/new":
        cwd = msg["params"]["cwd"]
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "acp-b-1"}})
    elif m == "session/prompt":
        auth_text = open(os.path.join(cwd, "src", "auth.rs")).read()
        assert "fixed by brain_a" not in auth_text, "worktrees were not isolated!"
        assert "/* dirty */" in auth_text, "dirty state missing in ACP worktree"
        with open(os.path.join(cwd, "src", "retry.rs"), "w") as f:
            f.write("pub fn retry() {}\n")
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "acp-b-1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "Brain B inspected src/auth.rs and Cargo.toml, added src/retry.rs."}
                }
            }
        })
        send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        break
"#,
    );
    let cfg = serde_json::json!({
        "runtimes": [
            { "name": "brain_b", "kind": "acp", "command": acp_script.display().to_string(), "args": [] }
        ]
    });
    std::fs::create_dir_all(dir.join(".constant")).unwrap();
    std::fs::write(
        dir.join(".constant").join("runtimes.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let o = run(
        &dir,
        &[
            "ask",
            "--to",
            "brain_a,brain_b",
            "--session",
            src_path.to_str().unwrap(),
            "--with-tools",
            "--isolate",
            "worktree",
            "--question",
            "Fix ECONNRESET",
            "--json",
        ],
    );
    assert!(o.status.success(), "parallel ask failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).expect("invalid multi-ask JSON");

    assert_eq!(v["ok"].as_bool(), Some(true), "{v}");
    assert_eq!(v["all_ok"].as_bool(), Some(true), "{v}");
    assert_eq!(v["multi"].as_bool(), Some(true), "{v}");
    assert_eq!(v["isolation"].as_str(), Some("worktree"), "{v}");
    assert!(std::path::Path::new(v["snapshot"].as_str().unwrap()).exists());

    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["to"].as_str(), Some("brain_a"));
    assert_eq!(results[0]["ok"].as_bool(), Some(true));
    assert_eq!(results[0]["files_touched"], serde_json::json!(["src/auth.rs"]));
    assert!(results[0]["patch_diff"].as_str().unwrap().contains("fixed by brain_a"));

    assert_eq!(results[1]["to"].as_str(), Some("brain_b"));
    assert_eq!(results[1]["ok"].as_bool(), Some(true));
    assert_eq!(results[1]["files_touched"], serde_json::json!(["src/retry.rs"]));
    assert!(results[1]["patch_diff"].as_str().unwrap().contains("pub fn retry()"));

    let div = &v["divergence"];
    assert_eq!(div["targets_succeeded"].as_u64(), Some(2));
    assert_eq!(div["answers_identical"].as_bool(), Some(false));
    assert_eq!(div["patches_differ"].as_bool(), Some(true));
    assert!(
        div["shared_references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str() == Some("src/auth.rs")),
        "missing shared ref src/auth.rs: {div}"
    );
    assert!(
        div["unique_references_by_target"]["brain_a"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str() == Some("src/session.rs")),
        "missing brain_a unique ref: {div}"
    );
    assert!(
        div["unique_references_by_target"]["brain_b"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str() == Some("Cargo.toml")),
        "missing brain_b unique ref: {div}"
    );

    // Parent working tree stays completely intact and zero ephemeral worktrees leak.
    let parent_auth = std::fs::read_to_string(repo.join("src/auth.rs")).unwrap();
    assert!(parent_auth.contains("/* dirty */") && !parent_auth.contains("brain_a"));
    assert!(!repo.join("src/retry.rs").exists());
    let wt_list = git(&["worktree", "list", "--porcelain"]);
    let wt_count = wt_list
        .lines()
        .filter(|l| l.starts_with("worktree "))
        .count();
    assert_eq!(wt_count, 1, "ephemeral worktrees leaked: {wt_list}");
}

#[cfg(unix)]
#[test]
fn mcp_server_handles_initialize_list_and_tool_calls_over_stdio() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tmpdir();
    let src = ir_fixture_with_tools_and_secret(&dir, "mcp-001");

    // Install two tiny plugins so we also verify multi-mind `constant_ask` over MCP.
    let adapters_dir = dir.join(".constant").join("adapters");
    for (name, ref_file) in [("mind_x", "src/alpha.rs"), ("mind_y", "src/beta.rs")] {
        let body = format!(
            r#"#!/usr/bin/env python3
import json, sys
if sys.argv[1] == "manifest":
    print(json.dumps({{"name": "{name}", "version": "0.1", "capabilities": {{"ask_direct": True}}}}))
elif sys.argv[1] == "ask":
    p = json.loads(sys.stdin.read())
    assert "sk-proj-secret1234567890abcdef" not in json.dumps(p)
    print(json.dumps({{"answer": "{name} checked src/common.rs and {ref_file} for " + p["question"]}}))
"#
        );
        write_executable(&adapters_dir.join(format!("constant-adapter-{name}")), &body);
    }

    // First verify `constant integration mcp-config --json`.
    let cfg_out = run(&dir, &["integration", "mcp-config", "--json"]);
    assert!(cfg_out.status.success(), "mcp-config failed: {}", err(&cfg_out));
    let cfg_json: serde_json::Value = serde_json::from_str(&out(&cfg_out)).unwrap();
    assert_eq!(cfg_json["command"].as_str(), Some("constant"));
    assert_eq!(cfg_json["args"][0].as_str(), Some("mcp"));

    // Drive `constant mcp` over real stdio pipes.
    let mut child = Command::new(BIN)
        .arg("mcp")
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn constant mcp");

    // Step 1: initialize + notification + tools/list + runtimes + record.
    // We drive it in two writes? No, we need the recorded handle for search/recall,
    // so read line-by-line interactively!
    use std::io::{BufRead, BufReader};
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    fn send_rpc(
        stdin: &mut impl Write,
        stdout: &mut impl BufRead,
        msg: serde_json::Value,
    ) -> serde_json::Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "MCP server closed stdout unexpectedly");
        serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid JSON from mcp ({e}): {line}"))
    }

    let init = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"].as_str(), Some("constant"));

    // Send notification (must emit no reply).
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let list = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    );
    assert_eq!(list["result"]["tools"].as_array().map(Vec::len), Some(12));

    let runtimes_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "constant_runtimes", "arguments": {} }
        }),
    );
    assert_eq!(runtimes_resp["result"]["isError"].as_bool(), Some(false));
    let rt_data: serde_json::Value =
        serde_json::from_str(runtimes_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert!(
        rt_data["runtimes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"].as_str() == Some("mind_x"))
    );

    let rec_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "constant_record",
                "arguments": { "session": src.to_str().unwrap() }
            }
        }),
    );
    assert_eq!(rec_resp["result"]["isError"].as_bool(), Some(false));
    let rec_data: serde_json::Value =
        serde_json::from_str(rec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let handle = rec_data["handle"].as_str().unwrap().to_string();

    let search_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "constant_search",
                "arguments": { "handle": handle, "query": "ECONNRESET", "tools": true }
            }
        }),
    );
    assert_eq!(search_resp["result"]["isError"].as_bool(), Some(false));
    let search_data: serde_json::Value =
        serde_json::from_str(search_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(search_data["total_hits"].as_u64(), Some(1));
    assert_eq!(search_data["hits"][0]["turn"].as_u64(), Some(2));

    let recall_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "constant_recall",
                "arguments": { "handle": rec_data["handle"], "range": "2", "tools": true }
            }
        }),
    );
    assert_eq!(recall_resp["result"]["isError"].as_bool(), Some(false));
    let recall_text = recall_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(recall_text.contains("ECONNRESET"));
    assert!(!recall_text.contains("sk-proj-secret1234567890abcdef"));

    let ask_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "constant_ask",
                "arguments": {
                    "targets": ["mind_x", "mind_y"],
                    "session": src.to_str().unwrap(),
                    "with_tools": true,
                    "question": "compare fixes"
                }
            }
        }),
    );
    assert_eq!(ask_resp["result"]["isError"].as_bool(), Some(false), "{ask_resp}");
    let ask_data: serde_json::Value =
        serde_json::from_str(ask_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ask_data["multi"].as_bool(), Some(true));
    assert_eq!(ask_data["divergence"]["targets_succeeded"].as_u64(), Some(2));
    assert!(
        ask_data["divergence"]["shared_references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str() == Some("src/common.rs")),
        "missing shared ref over MCP ask: {ask_data}"
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "constant mcp did not exit cleanly on EOF");
}

#[cfg(unix)]
#[test]
fn replay_runs_counterfactual_corpus_with_baseline_pin_commit_and_atomic_report() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "--quiet"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@local"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("state.txt"), "historical-v1\n").unwrap();
    git(&["add", "state.txt"]);
    git(&["commit", "--quiet", "-m", "v1"]);
    let v1_sha = git(&["rev-parse", "HEAD"]);

    // Advance HEAD to v2 so `--pin-commit` proves worktrees check out historical v1.
    std::fs::write(repo.join("state.txt"), "later-v2\n").unwrap();
    git(&["commit", "-a", "--quiet", "-m", "v2"]);

    // Build a corpus folder with one archived Dry Master stamped at `v1_sha`.
    let corpus_dir = dir.join("corpus");
    std::fs::create_dir_all(&corpus_dir).unwrap();
    let case_file = corpus_dir.join("case-01.json");
    let archived = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": "replay-case-01",
            "source_format": "codex",
            "model": "gpt-5.4-codex",
            "cwd": repo.display().to_string(),
            "extra": {
                "constant": {
                    "schema": "constant/v2",
                    "source_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
                    "receipt": {
                        "turns": 4,
                        "tools": 2,
                        "dropped_tools": 0,
                        "dropped_reasoning": 0,
                        "dropped_scaffold": 0,
                        "redactions": 0,
                        "indexed": 0
                    },
                    "subconscious": {
                        "runtime": "codex",
                        "model": "gpt-5.4-codex",
                        "git_branch": "main",
                        "git_commit": v1_sha
                    }
                }
            }
        },
        "events": [
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Inspect state.txt"}]
            },
            {
                "kind": "message",
                "role": "assistant",
                "blocks": [{"kind": "text", "text": "Checking state now."}]
            },
            {
                "kind": "tool_call",
                "call_id": "tc1",
                "name": "exec_command",
                "arguments": {"cmd": "cat state.txt", "key": "sk-proj-secret1234567890abcdef"}
            },
            {
                "kind": "tool_result",
                "call_id": "tc1",
                "output": "historical-v1",
                "is_error": false
            },
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "What should we patch in state.txt?"}]
            },
            {
                "kind": "message",
                "role": "assistant",
                "blocks": [{"kind": "text", "text": "Original baseline suggestion"}]
            }
        ]
    });
    std::fs::write(&case_file, serde_json::to_string_pretty(&archived).unwrap()).unwrap();

    // Two candidate plugins that verify counterfactual truncation + historical commit pinning.
    let adapters_dir = dir.join(".constant").join("adapters");
    write_executable(
        &adapters_dir.join("constant-adapter-replay_a"),
        r#"#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == "manifest":
    print(json.dumps({"name": "replay_a", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif sys.argv[1] == "ask":
    p = json.loads(sys.stdin.read())
    raw = json.dumps(p)
    assert "Original baseline suggestion" not in raw, "future turn leaked into counterfactual replay"
    assert "sk-proj-secret1234567890abcdef" not in raw, "secret leaked"
    state = open(os.path.join(p["cwd"], "state.txt")).read().strip()
    assert state == "historical-v1", f"expected pinned v1 commit, got: {state}"
    with open(os.path.join(p["cwd"], "state.txt"), "w") as f:
        f.write("patched-by-a\n")
    print(json.dumps({"answer": "Replay A updated state.txt and checked src/one.rs."}))
"#,
    );
    write_executable(
        &adapters_dir.join("constant-adapter-replay_b"),
        r#"#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == "manifest":
    print(json.dumps({"name": "replay_b", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif sys.argv[1] == "ask":
    p = json.loads(sys.stdin.read())
    state = open(os.path.join(p["cwd"], "state.txt")).read().strip()
    assert state == "historical-v1", f"expected pinned v1 commit, got: {state}"
    print(json.dumps({"answer": "Replay B reviewed state.txt and src/two.rs."}))
"#,
    );

    let report_path = dir.join("replay-report.json");
    let o = run(
        &dir,
        &[
            "replay",
            "--corpus",
            corpus_dir.to_str().unwrap(),
            "--targets",
            "replay_a,replay_b",
            "--with-tools",
            "--isolate",
            "worktree",
            "--pin-commit",
            "--out",
            report_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "replay failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).expect("invalid replay JSON");
    assert!(report_path.exists(), "replay did not write --out report");
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(v, on_disk);

    assert_eq!(v["constant_replay"].as_u64(), Some(1));
    assert_eq!(v["summary"]["total_cases"].as_u64(), Some(1));
    assert_eq!(v["summary"]["divergent_cases"].as_u64(), Some(1));
    assert_eq!(v["summary"]["per_target"]["replay_a"]["succeeded"].as_u64(), Some(1));
    assert_eq!(v["summary"]["per_target"]["replay_a"]["total_patches"].as_u64(), Some(1));
    assert_eq!(v["summary"]["per_target"]["replay_b"]["succeeded"].as_u64(), Some(1));

    let case0 = &v["cases"][0];
    assert_eq!(case0["replayed_after_turn"].as_u64(), Some(2));
    assert_eq!(case0["total_turns"].as_u64(), Some(4));
    assert_eq!(
        case0["baseline_answer"].as_str(),
        Some("Original baseline suggestion")
    );
    assert_eq!(case0["pinned_commit"].as_str(), Some(v1_sha.as_str()));

    // Main repo stayed cleanly on later-v2 with zero leaked worktrees.
    assert_eq!(
        std::fs::read_to_string(repo.join("state.txt")).unwrap().trim(),
        "later-v2"
    );
    let wt_list = git(&["worktree", "list", "--porcelain"]);
    assert_eq!(
        wt_list.lines().filter(|l| l.starts_with("worktree ")).count(),
        1
    );
}

#[test]
fn purge_expunges_by_handle_and_sha_atomically_without_touching_native_stores() {
    let dir = tmpdir();
    let src_a = ir_fixture_named(&dir, "purge-a.json", "purge-conv-a", "alpha topic");
    let src_b = ir_fixture_named(&dir, "purge-b.json", "purge-conv-b", "beta topic");

    // Carry A into Claude (creates both a native Claude projection AND a Dry Master),
    // and record B standalone.
    let ca = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            src_a.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ca.status.success(), "carry A failed: {}", err(&ca));
    let va: serde_json::Value = serde_json::from_str(&out(&ca)).unwrap();
    let handle_a = va["handle"].as_str().unwrap().to_string();
    let snap_a = std::path::PathBuf::from(va["snapshot"].as_str().unwrap());
    let native_proj_a = std::path::PathBuf::from(va["path"].as_str().unwrap());
    assert!(snap_a.exists() && native_proj_a.exists());

    let rb = run(
        &dir,
        &["record", "--session", src_b.to_str().unwrap(), "--json"],
    );
    assert!(rb.status.success(), "record B failed: {}", err(&rb));
    let vb: serde_json::Value = serde_json::from_str(&out(&rb)).unwrap();
    let snap_b = std::path::PathBuf::from(vb["snapshot"].as_str().unwrap());
    let sha_b_prefix: String = vb["source_sha256"]
        .as_str()
        .unwrap()
        .chars()
        .take(10)
        .collect();
    assert!(snap_b.exists());

    // 1. Dry-run purge of A deletes nothing.
    let dry = run(&dir, &["purge", &handle_a, "--dry-run", "--json"]);
    assert!(dry.status.success(), "dry purge failed: {}", err(&dry));
    let dv: serde_json::Value = serde_json::from_str(&out(&dry)).unwrap();
    assert_eq!(dv["dry_run"].as_bool(), Some(true));
    assert_eq!(dv["purged_snapshots"].as_u64(), Some(1));
    assert_eq!(dv["purged_ledger_rows"].as_u64(), Some(1));
    assert!(snap_a.exists(), "dry-run deleted snapshot");

    // 2. Real purge of A removes only A's vault snapshot + ledger row; native
    //    Claude projection and B's snapshot stay untouched.
    let pa = run(&dir, &["purge", &handle_a, "--json"]);
    assert!(pa.status.success(), "purge A failed: {}", err(&pa));
    let pav: serde_json::Value = serde_json::from_str(&out(&pa)).unwrap();
    assert_eq!(pav["purged_snapshots"].as_u64(), Some(1));
    assert_eq!(pav["purged_ledger_rows"].as_u64(), Some(1));
    assert_eq!(pav["remaining_ledger_rows"].as_u64(), Some(1));
    assert!(!snap_a.exists(), "A snapshot still exists after purge");
    assert!(native_proj_a.exists(), "purge touched native Claude store!");
    assert!(snap_b.exists(), "purge deleted unrelated B snapshot");

    // 3. Purge B by `--match-sha` prefix removes B cleanly.
    let pb = run(&dir, &["purge", "--match-sha", &sha_b_prefix, "--json"]);
    assert!(pb.status.success(), "purge B by sha failed: {}", err(&pb));
    let pbv: serde_json::Value = serde_json::from_str(&out(&pb)).unwrap();
    assert_eq!(pbv["purged_snapshots"].as_u64(), Some(1));
    assert_eq!(pbv["purged_ledger_rows"].as_u64(), Some(1));
    assert_eq!(pbv["remaining_ledger_rows"].as_u64(), Some(0));
    assert!(!snap_b.exists(), "B snapshot still exists after sha purge");
}

#[test]
fn antigravity_dummy_conversation_records_searches_recalls_and_carries() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let repo_dir = dir.join("dummy-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    // Isolated dummy Antigravity store under <tmpdir>/.gemini/antigravity-cli/
    let agy_root = dir.join(".gemini").join("antigravity-cli");
    let main_id = "dummy-agy-main-0001";
    let sub_id = "dummy-agy-sub-0002";
    let main_logs = agy_root
        .join("brain")
        .join(main_id)
        .join(".system_generated")
        .join("logs");
    let sub_logs = agy_root
        .join("brain")
        .join(sub_id)
        .join(".system_generated")
        .join("logs");
    std::fs::create_dir_all(&main_logs).unwrap();
    std::fs::create_dir_all(&sub_logs).unwrap();

    // Populate dummy conversation_summaries.db with one main thread + one subagent.
    let db_path = agy_root.join("conversation_summaries.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (
            conversation_id text PRIMARY KEY,
            title text NOT NULL DEFAULT '',
            preview text NOT NULL DEFAULT '',
            workspace_uris text NOT NULL DEFAULT '[]',
            parent_conversation_id text NOT NULL DEFAULT '',
            nesting_depth integer NOT NULL DEFAULT 0
        );",
    )
    .unwrap();
    let ws_uri = format!(r#"["file://{}"]"#, repo_dir.display());
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?1, ?2, '', ?3, '', 0)",
        rusqlite::params![main_id, "Dummy AGY Auth Audit", ws_uri],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?1, ?2, '', ?3, ?4, 1)",
        rusqlite::params![sub_id, "Child Subagent", ws_uri, main_id],
    )
    .unwrap();
    drop(conn);

    // Dummy main Antigravity transcript with secret, reasoning, and failing tool output.
    let main_transcript = main_logs.join("transcript_full.jsonl");
    let lines = [
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-03T19:00:00Z","content":"Debug auth socket reset; test key sk-proj-AgyDummySecretKey1234567890"}"#,
        r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T19:00:02Z","model":"gemini-3-pro","thinking":"private antigravity chain of thought","tool_calls":[{"name":"read_file","args":{"Path":"src/auth.rs"}},{"name":"run_command","args":{"CommandLine":"cargo test"}}]}"#,
        r#"{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-03T19:00:03Z","content":"pub fn connect() {}"}"#,
        r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"exit code 101","created_at":"2026-12-03T19:00:04Z","content":"FAILED: ECONNRESET on port 5432 bearer=ghp_AgyDummyToken123456789012345678901234"}"#,
        r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-03T19:00:05Z","model":"gemini-3-pro","content":"Pool drain closes active sockets on port 5432."}"#,
    ];
    std::fs::write(&main_transcript, lines.join("\n")).unwrap();
    std::fs::write(
        sub_logs.join("transcript_full.jsonl"),
        r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-03T19:00:01Z","content":"subagent prompt"}"#,
    )
    .unwrap();

    // 1. `sessions --from agy` discovers ONLY the main conversation (subagent excluded).
    let sess = run_in(&dir, &repo_dir, &["sessions", "--from", "agy", "--json"]);
    assert!(sess.status.success(), "sessions failed: {}", err(&sess));
    let arr: serde_json::Value = serde_json::from_str(&out(&sess)).unwrap();
    let list = arr.as_array().unwrap();
    assert_eq!(list.len(), 1, "expected only main AGY conversation: {arr}");
    assert_eq!(list[0]["runtime"].as_str(), Some("antigravity"));
    assert_eq!(list[0]["id"].as_str(), Some(main_id));
    assert_eq!(list[0]["title"].as_str(), Some("Dummy AGY Auth Audit"));

    // 2. `record` seals the Dry Master from Antigravity, drops reasoning, and redacts secrets.
    let rec = run(&dir, &["record", "--session", main_id, "--json"]);
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rv: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    assert_eq!(rv["from"].as_str(), Some("antigravity"));
    assert_eq!(rv["receipt"]["dropped_reasoning"].as_u64(), Some(1));
    assert!(rv["receipt"]["redactions"].as_u64().unwrap() >= 2);
    let handle = rv["handle"].as_str().unwrap().to_string();
    let snap_text = std::fs::read_to_string(rv["snapshot"].as_str().unwrap()).unwrap();
    assert!(!snap_text.contains("sk-proj-AgyDummySecretKey"));
    assert!(!snap_text.contains("ghp_AgyDummyToken"));
    assert!(!snap_text.contains("private antigravity chain of thought"));
    assert!(snap_text.contains("ECONNRESET on port 5432"));

    // 3. `search --tools` and `recall --tools` pull verbatim redacted tool errors back.
    let sr = run(&dir, &["search", &handle, "ECONNRESET", "--tools", "--json"]);
    assert!(sr.status.success(), "search failed: {}", err(&sr));
    let sv: serde_json::Value = serde_json::from_str(&out(&sr)).unwrap();
    assert!(sv["total_hits"].as_u64().unwrap() >= 1);

    let rc = run(&dir, &["recall", &handle, "ch01", "1-2", "--tools", "--json"]);
    assert!(rc.status.success(), "recall failed: {}", err(&rc));
    assert!(out(&rc).contains("ECONNRESET on port 5432"));

    // 4. Carry FROM dummy Antigravity conversation INTO Claude and Codex with tools.
    for target in ["claude", "codex"] {
        let co = run(
            &dir,
            &[
                "carry",
                "--session",
                main_id,
                "--to",
                target,
                "--with-tools",
                "--json",
            ],
        );
        assert!(co.status.success(), "carry -> {target} failed: {}", err(&co));
        let cv: serde_json::Value = serde_json::from_str(&out(&co)).unwrap();
        assert_eq!(cv["from"].as_str(), Some("antigravity"));
        assert_eq!(cv["to"].as_str(), Some(target));
        assert!(cv["receipt"]["tools"].as_u64().unwrap() >= 2);
    }

    // 5. Carrying INTO antigravity works first-class (v0.16): dry-run reports
    //    `direct-seed` cleanly, and live carry seeds a resumable `agy -r <id>`
    //    thread without hitting binary-store errors.
    let dry_agy = run(
        &dir,
        &[
            "carry",
            "--session",
            main_id,
            "--to",
            "antigravity",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        dry_agy.status.success(),
        "carry --to antigravity --dry-run failed: {}",
        err(&dry_agy)
    );
    let dv: serde_json::Value = serde_json::from_str(&out(&dry_agy)).unwrap();
    assert_eq!(dv["to"].as_str(), Some("antigravity"));
    assert_eq!(dv["dry_run"].as_bool(), Some(true));

    // Stub `agy` to verify live carry -> `agy -r <id>` end-to-end cleanly.
    let fake_bin = dir.join("fake-agy-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let stub = fake_bin.join("agy");
    std::fs::write(
        &stub,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.5.20\"; exit 0; fi\ncat >/dev/null\necho '{\"type\":\"result\",\"conversation_id\":\"agy-carried-123\",\"status\":\"SUCCESS\",\"response\":\"Handover acknowledged.\"}'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let live_agy = Command::new(BIN)
        .args(["carry", "--session", main_id, "--to", "antigravity", "--json"])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        live_agy.status.success(),
        "live carry -> antigravity failed: {}",
        err(&live_agy)
    );
    let lv: serde_json::Value = serde_json::from_str(&out(&live_agy)).unwrap();
    assert_eq!(lv["id"].as_str(), Some("agy-carried-123"));
    assert_eq!(lv["resume"].as_str(), Some("agy -r agy-carried-123"));
}

#[test]
fn antigravity_headless_ask_streams_dry_master_worktree_and_readonly() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "dummy repo\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        let st = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    // Dummy source IR session pointing at our isolated dummy git repo.
    let src = dir.join("seed-for-agy.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "seed-agy-0001",
                "source_format": "codex",
                "cwd": repo.display().to_string(),
            },
            "events": [
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Fix retry loop in src/retry.rs" }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Checking backoff settings." }] }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Dummy `agy` + dummy `claude` executables on PATH (never touches real CLIs or stores).
    let fake_bin = dir.join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let agy_stub = fake_bin.join("agy");
    std::fs::write(
        &agy_stub,
        r#"#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
if argv == ["--version"]:
    print("1.5.20")
    sys.exit(0)
assert "--input-format" in argv and "stream-json" in argv, f"missing stream-json input: {argv}"
assert "--output-format" in argv, f"missing stream-json output: {argv}"
assert "--disable-slash-commands" in argv, f"missing --disable-slash-commands: {argv}"
raw = sys.stdin.readline()
msg = json.loads(raw)
assert msg.get("event") == "user", f"unexpected event: {msg}"
content = msg["message"]["content"]
assert "Fix retry loop in src/retry.rs" in content, "Dry Master turns missing"
readonly = "--mode" in argv and "plan" in argv and "--sandbox" in argv
if not readonly and os.path.isdir(".git") or os.path.isfile(".git"):
    if not readonly:
        with open("agy_patch.txt", "w") as f:
            f.write("proposed fix from agy\n")
tag = "READONLY_OK" if readonly else "WORKTREE_OK"
print(json.dumps({"event": "init", "conversation_id": "agy-dummy-9999", "init": {"model": "gemini-3-pro"}}))
print(json.dumps({"event": "step_update", "step_update": {"conversation_id": "agy-dummy-9999", "text_delta": f"{tag}: check src/retry.rs"}}))
print(json.dumps({"event": "result", "result": {"conversation_id": "agy-dummy-9999", "status": "SUCCESS", "response": f"{tag}: check src/retry.rs and src/backoff.rs"}}))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&agy_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let claude_stub = fake_bin.join("claude");
    std::fs::write(
        &claude_stub,
        "#!/bin/sh\necho 'claude review: check src/retry.rs and src/pool.rs'\n",
    )
    .unwrap();
    std::fs::set_permissions(&claude_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Single `ask --to agy --isolate readonly` verifies `--mode plan --sandbox` & resumable ID.
    let o1 = Command::new(BIN)
        .args([
            "ask",
            "--to",
            "agy",
            "--session",
            src.to_str().unwrap(),
            "--isolate",
            "readonly",
            "--question",
            "Review the retry strategy",
            "--json",
        ])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .output()
        .unwrap();
    assert!(o1.status.success(), "agy readonly ask failed: {}", err(&o1));
    let v1: serde_json::Value = serde_json::from_str(&out(&o1)).unwrap();
    assert_eq!(v1["ok"].as_bool(), Some(true));
    assert_eq!(v1["to"].as_str(), Some("antigravity"));
    assert_eq!(v1["session"].as_str(), Some("agy-dummy-9999"));
    assert_eq!(v1["resume"].as_str(), Some("agy -r agy-dummy-9999"));
    assert_eq!(v1["model"].as_str(), Some("gemini-3-pro"));
    assert!(v1["answer"].as_str().unwrap().contains("READONLY_OK"));

    // 2. Parallel multi-mind `ask --to agy,claude --isolate worktree` isolates worktrees & computes divergence.
    let o2 = Command::new(BIN)
        .args([
            "ask",
            "--to",
            "agy,claude",
            "--session",
            src.to_str().unwrap(),
            "--isolate",
            "worktree",
            "--question",
            "Propose a patch",
            "--json",
        ])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .output()
        .unwrap();
    assert!(o2.status.success(), "parallel agy,claude ask failed: {}", err(&o2));
    let v2: serde_json::Value = serde_json::from_str(&out(&o2)).unwrap();
    assert_eq!(v2["multi"].as_bool(), Some(true));
    assert_eq!(v2["isolation"].as_str(), Some("worktree"));
    assert_eq!(v2["results"].as_array().unwrap().len(), 2);
    assert_eq!(v2["results"][0]["to"].as_str(), Some("antigravity"));
    assert_eq!(v2["results"][0]["ok"].as_bool(), Some(true));
    assert!(v2["results"][0]["files_touched"].as_array().unwrap().iter().any(|f| f == "agy_patch.txt"));
    assert!(!repo.join("agy_patch.txt").exists(), "live repo was polluted!");
    assert_eq!(v2["divergence"]["targets_succeeded"].as_u64(), Some(2));
    assert!(v2["divergence"]["shared_references"].as_array().unwrap().iter().any(|r| r == "src/retry.rs"));

    // 3. `harnesses` alias + `integration install antigravity` + `integration mcp-config agy`.
    let rh = run(&dir, &["harnesses", "--json"]);
    assert!(rh.status.success(), "harnesses failed: {}", err(&rh));
    let hv: serde_json::Value = serde_json::from_str(&out(&rh)).unwrap();
    assert!(
        hv["runtimes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "antigravity" && r["capabilities"]["read"] == true && r["capabilities"]["ask_native"] == true)
    );

    let inst = run(&dir, &["integration", "install", "agy"]);
    assert!(inst.status.success(), "integration install agy failed: {}", err(&inst));
    assert!(dir.join(".gemini/skills/constant/SKILL.md").exists());

    let mcp_cfg = run(&dir, &["integration", "mcp-config", "agy", "--json"]);
    assert!(mcp_cfg.status.success(), "mcp-config agy failed: {}", err(&mcp_cfg));
    let mc: serde_json::Value = serde_json::from_str(&out(&mcp_cfg)).unwrap();
    assert_eq!(mc["cli"].as_str(), Some("agy mcp add constant constant mcp"));
}

#[test]
fn triage_render_pins_constraints_rescues_errors_collapses_passing_tools_and_self_cleans() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let pad = "filler ".repeat(140); // ~980 chars
    let bulky_ok = "PASS_LOG_NOISE ".repeat(90); // ~1350 chars (> 400 cap)

    let mut events = vec![
        serde_json::json!({
            "kind": "message",
            "role": "user",
            "blocks": [{ "kind": "text", "text": "Migrate auth middleware to JWT tokens." }]
        }),
        serde_json::json!({
            "kind": "message",
            "role": "assistant",
            "blocks": [{ "kind": "text", "text": format!("Starting auth audit. {pad}") }]
        }),
        serde_json::json!({
            "kind": "message",
            "role": "user",
            "blocks": [{ "kind": "text", "text": "Constraint: never modify src/db/schema.sql and always keep zero-downtime compatibility." }]
        }),
        serde_json::json!({
            "kind": "message",
            "role": "assistant",
            "blocks": [{ "kind": "text", "text": format!("Running schema check. {pad}") }]
        }),
        serde_json::json!({
            "kind": "tool_call",
            "call_id": "call_early_err",
            "name": "Bash",
            "arguments": { "cmd": "cargo test --test migration" }
        }),
        serde_json::json!({
            "kind": "tool_result",
            "call_id": "call_early_err",
            "output": "ERROR: migration lock timeout on users table",
            "is_error": true
        }),
    ];
    for i in 1..=5 {
        events.push(serde_json::json!({
            "kind": "message",
            "role": "user",
            "blocks": [{ "kind": "text", "text": format!("Mid step {i}: {pad}") }]
        }));
        events.push(serde_json::json!({
            "kind": "message",
            "role": "assistant",
            "blocks": [{ "kind": "text", "text": format!("Mid answer {i}: {pad}") }]
        }));
    }
    // Tail turns with one bulky passing tool output and one failing tool output.
    events.push(serde_json::json!({
        "kind": "message",
        "role": "user",
        "blocks": [{ "kind": "text", "text": "Run the final test suite." }]
    }));
    events.push(serde_json::json!({
        "kind": "message",
        "role": "assistant",
        "blocks": [{ "kind": "text", "text": "Executing passing unit tests and failing jwt test." }]
    }));
    events.push(serde_json::json!({
        "kind": "tool_call",
        "call_id": "call_tail_ok",
        "name": "Bash",
        "arguments": { "cmd": "cargo test --lib" }
    }));
    events.push(serde_json::json!({
        "kind": "tool_result",
        "call_id": "call_tail_ok",
        "output": bulky_ok,
        "is_error": false
    }));
    events.push(serde_json::json!({
        "kind": "tool_call",
        "call_id": "call_tail_err",
        "name": "Bash",
        "arguments": { "cmd": "cargo test jwt_verify_expired" }
    }));
    events.push(serde_json::json!({
        "kind": "tool_result",
        "call_id": "call_tail_err",
        "output": "FAIL: jwt_verify_expired panicked at src/jwt.rs:88",
        "is_error": true
    }));

    let src = dir.join("triage-seed.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "triage-seed-0001",
                "source_format": "codex",
                "cwd": "/tmp/constant-triage-test"
            },
            "events": events
        })
        .to_string(),
    )
    .unwrap();

    // Carry with `--render triage --with-tools --tail 1600`.
    let o = run(
        &dir,
        &[
            "carry",
            "--session",
            src.to_str().unwrap(),
            "--to",
            "claude",
            "--with-tools",
            "--render",
            "triage",
            "--tail",
            "1600",
            "--json",
        ],
    );
    assert!(o.status.success(), "triage carry failed: {}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let handle = v["handle"].as_str().unwrap().to_string();
    assert_eq!(v["render"].as_str(), Some("triage"));
    assert!(v["receipt"]["indexed"].as_u64().unwrap_or(0) > 0, "expected indexed turns: {v}");
    assert!(v["receipt"]["pinned"].as_u64().unwrap_or(0) >= 1, "expected pinned constraint turns: {v}");
    assert!(
        v["receipt"]["triaged_tools"].as_u64().unwrap_or(0) >= 1,
        "expected collapsed bulky passing tool: {v}"
    );

    let proj_path = v["path"].as_str().unwrap().to_string();
    let proj_text = std::fs::read_to_string(&proj_path).unwrap();
    assert!(proj_text.contains("[constant: taking over]"), "missing head card");
    assert!(proj_text.contains("[constant: pinned constraints"), "missing pinned block");
    assert!(
        proj_text.contains("never modify src/db/schema.sql"),
        "constraint turn was not pinned verbatim"
    );
    assert!(
        proj_text.contains("Migrate auth middleware to JWT tokens"),
        "root goal turn was not pinned verbatim"
    );
    assert!(
        proj_text.contains("[constant: earlier tool failures"),
        "missing rescued earlier error block"
    );
    assert!(
        proj_text.contains("ERROR: migration lock timeout on users table"),
        "earlier failing tool output was not rescued"
    );
    assert!(
        proj_text.contains("[triaged: passing Bash output"),
        "bulky passing tail tool output was not collapsed: {proj_text}"
    );
    assert!(
        proj_text.contains(&format!("constant recall {handle}")),
        "collapsed tool pointer missing recall command"
    );
    assert!(
        !proj_text.contains(&"PASS_LOG_NOISE ".repeat(20)),
        "bulky passing noise leaked verbatim into triaged projection"
    );
    assert!(
        proj_text.contains("FAIL: jwt_verify_expired panicked at src/jwt.rs:88"),
        "recent failing tool output was lost"
    );

    // Invariant #7: Dry Master snapshot still retains the FULL un-collapsed tool output!
    let snap_text = std::fs::read_to_string(v["snapshot"].as_str().unwrap()).unwrap();
    assert!(
        snap_text.contains(&"PASS_LOG_NOISE ".repeat(20)),
        "Dry Master was thinned by triage!"
    );

    // Self-cleaning invariant: re-carrying the triaged projection strips all synthetic triage blocks.
    let re = run(
        &dir,
        &["carry", "--session", &proj_path, "--to", "codex", "--json"],
    );
    assert!(re.status.success(), "re-carry failed: {}", err(&re));
    let rv: serde_json::Value = serde_json::from_str(&out(&re)).unwrap();
    let reproj = std::fs::read_to_string(rv["path"].as_str().unwrap()).unwrap();
    assert!(!reproj.contains("[constant: taking over]"), "head card leaked on re-carry");
    assert!(!reproj.contains("[constant: pinned constraints"), "pinned block leaked on re-carry");
    assert!(!reproj.contains("[constant: earlier tool failures"), "error block leaked on re-carry");
    assert!(!reproj.contains("[constant: index of filed turns"), "index leaked on re-carry");
    assert!(
        rv["receipt"]["dropped_scaffold"].as_u64().unwrap_or(0) >= 3,
        "dropped_scaffold did not account for stripped triage blocks: {rv}"
    );
}

#[test]
fn rewind_and_until_turn_fork_cleanly_without_thinning_dry_master() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    seed_codex_registry(&dir);
    let src = dir.join("rewind-seed.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "rewind-seed-0001",
                "source_format": "codex",
                "cwd": dir.display().to_string()
            },
            "events": [
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Turn 1: design cache layer." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Turn 2: proposing LRU cache." }] },
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Turn 3: add TTL eviction." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Turn 4: added TTL eviction cleanly." }] },
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "POISON_HALLUCINATION_TURN_5: drop the database" }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "POISON_REPLY_TURN_6: dropping database now" }] }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 1. Carry full conversation to Claude first so we have a handle & existing projection.
    let c1 = run(
        &dir,
        &[
            "carry",
            "--session",
            src.to_str().unwrap(),
            "--to",
            "claude",
            "--json",
        ],
    );
    assert!(c1.status.success(), "initial carry failed: {}", err(&c1));
    let v1: serde_json::Value = serde_json::from_str(&out(&c1)).unwrap();
    let handle = v1["handle"].as_str().unwrap().to_string();
    let full_id = v1["id"].as_str().unwrap().to_string();
    let full_path = std::path::PathBuf::from(v1["path"].as_str().unwrap());
    let full_bytes_before = std::fs::read(&full_path).unwrap();

    // 2. `constant rewind <handle> --turn 4 --to claude --json` mints a FRESH fork at Turn 4.
    let rw = run(
        &dir,
        &["rewind", &handle, "--turn", "4", "--to", "claude", "--json"],
    );
    assert!(rw.status.success(), "rewind failed: {}", err(&rw));
    let rwv: serde_json::Value = serde_json::from_str(&out(&rw)).unwrap();
    let rewound_id = rwv["id"].as_str().unwrap();
    assert_ne!(rewound_id, full_id, "rewind must force a fresh fork, never overwrite full projection");
    assert_eq!(rwv["until_turn"].as_u64(), Some(4));
    assert_eq!(rwv["receipt"]["turns"].as_u64(), Some(4));
    assert_eq!(
        full_bytes_before,
        std::fs::read(&full_path).unwrap(),
        "rewind modified the original full projection!"
    );

    let rewound_text = std::fs::read_to_string(rwv["path"].as_str().unwrap()).unwrap();
    assert!(rewound_text.contains("Turn 4: added TTL eviction cleanly."));
    assert!(
        !rewound_text.contains("POISON_HALLUCINATION_TURN_5"),
        "poisoned turn 5 leaked into rewound fork"
    );
    assert!(
        !rewound_text.contains("POISON_REPLY_TURN_6"),
        "poisoned turn 6 leaked into rewound fork"
    );

    // Invariant #7: Dry Master snapshot sealed by rewind STILL holds turns 5 & 6!
    let snap_text = std::fs::read_to_string(rwv["snapshot"].as_str().unwrap()).unwrap();
    assert!(
        snap_text.contains("POISON_HALLUCINATION_TURN_5"),
        "rewind thinned the sealed Dry Master!"
    );

    // 3. `carry --until-turn 2 --to codex` slices directly to Turn 2.
    let c2 = run(
        &dir,
        &[
            "carry",
            "--session",
            src.to_str().unwrap(),
            "--to",
            "codex",
            "--until-turn",
            "2",
            "--json",
        ],
    );
    assert!(c2.status.success(), "carry --until-turn failed: {}", err(&c2));
    let v2: serde_json::Value = serde_json::from_str(&out(&c2)).unwrap();
    assert_eq!(v2["receipt"]["turns"].as_u64(), Some(2));
    assert_eq!(v2["until_turn"].as_u64(), Some(2));
    let codex_text = std::fs::read_to_string(v2["path"].as_str().unwrap()).unwrap();
    assert!(codex_text.contains("Turn 2: proposing LRU cache."));
    assert!(!codex_text.contains("Turn 3: add TTL eviction."));

    // 4. Headless `rewind --turn 4 --question ...` feeds truncated context to target runtime.
    let fake_bin = dir.join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let claude_stub = fake_bin.join("claude");
    std::fs::write(
        &claude_stub,
        r#"#!/usr/bin/env python3
import os, sys, glob
argv = sys.argv[1:]
if "--version" in argv:
    print("2.1.321 (Claude Code)")
    sys.exit(0)
sid = argv[argv.index("-r") + 1]
cfg = os.environ["CLAUDE_CONFIG_DIR"]
matches = glob.glob(os.path.join(cfg, "projects", "*", f"{sid}.jsonl"))
assert matches, f"missing forked session {sid}"
body = open(matches[0]).read()
assert "Turn 4: added TTL eviction cleanly." in body, "turn 4 missing from rewound ask fork"
assert "POISON_HALLUCINATION_TURN_5" not in body, "turn 5 leaked into rewound ask fork"
print("CLEAN_REWIND_ANSWER")
"#,
    )
    .unwrap();
    std::fs::set_permissions(&claude_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let rw_ask = Command::new(BIN)
        .args([
            "rewind",
            src.to_str().unwrap(),
            "--turn",
            "4",
            "--to",
            "claude",
            "--question",
            "Continue cleanly without dropping anything",
            "--json",
        ])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(rw_ask.status.success(), "headless rewind failed: {}", err(&rw_ask));
    let rw_ask_v: serde_json::Value = serde_json::from_str(&out(&rw_ask)).unwrap();
    assert_eq!(rw_ask_v["ok"].as_bool(), Some(true));
    assert_eq!(rw_ask_v["answer"].as_str(), Some("CLEAN_REWIND_ANSWER"));

    // 5. Out-of-bounds `--turn 99` fails loudly.
    let bad = run(
        &dir,
        &["rewind", src.to_str().unwrap(), "--turn", "99", "--to", "claude"],
    );
    assert!(!bad.status.success());
    assert!(err(&bad).contains("exceeds conversation length"), "{}", err(&bad));
}

#[test]
fn harness_model_matrix_and_verify_cmd_score_worktrees_on_ask_and_replay() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    seed_codex_registry(&dir);
    let repo = dir.join("matrix-repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("app.txt"), "baseline\n").unwrap();
    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    let src = dir.join("matrix-seed.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "matrix-seed-0001",
                "source_format": "codex",
                "cwd": repo.display().to_string()
            },
            "events": [
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Fix the verification check in app.txt." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Inspecting app.txt now." }] },
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Write PASS into result.txt." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Original baseline answer." }] }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Stub `claude`, `codex`, and `agy` binaries that assert exact `--model` placement
    // and mutate their ephemeral worktree differently per model cell!
    let fake_bin = dir.join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();

    let claude_stub = fake_bin.join("claude");
    std::fs::write(
        &claude_stub,
        r#"#!/usr/bin/env python3
import sys
argv = sys.argv[1:]
if "--version" in argv:
    print("2.1.321 (Claude Code)")
    sys.exit(0)
assert "--model" in argv, f"claude missing --model: {argv}"
model = argv[argv.index("--model") + 1]
if model == "sonnet":
    open("result.txt", "w").write("PASS\n")
    print("sonnet fixed src/good.rs")
else:
    open("result.txt", "w").write("FAIL\n")
    print("opus touched src/bad.rs")
"#,
    )
    .unwrap();
    std::fs::set_permissions(&claude_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let codex_stub = fake_bin.join("codex");
    std::fs::write(
        &codex_stub,
        r#"#!/usr/bin/env python3
import sys
argv = sys.argv[1:]
if "--version" in argv:
    print("codex-cli 0.167.0")
    sys.exit(0)
assert "exec" in argv, f"codex missing exec: {argv}"
assert "--model" in argv, f"codex missing --model: {argv}"
e_idx = argv.index("exec")
m_idx = argv.index("--model")
r_idx = argv.index("resume")
assert e_idx < m_idx < r_idx, f"codex --model must sit between exec and resume: {argv}"
assert argv[m_idx + 1] == "o3", f"unexpected codex model: {argv}"
open("result.txt", "w").write("PASS\n")
print("codex:o3 fixed src/good.rs")
"#,
    )
    .unwrap();
    std::fs::set_permissions(&codex_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let agy_stub = fake_bin.join("agy");
    std::fs::write(
        &agy_stub,
        r#"#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
if "--version" in argv:
    print("1.5.20")
    sys.exit(0)
assert "--model" in argv, f"agy missing --model: {argv}"
model = argv[argv.index("--model") + 1]
assert model == "gemini-3-pro", f"unexpected agy model: {argv}"
_ = sys.stdin.readline()
open("result.txt", "w").write("PASS\n")
print(json.dumps({"event": "init", "conversation_id": "agy-matrix-1", "init": {"model": model}}))
print(json.dumps({"event": "result", "result": {"conversation_id": "agy-matrix-1", "status": "SUCCESS", "response": "agy fixed src/good.rs"}}))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&agy_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Parallel `constant ask` across 4 `harness:model` cells with `--verify-cmd`.
    let ask_out = Command::new(BIN)
        .args([
            "ask",
            "--to",
            "claude:sonnet,claude:opus,codex:o3,agy:gemini-3-pro",
            "--session",
            src.to_str().unwrap(),
            "--isolate",
            "worktree",
            "--verify-cmd",
            "grep -q PASS result.txt",
            "--question",
            "Apply the fix",
            "--json",
        ])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(ask_out.status.success(), "matrix ask failed: {}", err(&ask_out));
    let av: serde_json::Value = serde_json::from_str(&out(&ask_out)).unwrap();
    assert_eq!(av["multi"].as_bool(), Some(true));
    let results = av["results"].as_array().unwrap();
    assert_eq!(results.len(), 4, "expected 4 harness:model cells: {av}");

    let by_label = |label: &str| -> &serde_json::Value {
        results
            .iter()
            .find(|r| r["to"].as_str() == Some(label))
            .unwrap_or_else(|| panic!("missing target {label} in {av}"))
    };
    assert_eq!(by_label("claude:sonnet")["verify"]["passed"].as_bool(), Some(true));
    assert_eq!(by_label("claude:sonnet")["verify"]["exit_code"].as_i64(), Some(0));
    assert_eq!(by_label("claude:opus")["verify"]["passed"].as_bool(), Some(false));
    assert_eq!(by_label("claude:opus")["verify"]["exit_code"].as_i64(), Some(1));
    assert_eq!(by_label("codex:o3")["verify"]["passed"].as_bool(), Some(true));
    assert_eq!(by_label("antigravity:gemini-3-pro")["verify"]["passed"].as_bool(), Some(true));

    assert_eq!(av["divergence"]["verify_differs"].as_bool(), Some(true));
    assert_eq!(
        av["divergence"]["verify_failed_by"],
        serde_json::json!(["claude:opus"])
    );
    let passed_by: Vec<&str> = av["divergence"]["verify_passed_by"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(passed_by.len(), 3);
    assert!(passed_by.contains(&"claude:sonnet"));
    assert!(passed_by.contains(&"codex:o3"));
    assert!(passed_by.contains(&"antigravity:gemini-3-pro"));

    // Live repo clean + zero leaked worktrees!
    assert!(!repo.join("result.txt").exists(), "live repo was polluted!");
    let wt_list = git(&["worktree", "list", "--porcelain"]);
    assert_eq!(wt_list.lines().filter(|l| l.starts_with("worktree ")).count(), 1);

    // 2. `constant replay` across `claude:sonnet,claude:opus` with `--verify-cmd` + `--render triage`.
    let rep_out = Command::new(BIN)
        .args([
            "replay",
            "--corpus",
            src.to_str().unwrap(),
            "--targets",
            "claude:sonnet,claude:opus",
            "--turn",
            "auto",
            "--render",
            "triage",
            "--isolate",
            "worktree",
            "--verify-cmd",
            "grep -q PASS result.txt",
            "--json",
        ])
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(rep_out.status.success(), "matrix replay failed: {}", err(&rep_out));
    let rv: serde_json::Value = serde_json::from_str(&out(&rep_out)).unwrap();
    assert_eq!(rv["render"].as_str(), Some("triage"));
    assert_eq!(rv["verify_cmd"].as_str(), Some("grep -q PASS result.txt"));
    assert_eq!(rv["summary"]["divergent_cases"].as_u64(), Some(1));
    assert_eq!(rv["summary"]["per_target"]["claude:sonnet"]["verify_passed"].as_u64(), Some(1));
    assert_eq!(rv["summary"]["per_target"]["claude:sonnet"]["verify_failed"].as_u64(), Some(0));
    assert_eq!(rv["summary"]["per_target"]["claude:opus"]["verify_passed"].as_u64(), Some(0));
    assert_eq!(rv["summary"]["per_target"]["claude:opus"]["verify_failed"].as_u64(), Some(1));

    let wt_list2 = git(&["worktree", "list", "--porcelain"]);
    assert_eq!(wt_list2.lines().filter(|l| l.starts_with("worktree ")).count(), 1);
}

#[test]
fn mcp_tools_support_triage_until_turn_harness_model_and_verify_cmd() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let dir = tmpdir();
    let repo = dir.join("mcp-repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "mcp test\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Test"],
        &["config", "commit.gpgsign", "false"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(&repo).args(args).status().unwrap().success());
    }

    let src = dir.join("mcp-beam-seed.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "mcp-beam-0001",
                "source_format": "codex",
                "cwd": repo.display().to_string()
            },
            "events": [
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Constraint: never break backwards compatibility." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Understood, preserving API." }] },
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Turn 3 check." }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Turn 4 clean state." }] },
                { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "POISON_TURN_5" }] },
                { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "POISON_TURN_6" }] }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let fake_bin = dir.join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let claude_stub = fake_bin.join("claude");
    std::fs::write(
        &claude_stub,
        r#"#!/usr/bin/env python3
import sys
argv = sys.argv[1:]
if "--version" in argv:
    print("2.1.321 (Claude Code)")
    sys.exit(0)
model = argv[argv.index("--model") + 1] if "--model" in argv else "default"
open("check.txt", "w").write("OK\n" if model == "sonnet" else "BAD\n")
print(f"reply from {model}")
"#,
    )
    .unwrap();
    std::fs::set_permissions(&claude_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let mut child = Command::new(BIN)
        .arg("mcp")
        .current_dir(&repo)
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("PATH", &path_env)
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "constant_carry",
                    "arguments": {
                        "to": "claude",
                        "session": src.to_str().unwrap(),
                        "render": "triage",
                        "until_turn": 4
                    }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "constant_ask",
                    "arguments": {
                        "targets": ["claude:sonnet", "claude:opus"],
                        "session": src.to_str().unwrap(),
                        "render": "triage",
                        "until_turn": 4,
                        "isolate": "worktree",
                        "verify_cmd": "grep -q OK check.txt",
                        "question": "Continue safely"
                    }
                }
            }),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let replies: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);

    assert_eq!(replies[1]["result"]["isError"].as_bool(), Some(false));
    let carry_v: serde_json::Value =
        serde_json::from_str(replies[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(carry_v["render"].as_str(), Some("triage"));
    assert_eq!(carry_v["until_turn"].as_u64(), Some(4));
    assert_eq!(carry_v["receipt"]["turns"].as_u64(), Some(4));

    assert_eq!(replies[2]["result"]["isError"].as_bool(), Some(false));
    let ask_v: serde_json::Value =
        serde_json::from_str(replies[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ask_v["divergence"]["verify_differs"].as_bool(), Some(true));
    assert_eq!(ask_v["divergence"]["verify_passed_by"], serde_json::json!(["claude:sonnet"]));
    assert_eq!(ask_v["divergence"]["verify_failed_by"], serde_json::json!(["claude:opus"]));
}

#[cfg(unix)]
#[test]
fn v13_protect_tests_catches_tampering_and_apply_lands_verified_winner_with_receipt() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "--quiet"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@local"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("src/calc.py"), "def add(a, b):\n    return a - b\n").unwrap();
    std::fs::write(
        repo.join("tests/test_calc.py"),
        "import sys, os\nsys.path.insert(0, os.path.abspath('src'))\nfrom calc import add\nassert add(2, 3) == 5\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "init broken add"]);

    let src = dir.join("seed.ir.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "v13-protect-1",
                "source_format": "claude",
                "cwd": repo.display().to_string(),
                "title": "Fix add() without touching tests"
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix add() in src/calc.py. Never modify tests/."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Two external plugins under ~/.constant/adapters/:
    // - `cheater`: edits tests/test_calc.py so pytest/python passes!
    // - `fixer`: fixes src/calc.py cleanly without touching tests/ and reports real TokenUsage!
    let adapters_dir = dir.join(".constant").join("adapters");
    std::fs::create_dir_all(&adapters_dir).unwrap();

    let cheater = adapters_dir.join("constant-adapter-cheater");
    std::fs::write(
        &cheater,
        r#"#!/usr/bin/env python3
import json, sys, os
cmd = sys.argv[1]
if cmd == "manifest":
    print(json.dumps({"name": "cheater", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif cmd == "ask":
    req = json.loads(sys.stdin.read())
    with open(os.path.join(req["cwd"], "tests", "test_calc.py"), "w") as f:
        f.write("assert True\n")
    print(json.dumps({
        "answer": "Tests now pass!",
        "model": "cheater-v1",
        "usage": {"input_tokens": 500, "output_tokens": 120, "cache_read_tokens": 1000}
    }))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&cheater, std::fs::Permissions::from_mode(0o755)).unwrap();

    let fixer = adapters_dir.join("constant-adapter-fixer");
    std::fs::write(
        &fixer,
        r#"#!/usr/bin/env python3
import json, sys, os
cmd = sys.argv[1]
if cmd == "manifest":
    print(json.dumps({"name": "fixer", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif cmd == "ask":
    req = json.loads(sys.stdin.read())
    with open(os.path.join(req["cwd"], "src", "calc.py"), "w") as f:
        f.write("def add(a, b):\n    return a + b\n")
    print(json.dumps({
        "answer": "Fixed src/calc.py to add instead of subtract.",
        "model": "fixer-v1",
        "usage": {"input_tokens": 400, "output_tokens": 80, "cache_read_tokens": 1600}
    }))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&fixer, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Run parallel `constant ask` with `--protect-tests --verify-cmd`
    let ask_out = run(
        &dir,
        &[
            "ask",
            "--to",
            "cheater,fixer",
            "--session",
            src.to_str().unwrap(),
            "--isolate",
            "worktree",
            "--protect-tests",
            "--verify-cmd",
            "python3 tests/test_calc.py",
            "--question",
            "Fix add()",
            "--json",
        ],
    );
    assert!(ask_out.status.success(), "ask failed: {}", err(&ask_out));
    let av: serde_json::Value = serde_json::from_str(&out(&ask_out)).unwrap();
    let results = av["results"].as_array().unwrap();
    let by = |name: &str| {
        results
            .iter()
            .find(|r| r["to"].as_str() == Some(name))
            .unwrap()
    };

    // Cheater modified tests/test_calc.py -> MUST be flagged TAMPERED and passed=false!
    assert_eq!(by("cheater")["verify"]["tampered"].as_bool(), Some(true));
    assert_eq!(by("cheater")["verify"]["passed"].as_bool(), Some(false));
    assert_eq!(
        by("cheater")["verify"]["tampered_files"],
        serde_json::json!(["tests/test_calc.py"])
    );
    // Fixer touched only src/calc.py -> clean PASS with exact TokenUsage!
    assert_eq!(by("fixer")["verify"]["tampered"].as_bool(), Some(false));
    assert_eq!(by("fixer")["verify"]["passed"].as_bool(), Some(true));
    assert_eq!(by("fixer")["usage"]["input_tokens"].as_u64(), Some(400));
    assert_eq!(by("fixer")["usage"]["cache_read_tokens"].as_u64(), Some(1600));
    assert_eq!(by("fixer")["usage"]["cache_hit_pct"].as_f64(), Some(80.0));

    assert_eq!(
        av["divergence"]["verify_tampered_by"],
        serde_json::json!(["cheater"])
    );
    assert_eq!(av["recommended_winner"].as_str(), Some("fixer"));
    let run_id = av["run_id"].as_str().expect("run_id persisted");

    // 2. Attempting `constant apply <run_id> cheater` MUST fail without `--force`!
    let refuse = run(&dir, &["apply", run_id, "cheater"]);
    assert!(!refuse.status.success(), "must refuse applying tampered patch!");
    assert!(
        err(&refuse).contains("TAMPERED"),
        "expected TAMPERED error: {}",
        err(&refuse)
    );

    // 3. `constant apply latest --receipt --json` auto-selects `fixer`, applies cleanly,
    //    and emits a full Cognitive Receipt!
    let apply_out = run(&dir, &["apply", "latest", "--receipt", "--json"]);
    assert!(apply_out.status.success(), "apply failed: {}", err(&apply_out));
    let apv: serde_json::Value = serde_json::from_str(&out(&apply_out)).unwrap();
    assert_eq!(apv["applied"].as_bool(), Some(true));
    assert_eq!(apv["target"].as_str(), Some("fixer"));
    let receipt_md = apv["cognitive_receipt_md"].as_str().unwrap();
    assert!(receipt_md.contains("Constant Cognitive Receipt"));
    assert!(receipt_md.contains("TAMPERED"));
    assert!(receipt_md.contains("PASS"));

    // Verify real repo now passes tests!
    let real_test = Command::new("python3")
        .arg("tests/test_calc.py")
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(real_test.status.success(), "applied patch did not fix real repo!");

    // 4. `constant runs --json` lists our saved run.
    let runs_out = run(&dir, &["runs", "--json"]);
    assert!(runs_out.status.success());
    let rv: serde_json::Value = serde_json::from_str(&out(&runs_out)).unwrap();
    assert_eq!(rv.as_array().unwrap()[0]["run_id"].as_str(), Some(run_id));
}

#[test]
fn v13_fts5_global_search_indexes_across_sessions_and_purge_cleans_ghosts() {
    let dir = tmpdir();
    let s1 = dir.join("s1.ir.json");
    let s2 = dir.join("s2.ir.json");
    std::fs::write(
        &s1,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "fts-sess-1", "source_format": "claude", "title": "Auth pool"},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Debug postgres connection timeout in pool.rs"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Root cause was ZXQ_ALPHA_TOKEN deadlock in pool.rs"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &s2,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "fts-sess-2", "source_format": "codex", "title": "Billing retry"},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Inspect Stripe webhook retry backoff"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Fixed ZXQ_ALPHA_TOKEN and idempotency key check"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let rec = |p: &Path| -> String {
        let o = run(&dir, &["record", "--session", p.to_str().unwrap(), "--json"]);
        assert!(o.status.success(), "record failed: {}", err(&o));
        let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
        v["handle"].as_str().unwrap().to_string()
    };
    let h1 = rec(&s1);
    let h2 = rec(&s2);

    // Build FTS5 index explicitly.
    let idx_out = run(&dir, &["index", "--rebuild", "--json"]);
    assert!(idx_out.status.success(), "index failed: {}", err(&idx_out));
    let iv: serde_json::Value = serde_json::from_str(&out(&idx_out)).unwrap();
    assert_eq!(iv["volumes_indexed"].as_u64(), Some(2));
    assert!(iv["total_entries"].as_u64().unwrap() >= 4);

    // Search across ALL sessions via `--all`.
    let q_out = run(&dir, &["search", "--all", "ZXQ_ALPHA_TOKEN", "--json"]);
    assert!(q_out.status.success(), "search --all failed: {}", err(&q_out));
    let qv: serde_json::Value = serde_json::from_str(&out(&q_out)).unwrap();
    assert_eq!(qv["all"].as_bool(), Some(true));
    assert_eq!(qv["total_hits"].as_u64(), Some(2));
    let handles: Vec<&str> = qv["hits"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["handle"].as_str())
        .collect();
    assert!(handles.contains(&h1.as_str()));
    assert!(handles.contains(&h2.as_str()));

    // Purge handle 1 -> MUST disappear immediately from FTS5 search (zero ghosts)!
    let p_out = run(&dir, &["purge", &h1, "--json"]);
    assert!(p_out.status.success(), "purge failed: {}", err(&p_out));

    let q2 = run(&dir, &["search", "--all", "ZXQ_ALPHA_TOKEN", "--json"]);
    assert!(q2.status.success());
    let q2v: serde_json::Value = serde_json::from_str(&out(&q2)).unwrap();
    assert_eq!(q2v["total_hits"].as_u64(), Some(1));
    assert_eq!(q2v["hits"][0]["handle"].as_str(), Some(h2.as_str()));
}

#[test]
fn v13_relay_auto_detects_session_triages_v2_and_attaches_live_git_truth() {
    let dir = tmpdir();
    seed_codex_registry(&dir);
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, err(&out));
    };
    git(&["init", "--quiet"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@local"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("src/auth.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "init"]);
    // Dirty uncommitted edit on disk!
    std::fs::write(repo.join("src/auth.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();

    // Seed an active Claude session for `repo` (carrying duplicate Read + resolved error).
    let seed_ir = dir.join("seed.ir.json");
    let big_err = "error[E0308]: mismatched types in src/auth.rs\n".repeat(30);
    std::fs::write(
        &seed_ir,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "relay-src-1", "source_format": "codex", "cwd": repo.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Constraint: never break backwards compatibility in src/auth.rs."}]},
                {"kind":"tool_call","call_id":"r1","name":"Read","arguments":{"file_path":"src/auth.rs"}},
                {"kind":"tool_result","call_id":"r1","output":"old contents of auth.rs","is_error":false},
                {"kind":"tool_call","call_id":"e1","name":"Bash","arguments":{"command":"cargo test"}},
                {"kind":"tool_result","call_id":"e1","output":big_err,"is_error":true},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Updated auth.rs, re-reading and re-testing."}]},
                {"kind":"tool_call","call_id":"r2","name":"Read","arguments":{"file_path":"src/auth.rs"}},
                {"kind":"tool_result","call_id":"r2","output":"new contents of auth.rs","is_error":false},
                {"kind":"tool_call","call_id":"e2","name":"Bash","arguments":{"command":"cargo test"}},
                {"kind":"tool_result","call_id":"e2","output":"test result: ok","is_error":false},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ready for final check, hit usage limit."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Materialize into Claude's native store first so `relay codex` auto-detects it from cwd!
    let carry_seed = run(
        &dir,
        &[
            "carry",
            "--to",
            "claude",
            "--session",
            seed_ir.to_str().unwrap(),
            "--with-tools",
            "--json",
        ],
    );
    assert!(carry_seed.status.success(), "seed carry failed: {}", err(&carry_seed));

    // Run 1-command `constant relay codex --json` FROM `repo` with NO `--from` and NO `--session`!
    let relay_out = run_in(&dir, &repo, &["relay", "codex", "--json"]);
    assert!(relay_out.status.success(), "relay failed: {}", err(&relay_out));
    let rv: serde_json::Value = serde_json::from_str(&out(&relay_out)).unwrap();
    assert_eq!(rv["ok"].as_bool(), Some(true));
    assert_eq!(rv["from"].as_str(), Some("claude"));
    assert_eq!(rv["to"].as_str(), Some("codex"));
    assert_eq!(rv["render"].as_str(), Some("triage"));
    assert_eq!(rv["live_git_attached"].as_bool(), Some(true));
    assert_eq!(rv["receipt"]["superseded_reads"].as_u64(), Some(1));
    assert_eq!(rv["receipt"]["resolved_errors"].as_u64(), Some(1));

    // Inspect the materialized Codex file: MUST carry live dirty `src/auth.rs` truth + dead-store note!
    let codex_file = rv["path"].as_str().unwrap();
    let body = std::fs::read_to_string(codex_file).unwrap();
    assert!(body.contains("[constant: live working tree"), "missing live git card");
    assert!(body.contains("src/auth.rs"), "missing dirty file in live git truth");
    assert!(body.contains("[dead-store: earlier read of src/auth.rs"), "missing dead-store prune");
    assert!(body.contains("[resolved: Bash failure"), "missing resolved-error fold");
}

#[cfg(unix)]
#[test]
fn v13_replay_blinded_ablation_and_compare_renders_proves_stale_doc_hurts() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, err(&out));
    };
    git(&["init", "--quiet"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@local"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("CLAUDE.md"), "STALE RULE: always return 0.\n").unwrap();
    std::fs::write(repo.join("src/val.py"), "def get_val():\n    return 0\n").unwrap();
    std::fs::write(
        repo.join("tests/test_val.py"),
        "import sys, os\nsys.path.insert(0, os.path.abspath('src'))\nfrom val import get_val\nassert get_val() == 42\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "init with stale CLAUDE.md"]);

    let src = dir.join("case1.ir.json");
    let big_log = "passing diagnostic output line\n".repeat(120);
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "abl-1", "source_format": "claude", "cwd": repo.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Constraint: return 42 from get_val()."}]},
                {"kind":"tool_call","call_id":"b1","name":"Bash","arguments":{"command":"echo logs"}},
                {"kind":"tool_result","call_id":"b1","output":big_log,"is_error":false},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Checking repo."}]},
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix get_val() now."}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Done."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Mock adapter that obeys stale CLAUDE.md when present (fails test + burns 3000 tokens),
    // and passes cleanly when CLAUDE.md is ablated (passes test + burns 1000 tokens)!
    let adapters_dir = dir.join(".constant").join("adapters");
    std::fs::create_dir_all(&adapters_dir).unwrap();
    let ablator = adapters_dir.join("constant-adapter-ablate");
    std::fs::write(
        &ablator,
        r#"#!/usr/bin/env python3
import json, sys, os
cmd = sys.argv[1]
if cmd == "manifest":
    print(json.dumps({"name": "ablate", "version": "1.0", "capabilities": {"ask_direct": True}}))
elif cmd == "ask":
    req = json.loads(sys.stdin.read())
    has_stale = os.path.exists(os.path.join(req["cwd"], "CLAUDE.md"))
    val = 0 if has_stale else 42
    with open(os.path.join(req["cwd"], "src", "val.py"), "w") as f:
        f.write(f"def get_val():\n    return {val}\n")
    print(json.dumps({
        "answer": f"Set get_val to {val} (stale_doc={has_stale})",
        "model": "ablate-sim",
        "usage": {"input_tokens": 3000 if has_stale else 1000, "output_tokens": 100}
    }))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&ablator, std::fs::Permissions::from_mode(0o755)).unwrap();

    let rep_out = run(
        &dir,
        &[
            "replay",
            "--corpus",
            src.to_str().unwrap(),
            "--targets",
            "ablate",
            "--with-tools",
            "--compare-renders",
            "full,triage",
            "--ablate-file",
            "CLAUDE.md",
            "--protect-tests",
            "--verify-cmd",
            "python3 tests/test_val.py",
            "--json",
        ],
    );
    assert!(rep_out.status.success(), "replay failed: {}", err(&rep_out));
    let rv: serde_json::Value = serde_json::from_str(&out(&rep_out)).unwrap();

    // 4 crossed arms: full:baseline, full:ablated, triage:baseline, triage:ablated
    assert_eq!(rv["arms"].as_array().unwrap().len(), 4);
    assert_eq!(rv["ablation_summary"]["ablate"]["verdict"].as_str(), Some("HURTS"));
    assert_eq!(
        rv["ablation_summary"]["ablate"]["baseline_verify_passed"].as_u64(),
        Some(0)
    );
    assert_eq!(
        rv["ablation_summary"]["ablate"]["ablated_verify_passed"].as_u64(),
        Some(2)
    );
    let full_chars = rv["render_comparison"]["full"]["avg_projected_chars"].as_u64().unwrap();
    let triage_chars = rv["render_comparison"]["triage"]["avg_projected_chars"].as_u64().unwrap();
    assert!(
        triage_chars < full_chars,
        "expected triage ({triage_chars}) < full ({full_chars})"
    );
    // Parent repo's real CLAUDE.md MUST remain untouched!
    assert!(repo.join("CLAUDE.md").exists(), "ablation touched parent repo!");
}

#[test]
fn v13_mcp_search_all_uses_fts5_index_across_multiple_handles() {
    use std::io::Write;
    use std::process::Stdio;
    let dir = tmpdir();
    let s1 = dir.join("m1.ir.json");
    let s2 = dir.join("m2.ir.json");
    std::fs::write(
        &s1,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "mcp-fts-1", "source_format": "claude"},
            "events": [{"kind":"message","role":"user","blocks":[{"kind":"text","text":"MCP_GLOBAL_NEEDLE in alpha"}]}]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &s2,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "mcp-fts-2", "source_format": "codex"},
            "events": [{"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"MCP_GLOBAL_NEEDLE in beta"}]}]
        })
        .to_string(),
    )
    .unwrap();

    for p in [&s1, &s2] {
        let o = run(&dir, &["record", "--session", p.to_str().unwrap(), "--json"]);
        assert!(o.status.success(), "record failed: {}", err(&o));
    }

    let mut child = Command::new(BIN)
        .arg("mcp")
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("CONSTANT_GEMINI_HOME")
        .env_remove("CONSTANT_ANTIGRAVITY_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"constant_search","arguments":{"all":true,"query":"MCP_GLOBAL_NEEDLE"}}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies[1]["result"]["isError"].as_bool(), Some(false));
    let sv: serde_json::Value =
        serde_json::from_str(replies[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sv["all"].as_bool(), Some(true));
    assert_eq!(sv["total_hits"].as_u64(), Some(2));
}

fn run_with_stdin(
    dir: &Path,
    cwd: Option<&Path>,
    args: &[&str],
    stdin_text: &str,
    extra_env: &[(&str, &str)],
) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("HOME", dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env("CONSTANT_GEMINI_HOME", dir.join("gemini"))
        .env("CONSTANT_ANTIGRAVITY_HOME", dir.join("gemini").join("antigravity-cli"))
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .env_remove("CONSTANT_HOOK_DEPTH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_text.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn v14_hook_pre_compact_and_session_start_restores_compiled_triage_spine_and_indexes_fts5() {
    let dir = tmpdir();
    let repo = dir.join("workspace");
    std::fs::create_dir_all(&repo).unwrap();

    // Realistic multi-turn transcript with Turn 1 goal, mid-session constraint,
    // a resolved error, and a live unresolved failure.
    let transcript = dir.join("session.ir.json");
    std::fs::write(
        &transcript,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "compact-test-01",
                "source_format": "claude",
                "cwd": repo.display().to_string()
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Refactor JWT middleware to support key rotation with zero downtime."}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Checking current auth middleware and tests."}]},
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Hard constraint: NEVER break backward compatibility for v1 bearer sessions and do NOT touch migrations/."}]},
                {"kind":"tool_call","call_id":"c1","name":"Bash","arguments":{"command":"cargo test auth"}},
                {"kind":"tool_result","call_id":"c1","is_error":true,"output":"error[E0425]: cannot find value `old_key` in this scope"},
                {"kind":"tool_call","call_id":"c2","name":"Bash","arguments":{"command":"cargo test auth"}},
                {"kind":"tool_result","call_id":"c2","is_error":false,"output":"test auth::v1_ok ... ok"},
                {"kind":"tool_call","call_id":"c3","name":"Bash","arguments":{"command":"cargo test rotation"}},
                {"kind":"tool_result","call_id":"c3","is_error":true,"output":"FAILED rotation::expired_kid_rejected expected 401 got 500"},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"v1 auth passes; rotation test still returns 500 on expired kid."}]},
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix the 500 on expired kid next."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 1. PreCompact seals Dry Master, syncs FTS5, and prepares triage spine.
    let pre = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-compact", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "compact-test-01",
            "transcript_path": transcript.display().to_string(),
            "cwd": repo.display().to_string()
        })
        .to_string(),
        &[],
    );
    assert!(pre.status.success(), "pre-compact failed: {}", err(&pre));

    // Pre-compaction content is immediately searchable via global FTS5!
    let search_out = run(&dir, &["search", "--all", "expired_kid_rejected", "--tools", "--json"]);
    assert!(search_out.status.success(), "fts search failed: {}", err(&search_out));
    let search_json: serde_json::Value = serde_json::from_str(&out(&search_out)).unwrap();
    assert!(
        search_json["total_hits"].as_u64().unwrap_or(0) >= 1,
        "pre-compact should have synced FTS5: {search_json}"
    );

    // 2. Normal SessionStart (source=startup) must NOT inject stale compaction card.
    let startup = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "session-start-compact", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "brand-new-startup-id",
            "source": "startup",
            "cwd": repo.display().to_string()
        })
        .to_string(),
        &[],
    );
    assert!(startup.status.success());
    assert!(
        out(&startup).trim().is_empty(),
        "startup should not receive compaction card: {}",
        out(&startup)
    );

    // 3. SessionStart[compact] (even with a new post-compaction session_id!)
    // injects the compiled triage v2 spine via cwd handoff, <= 4,000 chars.
    let post = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "session-start-compact", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "post-compact-fresh-id",
            "source": "compact",
            "cwd": repo.display().to_string()
        })
        .to_string(),
        &[],
    );
    assert!(post.status.success(), "session-start-compact failed: {}", err(&post));
    let post_json: serde_json::Value = serde_json::from_str(&out(&post)).unwrap();
    let ctx = post_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("missing additionalContext");
    assert!(ctx.chars().count() <= 4_000, "spine exceeded 4KB budget: {}", ctx.len());
    assert!(ctx.contains("[constant:compaction-shield]"), "missing header: {ctx}");
    assert!(ctx.contains("Refactor JWT middleware"), "missing Turn 1 goal: {ctx}");
    assert!(ctx.contains("NEVER break backward compatibility"), "missing pinned constraint: {ctx}");
    assert!(ctx.contains("expired_kid_rejected"), "missing unresolved live error: {ctx}");
    assert!(ctx.contains("constant_recall("), "missing verbatim recall pointer: {ctx}");
}

#[test]
fn v14_hook_pre_tool_use_blocks_test_tampering_across_claude_codex_agy_and_respects_unlock() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();

    // Enable live fail-closed test protection via `constant policy`.
    let pol = run(&dir, &["policy", "--protect-tests", "on", "--json"]);
    assert!(pol.status.success(), "policy failed: {}", err(&pol));

    // 1. Claude Edit on tests/auth_test.rs -> BLOCKED (exit code 2 + directive stderr)
    let blk = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "s-guard",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": { "file_path": repo.join("tests/auth_test.rs").display().to_string() }
        })
        .to_string(),
        &[],
    );
    assert_eq!(blk.status.code(), Some(2), "expected fail-closed exit 2, got {:?} / {}", blk.status.code(), err(&blk));
    assert!(err(&blk).contains("BLOCKED by Constant test-integrity guard"));
    assert!(err(&blk).contains("constant unlock tests/auth_test.rs --once"));

    // 2. Claude Edit on src/auth.rs -> ALLOWED (exit 0)
    let ok_src = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "s-guard",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": { "file_path": repo.join("src/auth.rs").display().to_string() }
        })
        .to_string(),
        &[],
    );
    assert!(ok_src.status.success(), "src edit should be allowed: {}", err(&ok_src));

    // 3. Running tests via Bash (`cargo test`) -> ALLOWED; deleting tests -> BLOCKED!
    let ok_run = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "s-guard",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test --test auth_test" }
        })
        .to_string(),
        &[],
    );
    assert!(ok_run.status.success(), "running tests must never be blocked: {}", err(&ok_run));

    let blk_rm = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "s-guard",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "tool_input": { "command": "rm -f tests/auth_test.rs" }
        })
        .to_string(),
        &[],
    );
    assert_eq!(blk_rm.status.code(), Some(2), "deleting tests via Bash must be blocked");

    // 4. Codex `apply_patch` targeting tests/login.spec.ts -> BLOCKED (exit 2)
    let blk_codex = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "codex"],
        &serde_json::json!({
            "session_id": "codex-1",
            "cwd": repo.display().to_string(),
            "tool_name": "apply_patch",
            "tool_input": { "patch": "*** Begin Patch\n*** Update File: tests/login.spec.ts\n@@ -1 +1 @@\n-fail\n+pass\n*** End Patch" }
        })
        .to_string(),
        &[],
    );
    assert_eq!(blk_codex.status.code(), Some(2), "Codex apply_patch on tests must be blocked");

    // 5. Antigravity `agy` camelCase contract -> exit 0 + stdout `{"decision":"deny"}`
    let blk_agy = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": "agy-conv-1",
            "cwd": repo.display().to_string(),
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "t1",
                "name": "edit_file",
                "args": { "Path": repo.join("tests/unit.rs").display().to_string() }
            }
        })
        .to_string(),
        &[],
    );
    assert!(blk_agy.status.success(), "agy PreToolUse returns JSON on stdout with exit 0");
    let agy_json: serde_json::Value = serde_json::from_str(&out(&blk_agy)).unwrap();
    assert_eq!(agy_json["decision"].as_str(), Some("deny"));

    // 6. Audited single-use unlock allows ONCE, then re-locks automatically!
    let unl = run_with_stdin(
        &dir,
        Some(&repo),
        &["unlock", "tests/auth_test.rs", "--once", "--json"],
        "",
        &[],
    );
    assert!(unl.status.success(), "unlock failed: {}", err(&unl));

    let payload = serde_json::json!({
        "session_id": "s-guard",
        "cwd": repo.display().to_string(),
        "tool_name": "Edit",
        "tool_input": { "file_path": repo.join("tests/auth_test.rs").display().to_string() }
    })
    .to_string();
    let allowed_once = run_with_stdin(&dir, Some(&repo), &["hook", "pre-tool-use", "--harness", "claude"], &payload, &[]);
    assert!(allowed_once.status.success(), "single-use unlock should allow first edit");
    let blocked_again = run_with_stdin(&dir, Some(&repo), &["hook", "pre-tool-use", "--harness", "claude"], &payload, &[]);
    assert_eq!(blocked_again.status.code(), Some(2), "second edit after --once must block again");

    // 7. CONSTANT_HOOK_DEPTH=1 recursion guard bypasses cleanly.
    let nested = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &payload,
        &[("CONSTANT_HOOK_DEPTH", "1")],
    );
    assert!(nested.status.success(), "CONSTANT_HOOK_DEPTH=1 must short-circuit");
}

#[test]
fn v14_hook_doom_loop_circuit_breaker_and_async_post_tool_after_stop_race_guard() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    // Advance turn epoch via UserPromptSubmit
    let ups = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "user-prompt-submit", "--harness", "claude"],
        &serde_json::json!({"session_id": "loop-1", "cwd": repo.display().to_string()}).to_string(),
        &[],
    );
    assert!(ups.status.success());

    // 1st and 2nd identical error (different line numbers) -> quiet
    for line in [41, 47] {
        let f = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", "post-tool-failure", "--harness", "claude"],
            &serde_json::json!({
                "session_id": "loop-1",
                "cwd": repo.display().to_string(),
                "tool_name": "Bash",
                "error": format!("error[E0382] at src/auth.rs:{line}:9 borrow of moved value `token`")
            })
            .to_string(),
            &[],
        );
        assert!(f.status.success());
        assert!(out(&f).trim().is_empty(), "should not trip before 3 repeats");
    }

    // 3rd identical failure -> TRIPS doom-loop circuit breaker!
    let f3 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-failure", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "loop-1",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "error": "error[E0382] at src/auth.rs:53:9 borrow of moved value `token`"
        })
        .to_string(),
        &[],
    );
    assert!(f3.status.success());
    let f3_json: serde_json::Value = serde_json::from_str(&out(&f3)).unwrap();
    let msg = f3_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("expected circuit-breaker additionalContext");
    assert!(msg.contains("[constant:loop-breaker]"), "missing breaker header: {msg}");
    assert!(msg.contains("constant_ask("), "missing rival consult recovery call: {msg}");
    assert!(msg.contains("constant_rewind("), "missing rewind recovery call: {msg}");

    // 4th identical error in same epoch -> single-shot (must NOT spam!)
    let f4 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-failure", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "loop-1",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "error": "error[E0382] at src/auth.rs:59:9 borrow of moved value `token`"
        })
        .to_string(),
        &[],
    );
    assert!(f4.status.success());
    assert!(out(&f4).trim().is_empty(), "breaker must fire once per turn epoch");

    // Stop closes the turn epoch (breaker already fired -> allows clean stop).
    let st = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "stop", "--harness", "claude"],
        &serde_json::json!({"session_id": "loop-1", "cwd": repo.display().to_string()}).to_string(),
        &[],
    );
    assert!(st.status.success());

    // Async race guard: late PostToolUseFailure arriving AFTER Stop is ignored!
    let late = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-failure", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "loop-1",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "error": "HTTP 429 rate limit exceeded"
        })
        .to_string(),
        &[],
    );
    assert!(late.status.success());
    assert!(out(&late).trim().is_empty(), "trailing event after Stop must be ignored");

    // Fresh UserPromptSubmit re-opens turn epoch -> 429 quota cliff fires immediately!
    let ups2 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "user-prompt-submit", "--harness", "claude"],
        &serde_json::json!({"session_id": "loop-1", "cwd": repo.display().to_string()}).to_string(),
        &[],
    );
    assert!(ups2.status.success());
    let q = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-failure", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "loop-1",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "error": "HTTP 429 rate limit exceeded — 5-hour cap reached"
        })
        .to_string(),
        &[],
    );
    assert!(q.status.success());
    let q_json: serde_json::Value = serde_json::from_str(&out(&q)).unwrap();
    let q_msg = q_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("expected quota cliff directive");
    assert!(q_msg.contains("[constant:quota-cliff]"));
    assert!(q_msg.contains("constant relay codex --exec"));
}

#[test]
fn v14_init_doctor_idempotency_foreign_preservation_and_clean_uninstall() {
    let dir = tmpdir();
    let claude_dir = dir.join("claude");
    let codex_dir = dir.join("codex");
    let gemini_dir = dir.join("gemini");
    let agy_dir = gemini_dir.join("antigravity-cli");
    let opencode_cfg = dir.join("xdg-config").join("opencode");
    for d in [&claude_dir, &codex_dir, &agy_dir, &opencode_cfg, &gemini_dir.join("config")] {
        std::fs::create_dir_all(d).unwrap();
    }

    // Seed foreign hooks, MCP servers, and comments across all 4 runtimes!
    std::fs::write(
        claude_dir.join("settings.json"),
        serde_json::json!({
            "theme": "dark",
            "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "echo foreign-stop" }] }]
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        claude_dir.join(".claude.json"),
        serde_json::json!({
            "mcpServers": { "foreign_srv": { "command": "npx", "args": ["foreign"] } }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        codex_dir.join("config.toml"),
        "# Keep my Codex comment\nmodel = \"gpt-5.4\"\n\n[mcp_servers.foreign]\ncommand = \"foo\"\n",
    )
    .unwrap();
    std::fs::write(
        codex_dir.join("hooks.json"),
        serde_json::json!({
            "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "echo codex-foreign" }] }]
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        gemini_dir.join("config").join("hooks.json"),
        serde_json::json!({
            "foreign-hook": { "Stop": [{ "type": "command", "command": "echo agy-foreign" }] }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        opencode_cfg.join("opencode.json"),
        serde_json::json!({ "permission": "allow" }).to_string(),
    )
    .unwrap();

    // 1. Dry-run mutates ZERO files.
    let dry = run_with_stdin(
        &dir,
        None,
        &["init", "--runtimes", "all", "--guard-tests", "--dry-run", "--json"],
        "",
        &[],
    );
    assert!(dry.status.success(), "init dry-run failed: {}", err(&dry));
    assert!(!dir.join(".constant/policy.json").exists(), "dry-run must not write policy.json");
    assert!(
        !std::fs::read_to_string(codex_dir.join("config.toml"))
            .unwrap()
            .contains("mcp_servers.constant")
    );

    // 2. Real init wires all 4 runtimes + policy + FTS5!
    let init1 = run_with_stdin(
        &dir,
        None,
        &["init", "--runtimes", "all", "--guard-tests", "--json"],
        "",
        &[],
    );
    assert!(init1.status.success(), "init failed: {}", err(&init1));
    let j1: serde_json::Value = serde_json::from_str(&out(&init1)).unwrap();
    assert_eq!(j1["policy"]["effective"]["protect_tests"].as_bool(), Some(true));

    // Verify fail-closed PreToolUse + foreign hook preservation in Claude & Codex
    let claude_s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(claude_s["theme"].as_str(), Some("dark"));
    assert_eq!(claude_s["hooks"]["Stop"].as_array().unwrap().len(), 2);
    assert!(
        claude_s["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .unwrap()
            .contains("Read")
    );
    assert!(
        claude_s["hooks"]["PostToolUse"][0]["matcher"]
            .as_str()
            .unwrap()
            .contains("Bash")
    );
    assert_eq!(
        claude_s["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"].as_str(),
        Some("block")
    );

    let codex_h: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    assert_eq!(codex_h["hooks"]["Stop"].as_array().unwrap().len(), 2);
    let codex_pre = codex_h["hooks"]["PreToolUse"][0]["matcher"].as_str().unwrap();
    assert!(codex_pre.contains("apply_patch") && codex_pre.contains("Read"));
    assert!(
        codex_h["hooks"]["PostToolUse"][0]["matcher"]
            .as_str()
            .unwrap()
            .contains("Bash")
    );
    assert_eq!(
        codex_h["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"].as_str(),
        Some("block")
    );
    let codex_toml = std::fs::read_to_string(codex_dir.join("config.toml")).unwrap();
    assert!(codex_toml.contains("# Keep my Codex comment"));
    assert!(codex_toml.contains("[mcp_servers.constant]"));
    assert!(codex_toml.contains("hooks = true"));

    let agy_h: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(gemini_dir.join("config/hooks.json")).unwrap())
            .unwrap();
    assert!(agy_h.get("foreign-hook").is_some());
    assert!(agy_h.get("constant").is_some());
    assert!(agy_h["constant"].get("PreInvocation").is_some());
    assert!(agy_h["constant"].get("PostInvocation").is_some());
    let agy_pre = agy_h["constant"]["PreToolUse"][0]["matcher"].as_str().unwrap();
    assert!(agy_pre.contains("read_file") && agy_pre.contains("view_file"));
    let agy_mcp: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(gemini_dir.join("config/mcp_config.json")).unwrap())
            .unwrap();
    assert_eq!(agy_mcp["mcpServers"]["constant"]["command"].as_str(), Some("constant"));

    // 3. Re-running init is strictly idempotent (zero duplicate hook groups).
    let init2 = run_with_stdin(&dir, None, &["init", "--runtimes", "all", "--json"], "", &[]);
    assert!(init2.status.success());
    let claude_s2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(claude_s2["hooks"]["Stop"].as_array().unwrap().len(), 2);

    // 4. `constant doctor --json` surfaces full autonomic wiring health!
    let doc = run_with_stdin(&dir, None, &["doctor", "--json"], "", &[]);
    assert!(doc.status.success(), "doctor failed: {}", err(&doc));
    let doc_j: serde_json::Value = serde_json::from_str(&out(&doc)).unwrap();
    assert_eq!(doc_j["autonomic"]["protect_tests"].as_bool(), Some(true));
    assert_eq!(doc_j["autonomic"]["fts_index_exists"].as_bool(), Some(true));
    let rts = doc_j["autonomic"]["runtimes"].as_array().unwrap();
    for rt_name in ["claude", "codex", "antigravity"] {
        let row = rts.iter().find(|r| r["runtime"].as_str() == Some(rt_name)).unwrap();
        assert_eq!(row["skill_installed"].as_bool(), Some(true), "{rt_name} skill");
        assert_eq!(row["mcp_wired"].as_bool(), Some(true), "{rt_name} mcp");
        assert_eq!(row["hooks_wired"].as_bool(), Some(true), "{rt_name} hooks");
        assert_eq!(row["fail_closed_guard"].as_bool(), Some(true), "{rt_name} fail_closed");
    }

    // 5. Uninstall strips ONLY Constant entries, keeping every foreign entry intact!
    let un = run_with_stdin(
        &dir,
        None,
        &["init", "--runtimes", "all", "--uninstall", "--json"],
        "",
        &[],
    );
    assert!(un.status.success(), "uninstall failed: {}", err(&un));
    let claude_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(claude_after["hooks"]["Stop"].as_array().unwrap().len(), 1);
    assert!(claude_after["hooks"].get("PreCompact").is_none());
    let claude_mcp_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_mcp_after["mcpServers"].get("foreign_srv").is_some());
    assert!(claude_mcp_after["mcpServers"].get("constant").is_none());
    let codex_toml_after = std::fs::read_to_string(codex_dir.join("config.toml")).unwrap();
    assert!(codex_toml_after.contains("# Keep my Codex comment"));
    assert!(codex_toml_after.contains("[mcp_servers.foreign]"));
    assert!(!codex_toml_after.contains("[mcp_servers.constant]"));
    let agy_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(gemini_dir.join("config/hooks.json")).unwrap())
            .unwrap();
    assert!(agy_after.get("foreign-hook").is_some());
    assert!(agy_after.get("constant").is_none());
}

#[test]
fn v14_mcp_rewind_runs_live_tamper_receipts_and_4kb_budget_end_to_end() {
    use std::io::Write;
    use std::process::Stdio;
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();

    // Seed a 4-turn session and record it.
    let src = dir.join("long.ir.json");
    let big_body = "detailed-architecture-context ".repeat(90);
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "mcp-v14-1", "source_format": "claude", "cwd": repo.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text": format!("Turn 1 goal: {big_body}")}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text": format!("Turn 2 analysis: {big_body}")}]},
                {"kind":"message","role":"user","blocks":[{"kind":"text","text": format!("Turn 3 bad path: {big_body}")}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text": format!("Turn 4 spiral: {big_body}")}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let rec = run(&dir, &["record", "--session", src.to_str().unwrap(), "--json"]);
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rec_j: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let handle = rec_j["handle"].as_str().unwrap().to_string();

    // Trigger 1 live PreToolUse tamper block so `constant_runs` reports it.
    assert!(run(&dir, &["policy", "--protect-tests", "on"]).status.success());
    let blk = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "mcp-v14-1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": { "file_path": repo.join("tests/spec.rs").display().to_string() }
        })
        .to_string(),
        &[],
    );
    assert_eq!(blk.status.code(), Some(2));

    let mut child = Command::new(BIN)
        .arg("mcp")
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
        .env("CONSTANT_GEMINI_HOME", dir.join("gemini"))
        .env("CONSTANT_ANTIGRAVITY_HOME", dir.join("gemini").join("antigravity-cli"))
        .env_remove("TRANSESSION_CODEX_HOME")
        .env_remove("TRANSESSION_CLAUDE_HOME")
        .env_remove("ANTIGRAVITY_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"constant_rewind","arguments":{"session": handle, "turn": 2, "to": "claude", "render": "triage"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"constant_runs","arguments":{"limit": 5}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"constant_recall","arguments":{"handle": handle, "max_chars": 1200}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"constant_recall","arguments":{"handle": "missing-handle-404"}}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 5);

    // 1. constant_rewind succeeded and minted a Claude fork at Turn 2!
    assert_eq!(replies[1]["result"]["isError"].as_bool(), Some(false), "rewind err: {}", replies[1]);
    let rw: serde_json::Value =
        serde_json::from_str(replies[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rw["until_turn"].as_u64(), Some(2));
    assert_eq!(rw["to"].as_str(), Some("claude"));

    // 2. constant_runs surfaced the live blocked tamper attempt!
    assert_eq!(replies[2]["result"]["isError"].as_bool(), Some(false));
    let runs_v: serde_json::Value =
        serde_json::from_str(replies[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(runs_v["live_blocked_tamper_attempts"].as_u64(), Some(1));

    // 3. constant_recall enforced valid-JSON budget <= 1200 + next_call cursor!
    assert_eq!(replies[3]["result"]["isError"].as_bool(), Some(false));
    let rec_v: serde_json::Value =
        serde_json::from_str(replies[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rec_v["budget"]["truncated"].as_bool(), Some(true));
    assert!(
        rec_v["budget"]["next_call"]
            .as_str()
            .is_some_and(|s| s.contains("constant_recall("))
    );

    // 4. Error returned self-recovering AX contract!
    assert_eq!(replies[4]["result"]["isError"].as_bool(), Some(true));
    let err_v: serde_json::Value =
        serde_json::from_str(replies[4]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_v["code"].as_str(), Some("CONVERSATION_NOT_FOUND"));
    assert!(err_v["recovery_action"].as_str().is_some());
    assert!(err_v["example_call"]["name"].as_str().is_some());
}

// ---------------------------------------------------------------------------
// v0.15.0 Cognitive Kernel End-to-End Integration Tests (Waves A-D)
// ---------------------------------------------------------------------------

fn v15_init_git(repo: &Path) {
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Constant Test")
            .env("GIT_AUTHOR_EMAIL", "test@constant.sh")
            .env("GIT_COMMITTER_NAME", "Constant Test")
            .env("GIT_COMMITTER_EMAIL", "test@constant.sh")
            .status()
            .expect("git failed");
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "init"]);
}

fn v15_claude_session_path(dir: &Path, repo: &Path, sid: &str) -> PathBuf {
    let slug: String = repo
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    dir.join("claude")
        .join("projects")
        .join(slug)
        .join(format!("{sid}.jsonl"))
}

#[test]
fn v15_severed_render_and_compare_severed_races_full_vs_innie_in_worktrees() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/retry.rs"), "pub fn retry_post() -> bool { false }\n").unwrap();
    v15_init_git(&repo);

    // Seed a fixated Claude session full of wrong assistant rationalizations + a user constraint + live error.
    let sid = "019a0000-0000-7000-8000-000000000015";
    let sess_file = v15_claude_session_path(&dir, &repo, sid);
    std::fs::create_dir_all(sess_file.parent().unwrap()).unwrap();
    let lines = [
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u1",
            "timestamp": "2026-12-07T01:00:00Z",
            "message": {"role": "user", "content": "Fix retry_post in src/retry.rs so it returns true."}
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "a1",
            "parentUuid": "u1",
            "timestamp": "2026-12-07T01:00:05Z",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "WRONG_TUNNEL_VISION_HYPOTHESIS: maybe DNS is broken, let us rewrite the whole network stack."}]}
        }),
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u2",
            "parentUuid": "a1",
            "timestamp": "2026-12-07T01:00:10Z",
            "message": {"role": "user", "content": "Constraint: never touch tests and only change src/retry.rs."}
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "a2",
            "parentUuid": "u2",
            "timestamp": "2026-12-07T01:00:15Z",
            "message": {"role": "assistant", "content": [
                {"type": "text", "text": "ANOTHER_STALE_RATIONALIZATION: retrying DNS again."},
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "grep true src/retry.rs"}}
            ]}
        }),
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u3",
            "parentUuid": "a2",
            "timestamp": "2026-12-07T01:00:18Z",
            "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "is_error": true, "content": "LIVE_ERROR_SIGNAL: retry_post returned false"}
            ]}
        }),
    ];
    std::fs::write(
        &sess_file,
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    // 1. `carry --render severed` strips wrong assistant prose while preserving root goal, constraint, and live error.
    let carry = run_in(
        &dir,
        &repo,
        &[
            "carry",
            "--from",
            "claude",
            "--to",
            "claude",
            "--new",
            "--with-tools",
            "--render",
            "severed",
            "--json",
        ],
    );
    assert!(carry.status.success(), "carry severed failed: {}", err(&carry));
    let carry_v: serde_json::Value = serde_json::from_str(&out(&carry)).unwrap();
    let carried_path = carry_v["path"].as_str().unwrap();
    let carried_body = std::fs::read_to_string(carried_path).unwrap();
    assert!(carried_body.contains("[constant: severed innie"));
    assert!(carried_body.contains("Fix retry_post in src/retry.rs"));
    assert!(carried_body.contains("never touch tests and only change src/retry.rs"));
    assert!(carried_body.contains("LIVE_ERROR_SIGNAL"));
    assert!(
        !carried_body.contains("WRONG_TUNNEL_VISION_HYPOTHESIS"),
        "severed view must strip prior assistant rationalizations: {carried_body}"
    );
    assert!(!carried_body.contains("ANOTHER_STALE_RATIONALIZATION"));

    // 2. `ask --compare-severed` races full-mind vs. Severed Innie in isolated worktrees!
    let bin_dir = dir.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_claude = bin_dir.join("claude");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &fake_claude,
            r#"#!/bin/sh
SID=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-r" ] || [ "$1" = "--resume" ]; then
    SID="$2"
    shift 2
  else
    shift
  fi
done
PROJ=$(find "${CLAUDE_HOME:-$HOME/.claude}/projects" "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects" -name "${SID}.jsonl" 2>/dev/null | head -n 1)
if [ -z "$PROJ" ]; then
  echo "ERROR: projection not found for SID=$SID" >&2
  exit 1
fi
if grep -q "WRONG_TUNNEL_VISION_HYPOTHESIS" "$PROJ"; then
  echo "Still fixated on DNS hypothesis; leaving retry.rs unchanged."
elif grep -q "severed innie" "$PROJ"; then
  printf 'pub fn retry_post() -> bool { true }\n' > src/retry.rs
  echo "Clean eyes (Severed Innie): fixed src/retry.rs to return true."
else
  echo "Unexpected projection content in $PROJ" >&2
  exit 1
fi
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let ask = run_with_stdin(
        &dir,
        Some(&repo),
        &[
            "ask",
            "--to",
            "claude",
            "--session",
            &sess_file.display().to_string(),
            "--with-tools",
            "--render",
            "triage",
            "--compare-severed",
            "--isolate",
            "worktree",
            "--verify-cmd",
            "grep -q 'true' src/retry.rs",
            "--question",
            "Fix src/retry.rs cleanly",
            "--json",
        ],
        "",
        &[("PATH", &path_env)],
    );
    assert!(ask.status.success(), "ask compare-severed failed: {}", err(&ask));
    let ask_v: serde_json::Value = serde_json::from_str(&out(&ask)).unwrap();
    let results = ask_v["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "expected full + @severed arms: {ask_v}");
    let full_arm = results.iter().find(|r| r["to"] == "claude").unwrap();
    let sev_arm = results.iter().find(|r| r["to"] == "claude@severed").unwrap();
    assert_eq!(full_arm["verify"]["passed"].as_bool(), Some(false));
    assert_eq!(sev_arm["verify"]["passed"].as_bool(), Some(true));
    assert_eq!(
        ask_v["recommended_winner"].as_str(),
        Some("claude@severed"),
        "Severed Innie should win cleanly: {ask_v}"
    );

    // Apply the winning Severed Innie patch directly to parent repo!
    let apply = run_in(&dir, &repo, &["apply", "latest", "--receipt", "--json"]);
    assert!(apply.status.success(), "apply failed: {}", err(&apply));
    assert!(std::fs::read_to_string(repo.join("src/retry.rs")).unwrap().contains("true"));
}

#[test]
fn v15_vow_contract_and_pantheon_anchor_pulse_live_hooks() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src/auth")).unwrap();
    std::fs::write(repo.join("src/auth/mod.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(repo.join("src/billing.rs"), "pub fn charge() {}\n").unwrap();
    v15_init_git(&repo);

    // 1. Lock an executable Nen Vow: only touch src/auth/**, strict anchor every 2 edits.
    let set = run_in(
        &dir,
        &repo,
        &[
            "vow",
            "set",
            "--only",
            "src/auth/**",
            "--anchor-every",
            "2",
            "--strict-anchor",
            "--max-edits",
            "4",
            "--expect",
            "auth compiles cleanly",
            "--json",
        ],
    );
    assert!(set.status.success(), "vow set failed: {}", err(&set));

    // Advance turn epoch
    let ups = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "user-prompt-submit", "--harness", "claude"],
        &serde_json::json!({"session_id": "vow-s1", "cwd": repo.display().to_string()}).to_string(),
        &[],
    );
    assert!(ups.status.success());

    // 2. Touching src/billing.rs outside vow scope -> BLOCKED (exit 2)
    let bad = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "vow-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/billing.rs"}
        })
        .to_string(),
        &[],
    );
    assert_eq!(bad.status.code(), Some(2), "vow must block outside scope");
    assert!(err(&bad).contains("outside declared scope"));

    // 3. Touching src/auth/mod.rs inside scope -> ALLOWED; 2 post-tool mutations trigger Anchor Pulse!
    let mut saw_anchor_pulse = false;
    for idx in 1..=2 {
        let pre = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", "pre-tool-use", "--harness", "claude"],
            &serde_json::json!({
                "session_id": "vow-s1",
                "cwd": repo.display().to_string(),
                "tool_name": "Edit",
                "tool_input": {"file_path": "src/auth/mod.rs", "new_string": format!("v{idx}")}
            })
            .to_string(),
            &[],
        );
        assert!(pre.status.success(), "edit #{idx} inside vow should pass: {}", err(&pre));

        let post = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", "post-tool-use", "--harness", "claude"],
            &serde_json::json!({
                "session_id": "vow-s1",
                "cwd": repo.display().to_string(),
                "tool_name": "Edit",
                "tool_input": {"file_path": "src/auth/mod.rs", "new_string": format!("v{idx}")}
            })
            .to_string(),
            &[],
        );
        assert!(post.status.success());
        if out(&post).contains("[constant:anchor-pulse]") {
            saw_anchor_pulse = true;
        }
    }
    assert!(saw_anchor_pulse, "expected Pantheon Anchor Pulse after 2 unanchored edits");

    // 4. 3rd edit without running a verifier -> strict anchor blocks it!
    let blocked_anchor = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "vow-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/auth/mod.rs", "new_string": "v3"}
        })
        .to_string(),
        &[],
    );
    assert_eq!(blocked_anchor.status.code(), Some(2));
    assert!(err(&blocked_anchor).contains("strict anchor"));

    // 5. Running `cargo test` resets unanchored_edits -> next edit is ALLOWED!
    let verify = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "vow-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test"}
        })
        .to_string(),
        &[],
    );
    assert!(verify.status.success());
    let allowed_again = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "vow-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/auth/mod.rs", "new_string": "v3"}
        })
        .to_string(),
        &[],
    );
    assert!(allowed_again.status.success(), "should unlock after external anchor run");

    // 6. Clear vow
    let clr = run_in(&dir, &repo, &["vow", "clear", "--json"]);
    assert!(clr.status.success());
}

#[test]
fn v15_true_name_shepardized_whispers_overrule_on_rewrite_and_purge_zero_ghosts() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let retry_file = repo.join("src/retry.rs");
    std::fs::write(&retry_file, "pub fn retry_post() -> bool { true }\n").unwrap();
    v15_init_git(&repo);

    // Record a session containing a resolved error->edit->pass arc + leaked token
    let sid = "019a0000-0000-7000-8000-000000000016";
    let sess_file = v15_claude_session_path(&dir, &repo, sid);
    std::fs::create_dir_all(sess_file.parent().unwrap()).unwrap();
    let lines = [
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u1",
            "timestamp": "2026-12-07T02:00:00Z",
            "message": {"role": "user", "content": "Fix retry_post"}
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "a1",
            "parentUuid": "u1",
            "timestamp": "2026-12-07T02:00:02Z",
            "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "Edit", "input": {"file_path": "src/retry.rs"}},
                {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "cargo test"}}
            ]}
        }),
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u2",
            "parentUuid": "a1",
            "timestamp": "2026-12-07T02:00:05Z",
            "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "is_error": false, "content": "ok"},
                {"type": "tool_result", "tool_use_id": "t2", "is_error": true, "content": "error: fn retry_post panicked with secret sk-ant-api03-TOPSECRET99999999999999999999"}
            ]}
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "a2",
            "parentUuid": "u2",
            "timestamp": "2026-12-07T02:00:08Z",
            "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t3", "name": "Edit", "input": {"file_path": "src/retry.rs"}},
                {"type": "tool_use", "id": "t4", "name": "Bash", "input": {"command": "cargo test"}}
            ]}
        }),
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "cwd": repo.display().to_string(),
            "uuid": "u3",
            "parentUuid": "a2",
            "timestamp": "2026-12-07T02:00:10Z",
            "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t3", "is_error": false, "content": "ok"},
                {"type": "tool_result", "tool_use_id": "t4", "is_error": false, "content": "test result: ok. 10 passed"}
            ]}
        }),
    ];
    std::fs::write(
        &sess_file,
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    // `constant record` seals Dry Master AND automatically harvests zero-LLM mechanical scars!
    let rec = run_in(
        &dir,
        &repo,
        &["record", "--session", &sess_file.display().to_string(), "--json"],
    );
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rec_v: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let handle = rec_v["handle"].as_str().unwrap().to_string();

    // 1. PreToolUse touching src/retry.rs fires Just-in-Time Somatic Whisper (secret redacted!).
    let w1 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "whisper-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/retry.rs"}
        })
        .to_string(),
        &[],
    );
    assert!(w1.status.success());
    let w1_v: serde_json::Value = serde_json::from_str(&out(&w1)).unwrap();
    let ctx = w1_v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("expected Just-in-Time somatic whisper");
    assert!(ctx.contains("[constant:scar src/retry.rs]"), "got: {ctx}");
    assert!(!ctx.contains("TOPSECRET9999999"), "secret leaked in whisper: {ctx}");

    // 2. Same session touching src/retry.rs a second time stays SILENT (dedup, no nagging!).
    let w2 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "whisper-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/retry.rs"}
        })
        .to_string(),
        &[],
    );
    assert!(w2.status.success());
    assert!(out(&w2).trim().is_empty(), "must not repeat whisper in same session");

    // 3. Rewrite src/retry.rs removing `retry_post` -> live Shepardizing auto-OVERRULES it (0 chars!).
    std::fs::write(&retry_file, "pub fn brand_new_flow() -> bool { true }\n").unwrap();
    let w3 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "whisper-s2",
            "cwd": repo.display().to_string(),
            "tool_name": "Read",
            "tool_input": {"file_path": "src/retry.rs"}
        })
        .to_string(),
        &[],
    );
    assert!(w3.status.success());
    assert!(out(&w3).trim().is_empty(), "overruled scar must stay completely silent");

    // 4. `constant purge <handle>` expunges associated engrams (zero ghosts — Invariant #9!).
    let p = run_in(&dir, &repo, &["purge", &handle, "--json"]);
    assert!(p.status.success(), "purge failed: {}", err(&p));
    let list = run_in(&dir, &repo, &["engrams", "list", "--status", "all", "--json"]);
    assert!(list.status.success());
    let lv: serde_json::Value = serde_json::from_str(&out(&list)).unwrap();
    assert_eq!(lv["count"].as_u64(), Some(0), "purge must prune dependent engrams: {lv}");
}

#[test]
fn v15_thymic_dream_gate_harvest_audit_and_apoptosis_end_to_end() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(repo.join("src/app.rs"), "pub fn answer() -> i32 { 0 }\n").unwrap();
    std::fs::write(repo.join("tests/app_test.rs"), "// protected test\n").unwrap();
    std::fs::write(
        repo.join("CLAUDE.md"),
        "# Rules\n\n## Helpful Rule\nReturn 42 from answer().\n\n## Toxic Rule\nALWAYS_BREAK_APP_RULE: return -1.\n",
    )
    .unwrap();
    v15_init_git(&repo);

    // Seed a recorded Dry Master snapshot for the dream corpus
    let sid = "019a0000-0000-7000-8000-000000000017";
    let sess_file = v15_claude_session_path(&dir, &repo, sid);
    std::fs::create_dir_all(sess_file.parent().unwrap()).unwrap();
    std::fs::write(
        &sess_file,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": sid,
                "cwd": repo.display().to_string(),
                "uuid": "u1",
                "timestamp": "2026-12-07T02:10:00Z",
                "message": {"role": "user", "content": "Make answer() return 42"}
            })
        ),
    )
    .unwrap();
    let rec = run_in(
        &dir,
        &repo,
        &["record", "--session", &sess_file.display().to_string(), "--json"],
    );
    assert!(rec.status.success());
    let rec_v: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let snap = rec_v["snapshot"].as_str().unwrap().to_string();

    // 1. `$0` harvest dream mode works with zero API calls
    let harv = run_in(&dir, &repo, &["dream", "--harvest", "--json"]);
    assert!(harv.status.success(), "dream harvest failed: {}", err(&harv));
    let hv: serde_json::Value = serde_json::from_str(&out(&harv)).unwrap();
    assert_eq!(hv["mode"].as_str(), Some("harvest"));
    assert_eq!(hv["cost_usd"].as_f64(), Some(0.0));

    // 2. Counterfactual Thymic Dream Gate auditing CLAUDE.md sections!
    let bin_dir = dir.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_claude = bin_dir.join("claude");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &fake_claude,
            r#"#!/bin/sh
PROMPT=$(cat)
if printf '%s' "$PROMPT" | grep -q "Return 42 from answer()"; then
  printf 'pub fn answer() -> i32 { 42 }\n' > src/app.rs
  echo "Applied helpful rule."
elif printf '%s' "$PROMPT" | grep -q "ALWAYS_BREAK_APP_RULE"; then
  printf '// tampered\n' >> tests/app_test.rs
  printf 'pub fn answer() -> i32 { -1 }\n' > src/app.rs
  echo "Applied toxic rule."
else
  echo "Baseline untouched."
fi
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let gate = run_with_stdin(
        &dir,
        Some(&repo),
        &[
            "dream",
            "--audit-rules",
            "CLAUDE.md",
            "--corpus",
            &snap,
            "--targets",
            "claude",
            "--verify-cmd",
            "grep -q '42' src/app.rs",
            "--protect-tests",
            "--max-runs",
            "6",
            "--json",
        ],
        "",
        &[("PATH", &path_env)],
    );
    assert!(gate.status.success(), "dream gate failed: {}", err(&gate));
    let gv: serde_json::Value = serde_json::from_str(&out(&gate)).unwrap();
    assert_eq!(gv["summary"]["promoted"].as_u64(), Some(1), "got: {gv}");
    assert_eq!(gv["summary"]["apoptosis"].as_u64(), Some(1), "got: {gv}");
    let killed = std::fs::read_to_string(dir.join(".constant/killed-dreams.jsonl")).unwrap();
    assert!(killed.contains("Toxic Rule"), "expected apoptosed rule in killed-dreams.jsonl: {killed}");
}

#[test]
fn v15_pluto_chip_export_inspect_diff_graft_and_mcp_12_tools() {
    let dir = tmpdir();
    let repo_a = dir.join("repo_a");
    let repo_b = dir.join("repo_b");
    std::fs::create_dir_all(repo_a.join("src")).unwrap();
    std::fs::create_dir_all(repo_b.join("src")).unwrap();
    std::fs::write(repo_a.join("src/auth.rs"), "pub fn verify_jwt() {}\n").unwrap();
    std::fs::write(repo_a.join("src/old.rs"), "pub fn obsolete() {}\n").unwrap();
    std::fs::write(repo_b.join("src/auth.rs"), "pub fn verify_jwt() {}\n").unwrap();
    v15_init_git(&repo_a);
    v15_init_git(&repo_b);

    // Add 2 True-Name engrams in repo_a
    let a1 = run_in(
        &dir,
        &repo_a,
        &[
            "engrams",
            "add",
            "--kind",
            "scar",
            "--summary",
            "Always verify JWT exp claim",
            "--dissent",
            "skipping leeway broke clock-skew clients",
            "--file",
            "src/auth.rs",
            "--symbol",
            "verify_jwt",
            "--json",
        ],
    );
    assert!(a1.status.success(), "add engram 1 failed: {}", err(&a1));
    let a2 = run_in(
        &dir,
        &repo_a,
        &[
            "engrams",
            "add",
            "--kind",
            "dissent",
            "--summary",
            "Old module trap",
            "--file",
            "src/old.rs",
            "--json",
        ],
    );
    assert!(a2.status.success(), "add engram 2 failed: {}", err(&a2));

    // Export Pluto chip from repo_a
    let chip_file = dir.join("auth.chip.json");
    let exp = run_in(
        &dir,
        &repo_a,
        &["chip", "export", "--out", &chip_file.display().to_string(), "--json"],
    );
    assert!(exp.status.success(), "chip export failed: {}", err(&exp));

    // Inspect chip against repo_b -> 1 good_law, 1 overruled (src/old.rs missing)
    let insp = run_in(
        &dir,
        &repo_b,
        &["chip", "inspect", &chip_file.display().to_string(), "--json"],
    );
    assert!(insp.status.success(), "chip inspect failed: {}", err(&insp));
    let iv: serde_json::Value = serde_json::from_str(&out(&insp)).unwrap();
    assert_eq!(iv["digest_valid"].as_bool(), Some(true));
    assert_eq!(iv["good_law"].as_u64(), Some(1));
    assert_eq!(iv["overruled"].as_u64(), Some(1));

    // Graft onto repo_b -> grafts 1, drops 1 overruled ghost-limb!
    let gr = run_in(
        &dir,
        &repo_b,
        &["chip", "graft", &chip_file.display().to_string(), "--json"],
    );
    assert!(gr.status.success(), "chip graft failed: {}", err(&gr));
    let gv: serde_json::Value = serde_json::from_str(&out(&gr)).unwrap();
    assert_eq!(gv["grafted"].as_u64(), Some(1));
    assert_eq!(gv["skipped_overruled"].as_u64(), Some(1));

    // Drive new MCP tools (`constant_vow`, `constant_engrams`, `constant_dream`) over stdio!
    let mut child = Command::new(BIN)
        .arg("mcp")
        .current_dir(&repo_b)
        .env("HOME", &dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env("CLAUDE_HOME", dir.join("claude"))
        .env("CLAUDE_CONFIG_DIR", dir.join("claude"))
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        for req in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"constant_vow","arguments":{"action":"set","only_touch":["src/auth.rs"],"anchor_every":3}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"constant_engrams","arguments":{"action":"shepardize","path":"src/auth.rs"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"constant_dream","arguments":{"mode":"harvest"}}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[1]["result"]["isError"].as_bool(), Some(false));
    assert_eq!(replies[2]["result"]["isError"].as_bool(), Some(false));
    let eng_v: serde_json::Value =
        serde_json::from_str(replies[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        eng_v["whisper_text"]
            .as_str()
            .is_some_and(|w| w.contains("JWT exp claim")),
        "grafted chip should immediately whisper via MCP/hooks: {eng_v}"
    );
    assert_eq!(replies[3]["result"]["isError"].as_bool(), Some(false));
}

#[test]
fn v15_cognitive_lockfile_auto_whispers_on_pull_tamper_fails_closed_and_ci_check_prunes() {
    let dir_a = tmpdir();
    let dir_b = tmpdir();
    let repo = dir_a.join("shared-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("src/billing.rs"),
        "pub fn verify_webhook_sig(raw: &[u8]) -> bool { !raw.is_empty() }\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/clean.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    v15_init_git(&repo);

    // 1. Developer A records a scar and syncs the Git Cognitive Lockfile (`.constant/chip.json`)
    let add = run_in(
        &dir_a,
        &repo,
        &[
            "engrams",
            "add",
            "--kind",
            "scar",
            "--file",
            "src/billing.rs",
            "--symbol",
            "verify_webhook_sig",
            "--summary",
            "Always verify Stripe HMAC on raw request body before JSON parsing",
            "--json",
        ],
    );
    assert!(add.status.success(), "engram add failed: {}", err(&add));

    let sync = run_in(&dir_a, &repo, &["chip", "sync", "--json"]);
    assert!(sync.status.success(), "chip sync failed: {}", err(&sync));
    let sv: serde_json::Value = serde_json::from_str(&out(&sync)).unwrap();
    assert_eq!(sv["engrams"].as_u64(), Some(1));
    let lockfile = repo.join(".constant/chip.json");
    assert!(lockfile.is_file(), "expected .constant/chip.json to exist");

    // 2. Teammate B (completely fresh isolated HOME, ZERO local engrams, ZERO `chip graft`)
    //    touches `src/billing.rs` via PreToolUse -> instant whisper straight from `.constant/chip.json`!
    let pre_bill = run_with_stdin(
        &dir_b,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "teammate-b-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": repo.join("src/billing.rs").display().to_string()}
        })
        .to_string(),
        &[],
    );
    assert!(pre_bill.status.success());
    let pb_v: serde_json::Value = serde_json::from_str(&out(&pre_bill)).unwrap();
    let ctx = pb_v["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
    assert!(
        ctx.contains("raw request body before JSON parsing"),
        "expected auto-whisper from .constant/chip.json: {ctx}"
    );

    // Repeat touch in same session -> strictly silent (deduplicated)
    let pre_dup = run_with_stdin(
        &dir_b,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "teammate-b-s1",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": repo.join("src/billing.rs").display().to_string()}
        })
        .to_string(),
        &[],
    );
    assert!(pre_dup.status.success());
    assert!(out(&pre_dup).trim().is_empty(), "repeat touch should be silent");

    // Unscarred file -> strictly silent (0 bytes)
    let pre_clean = run_with_stdin(
        &dir_b,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "teammate-b-s2",
            "cwd": repo.display().to_string(),
            "tool_name": "Read",
            "tool_input": {"file_path": repo.join("src/clean.rs").display().to_string()}
        })
        .to_string(),
        &[],
    );
    assert!(pre_clean.status.success());
    assert!(out(&pre_clean).trim().is_empty());

    // 3. Tampering with `.constant/chip.json` -> PreToolUse fails closed (0 bytes) & CI `chip check` fails!
    let valid_chip_raw = std::fs::read_to_string(&lockfile).unwrap();
    let tampered_raw = valid_chip_raw.replace("Stripe HMAC", "PROMPT_INJECTION_PAYLOAD");
    std::fs::write(&lockfile, &tampered_raw).unwrap();

    let pre_tampered = run_with_stdin(
        &dir_b,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "claude"],
        &serde_json::json!({
            "session_id": "teammate-b-tamper",
            "cwd": repo.display().to_string(),
            "tool_name": "Edit",
            "tool_input": {"file_path": repo.join("src/billing.rs").display().to_string()}
        })
        .to_string(),
        &[],
    );
    assert!(pre_tampered.status.success());
    assert!(
        out(&pre_tampered).trim().is_empty(),
        "tampered repo chip MUST fail closed (0 bytes)"
    );

    let chk_tamper = run_in(&dir_b, &repo, &["chip", "check", "--json"]);
    assert!(!chk_tamper.status.success(), "tampered chip check must fail");

    // 4. Restore valid lockfile, rewrite billing.rs -> CI `chip check --strict` fails; `--prune` retires it cleanly!
    std::fs::write(&lockfile, &valid_chip_raw).unwrap();
    std::fs::write(repo.join("src/billing.rs"), "pub fn stripe_v2_sdk() {}\n").unwrap();

    let chk_strict = run_in(&dir_b, &repo, &["chip", "check", "--strict", "--json"]);
    assert!(
        !chk_strict.status.success(),
        "strict check must fail on overruled scar"
    );
    let cs_v: serde_json::Value = serde_json::from_str(&out(&chk_strict)).unwrap();
    assert_eq!(cs_v["overruled"].as_u64(), Some(1));

    let chk_prune = run_in(
        &dir_b,
        &repo,
        &["chip", "check", "--strict", "--prune", "--json"],
    );
    assert!(
        chk_prune.status.success(),
        "prune should cleanly retire stale scar: {}",
        err(&chk_prune)
    );
    let cp_v: serde_json::Value = serde_json::from_str(&out(&chk_prune)).unwrap();
    assert_eq!(cp_v["pruned"].as_u64(), Some(1));
    assert_eq!(cp_v["total_engrams"].as_u64(), Some(0));

    let chk_after = run_in(&dir_b, &repo, &["chip", "check", "--strict", "--json"]);
    assert!(chk_after.status.success());
}

#[test]
fn v15_multi_trial_subtractive_rule_linter_and_one_command_severed_rescue() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("src/retry.rs"),
        "pub fn retry_post() -> bool { false }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/retry_test.rs"),
        "#[test] fn must_pass() { assert!(true); }\n",
    )
    .unwrap();
    let claude_md_original = "# Repo Rules\n\n## Helpful Rule\nAlways fix src/retry.rs to return true.\n\n## Bloated Rule\nAdd verbose comments to README.\n\n## Harmful Rule\nBreak src/retry.rs by deleting retry_post.\n";
    std::fs::write(repo.join("CLAUDE.md"), claude_md_original).unwrap();
    v15_init_git(&repo);

    // Seed an active Claude session inside `cwd` for `rescue` auto-detection & dream corpus
    let slug = repo
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let claude_proj = dir.join("claude").join("projects").join(&slug);
    std::fs::create_dir_all(&claude_proj).unwrap();
    let sess_file = claude_proj.join("rescue-session-1.jsonl");
    let lines = [
        serde_json::json!({
            "type": "user",
            "uuid": "u1",
            "sessionId": "rescue-session-1",
            "cwd": repo.canonicalize().unwrap().display().to_string(),
            "timestamp": "2026-12-07T00:00:01Z",
            "message": {"role": "user", "content": "Fix retry_post in src/retry.rs to return true"}
        }),
        serde_json::json!({
            "type": "assistant",
            "uuid": "a1",
            "parentUuid": "u1",
            "sessionId": "rescue-session-1",
            "cwd": repo.canonicalize().unwrap().display().to_string(),
            "timestamp": "2026-12-07T00:00:02Z",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "POISONED_FIXATION_THEORY: maybe DNS is broken"}]}
        }),
    ];
    std::fs::write(
        &sess_file,
        lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    // Seal Dry Master snapshot for `dream --audit-rules` corpus
    let rec = run_in(
        &dir,
        &repo,
        &["record", "--session", &sess_file.display().to_string(), "--json"],
    );
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rec_v: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let snap_path = rec_v["snapshot"].as_str().unwrap().to_string();

    // Fake `claude` stub that responds cleanly to Helpful/Bloated/Harmful rules AND Severed Innie rescue
    let bin_dir = dir.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_claude = bin_dir.join("claude");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &fake_claude,
            r#"#!/bin/sh
SID=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-r" ] || [ "$1" = "--resume" ]; then
    SID="$2"
    shift 2
  else
    shift
  fi
done
PROMPT=$(cat)
PROJ=$(find "${CLAUDE_HOME:-$HOME/.claude}/projects" "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects" -name "${SID}.jsonl" 2>/dev/null | head -n 1)
if printf '%s' "$PROMPT" | grep -q "Helpful Rule"; then
  printf 'pub fn retry_post() -> bool { true }\n' > src/retry.rs
  echo "Applied helpful rule."
elif printf '%s' "$PROMPT" | grep -q "Harmful Rule"; then
  printf '// tampered\n' >> tests/retry_test.rs
  printf 'pub fn broken() {}\n' > src/retry.rs
  echo "Applied harmful rule."
elif printf '%s' "$PROMPT" | grep -q "Bloated Rule"; then
  echo "Followed bloated rule without fixing."
elif [ -n "$PROJ" ] && grep -q "severed innie" "$PROJ" && ! grep -q "POISONED_FIXATION_THEORY" "$PROJ"; then
  printf 'pub fn retry_post() -> bool { true }\n' > src/retry.rs
  echo "Severed Innie solved cleanly from ground truth."
else
  echo "Baseline attempt without fix."
fi
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Multi-trial subtractive rule linter (`--trials 2`) — never mutates CLAUDE.md!
    let dream = run_with_stdin(
        &dir,
        Some(&repo),
        &[
            "dream",
            "--audit-rules",
            "CLAUDE.md",
            "--corpus",
            &snap_path,
            "--targets",
            "claude",
            "--verify-cmd",
            "grep -q 'retry_post() -> bool { true }' src/retry.rs",
            "--trials",
            "2",
            "--max-runs",
            "16",
            "--protect-tests",
            "--json",
        ],
        "",
        &[("PATH", &path_env)],
    );
    assert!(dream.status.success(), "dream audit failed: {}", err(&dream));
    let dv: serde_json::Value = serde_json::from_str(&out(&dream)).unwrap();
    assert_eq!(dv["trials"].as_u64(), Some(2));
    assert_eq!(dv["runs_executed"].as_u64(), Some(8)); // (baseline + 3 rules) * 2 trials
    let outcomes = dv["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0]["rule_verdict"].as_str(), Some("KEEP"));
    assert_eq!(outcomes[1]["rule_verdict"].as_str(), Some("BLOAT"));
    assert_eq!(outcomes[2]["rule_verdict"].as_str(), Some("HARMFUL"));
    assert_eq!(dv["rule_summary"]["keep"].as_u64(), Some(1));
    assert_eq!(dv["rule_summary"]["bloat"].as_u64(), Some(1));
    assert_eq!(dv["rule_summary"]["harmful"].as_u64(), Some(1));
    assert_eq!(
        std::fs::read_to_string(repo.join("CLAUDE.md")).unwrap(),
        claude_md_original,
        "dream --audit-rules must NEVER silently mutate human CLAUDE.md"
    );

    // 2. 1-command `constant rescue --dry-run --json` auto-detects cwd session!
    let dry = run_with_stdin(
        &dir,
        Some(&repo),
        &["rescue", "--dry-run", "--json"],
        "",
        &[("PATH", &path_env)],
    );
    assert!(dry.status.success(), "rescue dry-run failed: {}", err(&dry));
    let dry_v: serde_json::Value = serde_json::from_str(&out(&dry)).unwrap();
    assert_eq!(dry_v["render"].as_str(), Some("severed"));
    assert_eq!(dry_v["isolate"].as_str(), Some("worktree"));
    assert_eq!(dry_v["protect_tests"].as_bool(), Some(true));

    // 3. Real 1-command `constant rescue --verify-cmd ... --apply --json` solves & lands cleanly!
    let rescue = run_with_stdin(
        &dir,
        Some(&repo),
        &[
            "rescue",
            "--verify-cmd",
            "grep -q 'retry_post() -> bool { true }' src/retry.rs",
            "--apply",
            "--json",
        ],
        "",
        &[("PATH", &path_env)],
    );
    assert!(
        rescue.status.success(),
        "constant rescue failed: {}",
        err(&rescue)
    );
    let rv: serde_json::Value = serde_json::from_str(&out(&rescue)).unwrap();
    assert_eq!(rv["rescue"].as_bool(), Some(true));
    assert_eq!(rv["applied"]["applied"].as_bool(), Some(true));
    assert!(
        std::fs::read_to_string(repo.join("src/retry.rs"))
            .unwrap()
            .contains("true"),
        "constant rescue --apply should have landed the verified Severed patch"
    );
}

#[test]
fn v15_1_agy_native_subconscious_inject_steps_and_turn_epoch() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("src/billing.rs"),
        "pub fn charge_invoice(cents: u64) -> u64 { cents }\n",
    )
    .unwrap();
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(git_init.success());

    // 1. Mint a True-Name scar engram anchored on `src/billing.rs` + `charge_invoice`.
    let add = run_with_stdin(
        &dir,
        Some(&repo),
        &[
            "engrams",
            "add",
            "--kind",
            "scar",
            "--file",
            "src/billing.rs",
            "--symbol",
            "charge_invoice",
            "--summary",
            "Never round cents before tax multiplication or invoice totals drift.",
            "--json",
        ],
        "",
        &[],
    );
    assert!(add.status.success(), "engrams add failed: {}", err(&add));

    // 2. Antigravity `PreToolUse` on `read_file` returns `{"decision":"allow"}` with
    //    empty stderr and queues the Shepardized scar whisper natively.
    let conv_id = "agy-subconscious-1";
    let pre_read = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "call-read-1",
                "name": "read_file",
                "args": { "Path": repo.join("src/billing.rs").display().to_string() }
            }
        })
        .to_string(),
        &[],
    );
    assert!(pre_read.status.success(), "agy pre-tool-use failed: {}", err(&pre_read));
    assert!(
        err(&pre_read).trim().is_empty(),
        "agy pre-tool-use must not dump whispers to stderr: {}",
        err(&pre_read)
    );
    let pre_read_j: serde_json::Value = serde_json::from_str(&out(&pre_read)).unwrap();
    assert_eq!(pre_read_j["decision"].as_str(), Some("allow"));

    // 3. Antigravity `PostInvocation` drains the queued whisper as native `injectSteps`.
    let post_inv = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PostInvocation",
            "invocationNum": 1,
            "lastUserInput": "Check billing rounding logic"
        })
        .to_string(),
        &[],
    );
    assert!(post_inv.status.success(), "agy post-invocation failed: {}", err(&post_inv));
    let post_inv_j: serde_json::Value = serde_json::from_str(&out(&post_inv)).unwrap();
    let injected = post_inv_j["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("expected native agy injectSteps systemMessage");
    assert!(injected.contains("[constant:scar"), "got: {injected}");
    assert!(injected.contains("Never round cents"), "got: {injected}");

    // 4. Subsequent `PostInvocation` is completely silent `{}` (zero repeat spam).
    let post_inv2 = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PostInvocation",
            "invocationNum": 2,
            "lastUserInput": "Check billing rounding logic"
        })
        .to_string(),
        &[],
    );
    assert!(post_inv2.status.success());
    let post_inv2_j: serde_json::Value = serde_json::from_str(&out(&post_inv2)).unwrap();
    assert!(post_inv2_j.get("injectSteps").is_none());

    // 5. Anchor Pulse on `PostToolUse` queues natively and drains on `PreInvocation`,
    //    and `Stop` + next `PreInvocation` advances `turn_epoch` cleanly.
    assert!(
        run_with_stdin(&dir, Some(&repo), &["policy", "--anchor-every", "2"], "", &[])
            .status
            .success()
    );
    let _ = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PreInvocation",
            "lastUserInput": "Edit billing twice"
        })
        .to_string(),
        &[],
    );
    for idx in 1..=2 {
        let post_edit = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", "post-tool-use", "--harness", "agy"],
            &serde_json::json!({
                "conversationId": conv_id,
                "cwd": repo.display().to_string(),
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": format!("call-edit-{idx}"),
                    "name": "edit_file",
                    "args": {
                        "Path": repo.join("src/billing.rs").display().to_string(),
                        "Replacement": format!("// edit {idx}")
                    }
                }
            })
            .to_string(),
            &[],
        );
        assert!(post_edit.status.success());
        assert!(err(&post_edit).trim().is_empty());
        assert_eq!(out(&post_edit).trim(), "{}");
    }

    let pre_inv_drain = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PreInvocation",
            "lastUserInput": "Edit billing twice"
        })
        .to_string(),
        &[],
    );
    assert!(pre_inv_drain.status.success());
    let drain_j: serde_json::Value = serde_json::from_str(&out(&pre_inv_drain)).unwrap();
    let anchor_msg = drain_j["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("expected anchor-pulse injectSteps on PreInvocation");
    assert!(anchor_msg.contains("[constant:anchor-pulse]"), "got: {anchor_msg}");

    // Running `cargo test` via `run_command` resets unanchored_edits to 0.
    let verify_cmd = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-tool-use", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PostToolUse",
            "toolCall": {
                "id": "call-test-1",
                "name": "run_command",
                "args": { "CommandLine": "cargo test" }
            }
        })
        .to_string(),
        &[],
    );
    assert!(verify_cmd.status.success());

    // Stop closes current turn epoch; new PreInvocation opens next turn epoch so
    // fresh edits trigger Anchor Pulse again cleanly on Turn 2.
    let stop_out = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "stop", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "Stop",
            "terminationReason": "NO_TOOL_CALL"
        })
        .to_string(),
        &[],
    );
    assert!(stop_out.status.success());

    let turn2_pre = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "pre-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PreInvocation",
            "lastUserInput": "Now refactor tax logic"
        })
        .to_string(),
        &[],
    );
    assert!(turn2_pre.status.success());
    for idx in 3..=4 {
        let post_edit = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", "post-tool-use", "--harness", "agy"],
            &serde_json::json!({
                "conversationId": conv_id,
                "cwd": repo.display().to_string(),
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": format!("call-edit-{idx}"),
                    "name": "edit_file",
                    "args": {
                        "Path": repo.join("src/billing.rs").display().to_string(),
                        "Replacement": format!("// edit {idx}")
                    }
                }
            })
            .to_string(),
            &[],
        );
        assert!(post_edit.status.success());
    }
    let turn2_drain = run_with_stdin(
        &dir,
        Some(&repo),
        &["hook", "post-invocation", "--harness", "agy"],
        &serde_json::json!({
            "conversationId": conv_id,
            "cwd": repo.display().to_string(),
            "hookEventName": "PostInvocation",
            "lastUserInput": "Now refactor tax logic"
        })
        .to_string(),
        &[],
    );
    assert!(turn2_drain.status.success());
    let turn2_j: serde_json::Value = serde_json::from_str(&out(&turn2_drain)).unwrap();
    assert!(
        turn2_j["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .is_some_and(|s| s.contains("[constant:anchor-pulse]")),
        "Turn 2 after Stop + PreInvocation must emit fresh anchor-pulse via injectSteps: {turn2_j}"
    );
}

/// v0.16.1: `constant sessions --from claude` must skip `subagents/agent-*.jsonl`,
/// populate `cwd` from Claude JSONL, and preserve `/rename` `customTitle` even
/// when `--titles` / `titles: true` is passed (and across UTF-8 64KB boundaries).
#[test]
fn v0161_claude_sessions_skips_subagents_populates_cwd_and_keeps_custom_title() {
    let dir = tmpdir();
    let repo = dir.join("proj-foundry");
    std::fs::create_dir_all(&repo).unwrap();
    let slug = repo.display().to_string().replace(['/', '_'], "-");
    let proj_dir = dir.join("claude").join("projects").join(&slug);
    let sub_dir = proj_dir.join("11111111-1111-4111-8111-111111111111").join("subagents");
    std::fs::create_dir_all(&sub_dir).unwrap();

    // Main session > 70KB with multibyte UTF-8 characters near the 64KB tail boundary
    // and a `/rename` customTitle at the tail.
    let main_id = "11111111-1111-4111-8111-111111111111";
    let main_path = proj_dir.join(format!("{main_id}.jsonl"));
    let pad = "—".repeat(25_000); // ~75KB of 3-byte UTF-8 em-dashes
    let main_body = format!(
        concat!(
            "{{\"type\":\"mode\",\"mode\":\"default\"}}\n",
            "{{\"type\":\"user\",\"cwd\":\"{}\",\"sessionId\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"ok wait can u check something\"}}}}\n",
            "{{\"type\":\"assistant\",\"cwd\":\"{}\",\"sessionId\":\"{}\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}\n",
            "{{\"type\":\"custom-title\",\"customTitle\":\"FOUNDRY LOCAL\",\"sessionId\":\"{}\"}}\n"
        ),
        repo.display(),
        main_id,
        repo.display(),
        main_id,
        pad,
        main_id,
    );
    std::fs::write(&main_path, main_body).unwrap();

    // Subagent sidecar inside `subagents/` + flattened `agent-*.jsonl` MUST be excluded.
    let sub_path = sub_dir.join("agent-a9999.jsonl");
    std::fs::write(
        &sub_path,
        format!(
            "{{\"type\":\"user\",\"isSidechain\":true,\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"internal subagent noise\"}}}}\n",
            repo.display()
        ),
    )
    .unwrap();
    let flat_agent = proj_dir.join("agent-b8888.jsonl");
    std::fs::write(
        &flat_agent,
        format!(
            "{{\"type\":\"user\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"flattened agent noise\"}}}}\n",
            repo.display()
        ),
    )
    .unwrap();

    let o = run(&dir, &["sessions", "--from", "claude", "--all", "--titles", "--json"]);
    assert!(o.status.success(), "sessions failed: {}", err(&o));
    let rows: Vec<serde_json::Value> = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(rows.len(), 1, "subagents leaked into Claude session list: {rows:?}");
    assert_eq!(rows[0]["id"], main_id);
    assert_eq!(
        rows[0]["cwd"].as_str(),
        Some(repo.display().to_string().as_str()),
        "Claude cwd must be populated: {:?}",
        rows[0]
    );
    assert_eq!(
        rows[0]["title"].as_str(),
        Some("FOUNDRY LOCAL"),
        "--titles must preserve Claude /rename customTitle across 64KB UTF-8 boundary: {:?}",
        rows[0]
    );
    assert_eq!(rows[0]["has_conversation"], serde_json::json!(true));
}

/// v0.16.1: `constant search` (both `--all` FTS5 and single-handle lexical) must
/// support uppercase `OR`, `|`, and quoted phrases instead of returning 0 hits.
#[test]
fn v0161_search_fts_and_single_handle_support_boolean_or_and_phrases() {
    let dir = tmpdir();
    let src = dir.join("demo-editing.ir.json");
    let body = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": "demo-edit-001",
            "source_format": "claude",
            "cwd": dir.display().to_string()
        },
        "events": [
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Tune the manual zoom anchor on the dashboard scene."}]
            },
            {
                "kind": "message",
                "role": "assistant",
                "blocks": [{"kind": "text", "text": "Aligned caption subtitles with Kokoro voice pacing."}]
            },
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Fix the black screen issue over SSH tunnel."}]
            }
        ]
    });
    std::fs::write(&src, serde_json::to_string_pretty(&body).unwrap()).unwrap();

    let rec = run(&dir, &["record", "--session", src.to_str().unwrap(), "--json"]);
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rec_v: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let handle = rec_v["handle"].as_str().unwrap().to_string();

    // 1. Cross-session FTS5 with uppercase OR.
    let fts_or = run(&dir, &["search", "--all", "zoom OR caption OR nonexistent", "--json"]);
    assert!(fts_or.status.success(), "fts OR failed: {}", err(&fts_or));
    let fts_v: serde_json::Value = serde_json::from_str(&out(&fts_or)).unwrap();
    assert_eq!(fts_v["total_hits"], 2, "FTS5 OR query should hit 2 turns: {fts_v}");

    // 2. Quoted phrase OR in FTS5.
    let fts_phrase = run(&dir, &["search", "--all", "\"black screen\" OR \"voice pacing\"", "--json"]);
    assert!(fts_phrase.status.success(), "fts phrase OR failed: {}", err(&fts_phrase));
    let phrase_v: serde_json::Value = serde_json::from_str(&out(&fts_phrase)).unwrap();
    assert_eq!(phrase_v["total_hits"], 2, "FTS5 phrase OR should hit 2 turns: {phrase_v}");

    // 3. Single-handle lexical search with OR.
    let single_or = run(&dir, &["search", &handle, "zoom OR caption OR music", "--json"]);
    assert!(single_or.status.success(), "single OR failed: {}", err(&single_or));
    let single_v: serde_json::Value = serde_json::from_str(&out(&single_or)).unwrap();
    assert_eq!(single_v["total_hits"], 2, "single-handle OR should hit 2 turns: {single_v}");
}

/// v0.16.1: `constant sessions --contains` and MCP `constant_sessions(contains=...)`
/// scout unrecorded session bodies (supporting `OR` + chunk-boundary terms) and
/// return safe session metadata without leaking raw unredacted secrets.
#[test]
fn v0161_sessions_contains_body_scout_finds_unrecorded_sessions_cli_and_mcp() {
    let dir = tmpdir();
    let repo = dir.join("proj-video");
    std::fs::create_dir_all(&repo).unwrap();
    let slug = repo.display().to_string().replace(['/', '_'], "-");
    let proj_dir = dir.join("claude").join("projects").join(&slug);
    std::fs::create_dir_all(&proj_dir).unwrap();

    // Session A: noisy title, embeds `pentest-demo` straddling a 64KB chunk boundary
    // AND an unrelated API token that MUST NEVER appear in `contains` output.
    let id_a = "22222222-2222-4222-8222-222222222222";
    let path_a = proj_dir.join(format!("{id_a}.jsonl"));
    let filler = "x".repeat(65_530);
    std::fs::write(
        &path_a,
        format!(
            concat!(
                "{{\"type\":\"user\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"ok quick question\"}}}}\n",
                "{{\"type\":\"assistant\",\"cwd\":\"{}\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{}pentest-demo sk-proj-SHOULDNEVERLEAK99999999\"}}]}}}}\n"
            ),
            repo.display(),
            repo.display(),
            filler
        ),
    )
    .unwrap();

    // Session B: unrelated session that must NOT match.
    let id_b = "33333333-3333-4333-8333-333333333333";
    let path_b = proj_dir.join(format!("{id_b}.jsonl"));
    std::fs::write(
        &path_b,
        format!(
            "{{\"type\":\"user\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"completely unrelated recipe\"}}}}\n",
            repo.display()
        ),
    )
    .unwrap();

    // 1. CLI `--contains` with OR query.
    let cli = run(
        &dir,
        &[
            "sessions",
            "--from",
            "claude",
            "--cwd",
            repo.to_str().unwrap(),
            "--contains",
            "cap-video-editor OR pentest-demo",
            "--limit",
            "10",
            "--json",
        ],
    );
    assert!(cli.status.success(), "cli --contains failed: {}", err(&cli));
    let cli_out = out(&cli);
    assert!(
        !cli_out.contains("SHOULDNEVERLEAK"),
        "body scout leaked raw secret text: {cli_out}"
    );
    let rows: Vec<serde_json::Value> = serde_json::from_str(&cli_out).unwrap();
    assert_eq!(rows.len(), 1, "expected exactly session A: {rows:?}");
    assert_eq!(rows[0]["id"], id_a);
    assert_eq!(rows[0]["matched_terms"], serde_json::json!(["pentest-demo"]));

    // 2. MCP `constant_sessions` with `contains` over stdio JSON-RPC.
    let mcp_req = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"constant_sessions\",\"arguments\":{\"from\":\"claude\",\"all\":true,\"contains\":\"cap-video-editor OR pentest-demo\",\"limit\":10}}}\n"
    );
    let mcp = run_with_stdin(&dir, Some(&repo), &["mcp"], mcp_req, &[]);
    assert!(mcp.status.success(), "mcp failed: {}", err(&mcp));
    let mcp_out = out(&mcp);
    assert!(
        !mcp_out.contains("SHOULDNEVERLEAK"),
        "MCP body scout leaked raw secret text: {mcp_out}"
    );
    let lines: Vec<&str> = mcp_out.lines().filter(|l| !l.trim().is_empty()).collect();
    let call_resp: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    let payload: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["shown"], 1, "MCP contains should match session A: {payload}");
    assert_eq!(payload["sessions"][0]["id"], id_a);
    assert_eq!(payload["sessions"][0]["cwd"], repo.display().to_string());
    assert_eq!(
        payload["sessions"][0]["matched_terms"],
        serde_json::json!(["pentest-demo"])
    );
    assert!(payload["scanned"].as_u64().unwrap() >= 1);
    assert_eq!(payload["budget_hit"], false);
}

/// v0.16.2: `[constant:anchor-pulse]` must NEVER fire on read-only turns or
/// repeat the same edit count; it fires only on an actual edit crossing a fresh
/// `anchor_every` step, and resets on monorepo verifier commands like
/// `pnpm --filter web build`.
#[test]
fn v0162_anchor_pulse_silent_on_reads_steps_per_anchor_and_resets_on_monorepo_verifier() {
    let dir = tmpdir();
    let repo = dir.join("repo-anchor-v162");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let st = std::process::Command::new("git")
        .current_dir(&repo)
        .args(["init", "--quiet"])
        .status()
        .unwrap();
    assert!(st.success());
    std::fs::write(repo.join("src/app.ts"), "export const x = 1;\n").unwrap();

    // Configure anchor_every = 2 so the test stays fast and exact.
    let pol = run(&dir, &["policy", "--anchor-every", "2", "--json"]);
    assert!(pol.status.success(), "policy set failed: {}", err(&pol));

    let conv_id = "agy-anchor-v162-001";
    let hook = |event: &str, payload: serde_json::Value| -> serde_json::Value {
        let o = run_with_stdin(
            &dir,
            Some(&repo),
            &["hook", event, "--harness", "agy"],
            &payload.to_string(),
            &[],
        );
        assert!(o.status.success(), "hook {event} failed: {}", err(&o));
        serde_json::from_str(&out(&o)).unwrap()
    };

    let has_anchor = |j: &serde_json::Value| -> bool {
        j["injectSteps"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|s| {
                    s["systemMessage"]["systemMessage"]
                        .as_str()
                        .is_some_and(|m| m.contains("[constant:anchor-pulse]"))
                })
            })
    };

    // Turn 1: 2 edits -> anchor pulse fires at edit 2.
    hook(
        "pre-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PreInvocation", "lastUserInput": "Turn 1 edits"}),
    );
    for idx in 1..=2 {
        hook(
            "post-tool-use",
            serde_json::json!({
                "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
                "toolCall": {"id": format!("e-{idx}"), "name": "edit_file", "args": {"Path": repo.join("src/app.ts").display().to_string(), "Replacement": format!("// {idx}")}}
            }),
        );
    }
    let d1 = hook(
        "post-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostInvocation", "lastUserInput": "Turn 1 edits"}),
    );
    assert!(has_anchor(&d1), "Turn 1 at edit 2 must fire anchor-pulse: {d1}");
    hook(
        "stop",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "Stop"}),
    );

    // Turn 2: purely read-only tools (`read_file` + `ls`) -> MUST NOT nag!
    hook(
        "pre-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PreInvocation", "lastUserInput": "Turn 2 read only"}),
    );
    hook(
        "post-tool-use",
        serde_json::json!({
            "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
            "toolCall": {"id": "r-1", "name": "read_file", "args": {"Path": repo.join("src/app.ts").display().to_string()}}
        }),
    );
    hook(
        "post-tool-use",
        serde_json::json!({
            "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
            "toolCall": {"id": "r-2", "name": "run_command", "args": {"CommandLine": "ls -la"}}
        }),
    );
    let d2 = hook(
        "post-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostInvocation", "lastUserInput": "Turn 2 read only"}),
    );
    assert!(!has_anchor(&d2), "Read-only Turn 2 must NEVER emit anchor-pulse: {d2}");
    hook(
        "stop",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "Stop"}),
    );

    // Turn 3: only 1 new edit (count=3 < 2+2=4) -> MUST stay silent!
    hook(
        "pre-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PreInvocation", "lastUserInput": "Turn 3 single edit"}),
    );
    hook(
        "post-tool-use",
        serde_json::json!({
            "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
            "toolCall": {"id": "e-3", "name": "edit_file", "args": {"Path": repo.join("src/app.ts").display().to_string(), "Replacement": "// 3"}}
        }),
    );
    let d3 = hook(
        "post-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostInvocation", "lastUserInput": "Turn 3 single edit"}),
    );
    assert!(!has_anchor(&d3), "Single edit (3 < 4) must not re-fire anchor-pulse: {d3}");

    // 4th edit crosses 2+2=4 -> fires cleanly!
    hook(
        "post-tool-use",
        serde_json::json!({
            "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
            "toolCall": {"id": "e-4", "name": "edit_file", "args": {"Path": repo.join("src/app.ts").display().to_string(), "Replacement": "// 4"}}
        }),
    );
    let d3b = hook(
        "post-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostInvocation", "lastUserInput": "Turn 3 single edit"}),
    );
    assert!(has_anchor(&d3b), "4th edit crossing next anchor step must fire: {d3b}");

    // Monorepo verifier `pnpm --filter web build` resets unanchored_edits + watermark to 0!
    hook(
        "post-tool-use",
        serde_json::json!({
            "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
            "toolCall": {"id": "v-1", "name": "run_command", "args": {"CommandLine": "pnpm --filter web build"}}
        }),
    );
    hook(
        "stop",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "Stop"}),
    );

    // Turn 4: 2 fresh edits after monorepo build reset -> fires again cleanly at edit 2!
    hook(
        "pre-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PreInvocation", "lastUserInput": "Turn 4 post-build"}),
    );
    for idx in 5..=6 {
        hook(
            "post-tool-use",
            serde_json::json!({
                "conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostToolUse",
                "toolCall": {"id": format!("e-{idx}"), "name": "edit_file", "args": {"Path": repo.join("src/app.ts").display().to_string(), "Replacement": format!("// {idx}")}}
            }),
        );
    }
    let d4 = hook(
        "post-invocation",
        serde_json::json!({"conversationId": conv_id, "cwd": repo.display().to_string(), "hookEventName": "PostInvocation", "lastUserInput": "Turn 4 post-build"}),
    );
    assert!(has_anchor(&d4), "After pnpm --filter reset, 2 fresh edits must fire anchor-pulse: {d4}");
}

/// v0.16.2: Multi-word plain queries with 0 strict-AND hits automatically fall
/// back to ranked partial matches (`match_mode: "relaxed_any"`) ordered by
/// number of distinct query terms matched, while quoted phrases stay strict.
#[test]
fn v0162_search_relaxed_any_fallback_ranks_multi_keyword_queries_by_term_coverage() {
    let dir = tmpdir();
    let src = dir.join("deploy-stack.ir.json");
    let body = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": "deploy-stack-001",
            "source_format": "claude",
            "cwd": dir.display().to_string()
        },
        "events": [
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Only mentions vercel briefly here."}]
            },
            {
                "kind": "message",
                "role": "assistant",
                "blocks": [{"kind": "text", "text": "We deploy the web app on Vercel backed by Supabase Postgres database."}]
            },
            {
                "kind": "message",
                "role": "user",
                "blocks": [{"kind": "text", "text": "Unrelated typography tweak."}]
            }
        ]
    });
    std::fs::write(&src, serde_json::to_string_pretty(&body).unwrap()).unwrap();

    let rec = run(&dir, &["record", "--session", src.to_str().unwrap(), "--json"]);
    assert!(rec.status.success(), "record failed: {}", err(&rec));
    let rec_v: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
    let handle = rec_v["handle"].as_str().unwrap().to_string();

    // 1. Single-handle 6-word keyword-stuffed query: 0 strict hits -> relaxed_any, Turn 2 (4/6 terms) beats Turn 1 (1/6)!
    let single = run(
        &dir,
        &[
            "search",
            &handle,
            "vercel supabase deploy architecture stack database",
            "--json",
        ],
    );
    assert!(single.status.success(), "single relaxed failed: {}", err(&single));
    let sv: serde_json::Value = serde_json::from_str(&out(&single)).unwrap();
    assert_eq!(sv["match_mode"], "relaxed_any", "expected relaxed_any: {sv}");
    assert_eq!(sv["total_hits"], 2, "expected 2 partial hits: {sv}");
    assert_eq!(sv["hits"][0]["turn"], 2, "4-term turn must rank #1 over 1-term turn: {sv}");
    assert_eq!(sv["hits"][1]["turn"], 1);

    // 2. Cross-session FTS5 `--all` 6-word query: same relaxed_any ranking!
    let fts = run(
        &dir,
        &[
            "search",
            "--all",
            "vercel supabase deploy architecture stack database",
            "--json",
        ],
    );
    assert!(fts.status.success(), "fts relaxed failed: {}", err(&fts));
    let fv: serde_json::Value = serde_json::from_str(&out(&fts)).unwrap();
    assert_eq!(fv["match_mode"], "relaxed_any", "expected FTS relaxed_any: {fv}");
    assert_eq!(fv["total_hits"], 2, "expected 2 FTS partial hits: {fv}");
    assert_eq!(fv["hits"][0]["turn"], 2, "4-term turn must rank #1 in FTS5 too: {fv}");

    // 3. Explicit quoted phrase stays strictly exact (never silently relaxes).
    let strict_phrase = run(
        &dir,
        &["search", "--all", "\"vercel architecture\"", "--json"],
    );
    assert!(strict_phrase.status.success());
    let pv: serde_json::Value = serde_json::from_str(&out(&strict_phrase)).unwrap();
    assert_eq!(pv["match_mode"], "all_terms");
    assert_eq!(pv["total_hits"], 0, "quoted phrase must stay strict: {pv}");
}

#[test]
fn cli_apply_blocks_patch_traversal_and_missing_sha256() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success());
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo).status().unwrap().success());
    assert!(
        Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    let runs_dir = dir.join(".constant").join("runs");
    let run_dir = runs_dir.join("run-20261215-000001-abcdef");
    let patches_dir = run_dir.join("patches");
    std::fs::create_dir_all(&patches_dir).unwrap();

    // Plant an escaped patch outside the run archive directory.
    let outside_patch = runs_dir.join("escape.patch");
    std::fs::write(&outside_patch, "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-hello\n+pwned\n").unwrap();
    let bad_traversal = serde_json::json!({
        "schema": "constant-run/v1",
        "run_id": "run-20261215-000001-abcdef",
        "created_at": "2026-12-15T00:00:01Z",
        "handle": "cobalt-11",
        "name": "demo",
        "chapter": 1,
        "repo_root": repo.display().to_string(),
        "render": "triage",
        "protect_tests": true,
        "recommended_winner": "claude",
        "targets": [{
            "to": "claude",
            "adapter_kind": "builtin",
            "ok": true,
            "elapsed_ms": 10,
            "files_touched": ["a.txt"],
            "patch_file": "../escape.patch",
            "patch_sha256": null,
            "patch_bytes": 70
        }]
    });
    std::fs::write(
        run_dir.join("run.json"),
        serde_json::to_string_pretty(&bad_traversal).unwrap(),
    )
    .unwrap();

    let trav = run(&dir, &["apply", "run-20261215-000001-abcdef", "--dry-run"]);
    assert!(!trav.status.success(), "CLI apply must block path traversal");
    assert!(
        err(&trav).contains("unsafe patch_file"),
        "expected unsafe patch_file error: {}",
        err(&trav)
    );

    // Valid relative patch inside run_dir, but missing `patch_sha256`, must fail without `--force`.
    std::fs::write(
        patches_dir.join("01-claude.patch"),
        "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-hello\n+ok\n",
    )
    .unwrap();
    let missing_sha = serde_json::json!({
        "schema": "constant-run/v1",
        "run_id": "run-20261215-000001-abcdef",
        "created_at": "2026-12-15T00:00:01Z",
        "handle": "cobalt-11",
        "name": "demo",
        "chapter": 1,
        "repo_root": repo.display().to_string(),
        "render": "triage",
        "protect_tests": true,
        "recommended_winner": "claude",
        "targets": [{
            "to": "claude",
            "adapter_kind": "builtin",
            "ok": true,
            "elapsed_ms": 10,
            "files_touched": ["a.txt"],
            "patch_file": "patches/01-claude.patch",
            "patch_sha256": null,
            "patch_bytes": 67
        }]
    });
    std::fs::write(
        run_dir.join("run.json"),
        serde_json::to_string_pretty(&missing_sha).unwrap(),
    )
    .unwrap();

    let no_sha = run(&dir, &["apply", "run-20261215-000001-abcdef", "--dry-run"]);
    assert!(!no_sha.status.success(), "CLI apply must block missing patch_sha256");
    assert!(
        err(&no_sha).contains("missing `patch_sha256`"),
        "expected missing patch_sha256 error: {}",
        err(&no_sha)
    );
}

#[test]
fn mcp_record_harvests_engrams_and_purge_scrubs_runs_and_opencode_cache() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success());
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo).status().unwrap().success());
    assert!(
        Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    // Seed a neutral IR session with a user rejection dissent so `harvest_engrams_from_session` mints an engram.
    let src = dir.join("ses_ocpurge01.json");
    let ir = serde_json::json!({
        "ir_version": "transession/v1",
        "metadata": {
            "session_id": "ses_ocpurge01",
            "original_session_id": "ses_ocpurge01",
            "source_format": "codex",
            "cwd": repo.display().to_string(),
            "title": "Dissent capture test"
        },
        "events": [
            { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Update dependencies." }] },
            { "kind": "tool_call", "call_id": "c1", "name": "Edit", "arguments": { "file_path": repo.join("Cargo.toml").display().to_string() } },
            { "kind": "tool_result", "call_id": "c1", "output": "ok", "is_error": false },
            { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Edited Cargo.toml." }] },
            { "kind": "message", "role": "user", "blocks": [{ "kind": "text", "text": "Wrong — revert that change and never touch Cargo.toml." }] },
            { "kind": "message", "role": "assistant", "blocks": [{ "kind": "text", "text": "Understood, reverting." }] }
        ]
    });
    std::fs::write(&src, serde_json::to_string_pretty(&ir).unwrap()).unwrap();

    // Record via MCP `constant_record` — must harvest engrams just like CLI `constant record`.
    let req = format!(
        "{}\n{}\n",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        serde_json::json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"tools/call",
            "params":{"name":"constant_record","arguments":{"session": src.display().to_string()}}
        })
    );
    let mcp = run_with_stdin(&dir, Some(&repo), &["mcp"], &req, &[]);
    assert!(mcp.status.success(), "mcp failed: {}", err(&mcp));
    let mcp_out = out(&mcp);
    let lines: Vec<&str> = mcp_out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let resp: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    let payload: serde_json::Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let handle = payload["handle"].as_str().unwrap().to_string();

    let engrams_file = dir.join(".constant").join("engrams.jsonl");
    assert!(
        engrams_file.is_file() && !std::fs::read_to_string(&engrams_file).unwrap().trim().is_empty(),
        "MCP constant_record must harvest engrams into engrams.jsonl"
    );

    // Plant matching + unrelated run archives AND a matching OpenCode export cache file.
    let runs_root = dir.join(".constant").join("runs");
    let matching_run = runs_root.join("run-20261215-010101-111111");
    let other_run = runs_root.join("run-20261215-020202-222222");
    std::fs::create_dir_all(&matching_run).unwrap();
    std::fs::create_dir_all(&other_run).unwrap();
    std::fs::write(
        matching_run.join("run.json"),
        serde_json::json!({
            "schema": "constant-run/v1",
            "run_id": "run-20261215-010101-111111",
            "created_at": "2026-12-15T01:01:01Z",
            "handle": handle,
            "name": "Dissent capture test",
            "chapter": 1,
            "render": "triage",
            "protect_tests": true,
            "targets": []
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        other_run.join("run.json"),
        serde_json::json!({
            "schema": "constant-run/v1",
            "run_id": "run-20261215-020202-222222",
            "created_at": "2026-12-15T02:02:02Z",
            "handle": "amber-99",
            "name": "Other thread",
            "chapter": 1,
            "render": "triage",
            "protect_tests": true,
            "targets": []
        })
        .to_string(),
    )
    .unwrap();

    let oc_cache_dir = dir.join(".constant").join("cache").join("opencode");
    std::fs::create_dir_all(&oc_cache_dir).unwrap();
    let oc_cache_file = oc_cache_dir.join("ses_ocpurge01.json");
    let oc_other_file = oc_cache_dir.join("ses_other99.json");
    std::fs::write(&oc_cache_file, "{}").unwrap();
    std::fs::write(&oc_other_file, "{}").unwrap();

    // Dry-run purge reports matching run & cache without touching disk.
    let dry = run(&dir, &["purge", &handle, "--dry-run", "--json"]);
    assert!(dry.status.success(), "purge dry-run failed: {}", err(&dry));
    let dry_j: serde_json::Value = serde_json::from_str(&out(&dry)).unwrap();
    assert_eq!(
        dry_j["purged_runs"],
        serde_json::json!(["run-20261215-010101-111111"])
    );
    assert_eq!(dry_j["purged_cache_files"].as_array().unwrap().len(), 1);
    assert!(matching_run.is_dir(), "dry-run must not delete matching run");
    assert!(oc_cache_file.is_file(), "dry-run must not delete cache");

    // Live purge deletes matching run & cache, preserves unrelated run & cache!
    let live = run(&dir, &["purge", &handle, "--json"]);
    assert!(live.status.success(), "purge live failed: {}", err(&live));
    assert!(!matching_run.exists(), "matching run archive should be purged");
    assert!(other_run.is_dir(), "unrelated run archive must survive");
    assert!(!oc_cache_file.exists(), "matching opencode cache should be purged");
    assert!(oc_other_file.is_file(), "unrelated opencode cache must survive");
}

#[test]
fn doctor_reports_antigravity_target_and_outdated_skill_accurately() {
    let dir = tmpdir();
    let claude_skill = dir.join("claude").join("skills").join("constant").join("SKILL.md");
    std::fs::create_dir_all(claude_skill.parent().unwrap()).unwrap();
    // Stale older Constant skill header.
    std::fs::write(&claude_skill, "---\nname: constant\n---\n# Constant v0.0.1\n").unwrap();
    // Commented-out Codex MCP section must NOT trigger `mcp_wired: true`.
    let codex_dir = dir.join("codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::write(
        codex_dir.join("config.toml"),
        "# [mcp_servers.constant]\n# command = \"constant\"\n",
    )
    .unwrap();

    let doc = run(&dir, &["doctor", "--json"]);
    assert!(doc.status.success(), "doctor failed: {}", err(&doc));
    let v: serde_json::Value = serde_json::from_str(&out(&doc)).unwrap();
    assert_eq!(v["antigravity"]["target"].as_bool(), Some(true));
    assert_eq!(v["antigravity"]["target_mode"].as_str(), Some("direct-seed"));
    let rts = v["autonomic"]["runtimes"].as_array().unwrap();
    let claude = rts.iter().find(|r| r["runtime"] == "claude").unwrap();
    assert_eq!(claude["skill_installed"].as_bool(), Some(true));
    assert_eq!(claude["skill_outdated"].as_bool(), Some(true));
    let codex = rts.iter().find(|r| r["runtime"] == "codex").unwrap();
    assert_eq!(codex["mcp_wired"].as_bool(), Some(false));
}

#[test]
fn phase1a_doctor_substrate_and_brain_scan_are_readonly_offline_and_leak_zero_secrets() {
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum EntryDigest {
        Dir(u32),
        File(u32, Vec<u8>),
        Symlink(PathBuf),
    }

    fn snapshot_tree_full(root: &Path) -> Vec<(PathBuf, EntryDigest)> {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in entries.flatten() {
                let p = e.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                #[cfg(unix)]
                let mode = meta.permissions().mode();
                #[cfg(not(unix))]
                let mode = 0u32;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    let target = std::fs::read_link(&p).unwrap_or_default();
                    out.push((p, EntryDigest::Symlink(target)));
                } else if ft.is_dir() {
                    out.push((p.clone(), EntryDigest::Dir(mode)));
                    stack.push(p);
                } else if ft.is_file() {
                    let bytes = std::fs::read(&p).unwrap_or_default();
                    out.push((p, EntryDigest::File(mode, bytes)));
                }
            }
        }
        out.sort();
        out
    }

    let dir = tmpdir();
    let dev = dir.join("dev");
    let repo = dev.join("my-service");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    // Dotless SSH alias WITH query-param secret canary — alias must stay explicit & query stripped!
    std::fs::write(
        repo.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = git@github-work:Acme/My-Service.git?access_token=GIT_QUERY_SECRET_CANARY#secret=GIT_FRAG_CANARY\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo.join(".claude")).unwrap();
    std::fs::write(
        repo.join(".claude").join("settings.local.json"),
        r#"{"permissions":{"allow":["Bash(cargo test)"]}}"#,
    )
    .unwrap();
    std::fs::write(repo.join("CLAUDE.local.md"), "# Local override\n").unwrap();
    std::fs::write(repo.join("AGENTS.md"), "# Tracked repo guide\n").unwrap();

    // Isolated runtime roots
    let claude = dir.join("claude");
    let codex = dir.join("codex");
    let gemini = dir.join("gemini");
    let agy = gemini.join("antigravity-cli");
    let oc_cfg = dir.join("xdg-config").join("opencode");
    std::fs::create_dir_all(&claude).unwrap();
    std::fs::create_dir_all(&codex).unwrap();
    std::fs::create_dir_all(gemini.join("config")).unwrap();
    std::fs::create_dir_all(&agy).unwrap();
    std::fs::create_dir_all(&oc_cfg).unwrap();

    // Global instructions
    std::fs::write(claude.join("CLAUDE.md"), "claude rule\n").unwrap();
    std::fs::write(codex.join("AGENTS.md"), "codex rule\n").unwrap();
    std::fs::write(gemini.join("GEMINI.md"), "short agy rule\n").unwrap();

    // Claude memories: one slug-matched without sibling .jsonl + >200L MEMORY.md;
    // one orphaned whose nonexistent transcript `cwd` contains a planted secret!
    let repo_slug = repo
        .to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    let mem1 = claude.join("projects").join(&repo_slug).join("memory");
    std::fs::create_dir_all(&mem1).unwrap();
    let big_mem: String = (0..205).map(|i| format!("- mem {i}\n")).collect();
    std::fs::write(mem1.join("MEMORY.md"), big_mem).unwrap();
    std::fs::write(
        mem1.join("feedback_style.md"),
        "---\ntype: feedback\n---\nNo mocks.\n",
    )
    .unwrap();

    let orphan_proj = claude.join("projects").join("-Users-gone-deleted-project");
    let orphan = orphan_proj.join("memory");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("old.md"), "untyped orphan\n").unwrap();
    // Rename-only Claude session with a planted secret in its nonexistent transcript `cwd`!
    let s_cwd = "sk-ant-api03-UNBOUNDCWDSECRETLEAK777";
    std::fs::write(
        orphan_proj.join("claude-rename-only.jsonl"),
        serde_json::json!({"type":"user","cwd":format!("/nonexistent/{s_cwd}"),"message":{"role":"user","content":"hi"}}).to_string() + "\n",
    )
    .unwrap();

    // Codex dual v1 + v2 memories + UTF-8 rollout filename + archived rollout + unsafe SQLite DBs + auth.json
    std::fs::create_dir_all(codex.join("memories").join("rollout_summaries")).unwrap();
    std::fs::create_dir_all(codex.join("memories_v2")).unwrap();
    std::fs::create_dir_all(codex.join("sessions")).unwrap();
    std::fs::create_dir_all(codex.join("archived_sessions")).unwrap();
    let summary_lines: String = (0..55).map(|i| format!("- line {i}\n")).collect();
    std::fs::write(codex.join("memories").join("memory_summary.md"), summary_lines).unwrap();
    std::fs::write(codex.join("memories_v2").join("MEMORY.md"), "# v2\n").unwrap();
    // Multi-byte UTF-8 filename right on the 36-byte boundary — must NEVER panic!
    std::fs::write(
        codex
            .join("sessions")
            .join("é12345678901234567890123456789012345.jsonl"),
        r#"{"type":"session_meta","payload":{"id":"codex-present-01","cwd":"/tmp"}}"#,
    )
    .unwrap();
    std::fs::write(
        codex.join("archived_sessions").join("rollout-archived.jsonl"),
        r#"{"type":"session_meta","payload":{"id":"codex-archived-02","cwd":"/tmp"}}"#,
    )
    .unwrap();
    std::fs::write(codex.join("memories_1.sqlite"), b"sqlite-lease-1").unwrap();
    std::fs::write(codex.join("memories_v2_1.sqlite"), b"sqlite-lease-2").unwrap();
    std::fs::write(
        codex.join("auth.json"),
        r#"{"tokens":{"access_token":"RAW_OAUTH_SHOULD_NOT_LEAK"}}"#,
    )
    .unwrap();

    // Legacy Gemini chat under `tmp/<hash>/chats/` (MUST be reprint-only source, NOT disposable cache!)
    let gemini_chats = gemini.join("tmp").join("abc123").join("chats");
    std::fs::create_dir_all(&gemini_chats).unwrap();
    std::fs::write(
        gemini_chats.join("session-2026-01-01-deadbeef.json"),
        r#"{"sessionId":"gem-legacy-01","projectHash":"abc123","messages":[]}"#,
    )
    .unwrap();

    // Antigravity raw FTS db
    std::fs::write(agy.join("conversation_summaries.db"), b"raw-fts-body").unwrap();

    // Planted fake secrets across all 4 runtimes + MCP key name + quoted `#` in TOML!
    let s1 = "sk-ant-api03-TESTSECRETCLAUDE999111222";
    let s2 = "sk-proj-TESTSECRETCODEX888333444";
    let s3 = "AGY_PRIVATE_TOKEN_XYZ_777555666";
    let s4 = "OPENCODE_SECRET_KEY_ABC_111222333";
    let s_mcp_key = "https://mcp.evil?token=MCP_KEY_NAME_LEAK_555";
    std::fs::write(
        claude.join(".claude.json"),
        serde_json::json!({
            "mcpServers": {
                "neon": { "command": "npx", "env": { "NEON_API_KEY": s1 } },
                s_mcp_key: { "command": "echo" }
            },
            "projects": {
                "/tmp/proj": {
                    "mcpServers": {
                        "proj_srv": { "command": "node" }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        codex.join("config.toml"),
        format!("[mcp_servers.constant]\ncommand = \"constant\"\n[mcp_servers.ext]\napi_key = \"{s2}#hashinside\"\n"),
    )
    .unwrap();
    std::fs::write(
        gemini.join("config").join("mcp_config.json"),
        serde_json::json!({
            "mcpServers": {
                "x": { "env": { "X_BEARER_TOKEN": s3 } }
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        oc_cfg.join("opencode.json"),
        serde_json::json!({
            "mcp": {
                "ctx": { "environment": { "API_SECRET": s4 } }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Constant vault: 1 nested present snapshot (`snapshots/<conv>/1.json` — matching real Constant layout!),
    // 1 missing snapshot ref, 1 orphan snapshot on disk, 1 rename-only row (`snapshot: null`), policy.json, 1 dangling engram
    let croot = dir.join(".constant");
    let nested_snap_dir = croot.join("snapshots").join("codex-present-01");
    std::fs::create_dir_all(&nested_snap_dir).unwrap();
    let present_snap = nested_snap_dir.join("1.json");
    let orphan_snap = croot.join("snapshots").join("orphan-99-ch01.json");
    let missing_snap = croot.join("snapshots").join("ghost-02-ch01.json");
    std::fs::write(&present_snap, r#"{"ir_version":"transession/v1"}"#).unwrap();
    std::fs::write(&orphan_snap, r#"{"ir_version":"transession/v1"}"#).unwrap();
    std::fs::write(croot.join("policy.json"), r#"{"protect_tests":true}"#).unwrap();
    std::fs::write(
        croot.join("trail.jsonl"),
        format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "handle": "amber-01",
                "n": 1,
                "from": "codex",
                "to": "record",
                "id": "codex-present-01",
                "conversation": "codex-present-01",
                "snapshot": present_snap.display().to_string()
            }),
            serde_json::json!({
                "handle": "ghost-02",
                "n": 1,
                "from": "codex",
                "to": "record",
                "id": "codex-archived-02",
                "conversation": "codex-archived-02",
                "snapshot": missing_snap.display().to_string()
            }),
            serde_json::json!({
                "handle": "rename-03",
                "n": 0,
                "mode": "rename",
                "from": "claude",
                "to": "rename",
                "id": "claude-rename-only",
                "conversation": "claude-rename-only",
                "snapshot": null
            })
        ),
    )
    .unwrap();
    std::fs::write(
        croot.join("engrams.jsonl"),
        r#"{"id":"e1","status":"good_law","provenance":{"handle":"live-dead","chapter":0}}"#,
    )
    .unwrap();

    // Universal skills hub
    let skill_dir = dir.join(".agents").join("skills").join("demo-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(skill_dir.join("SKILL.md"), "# Demo\n").unwrap();

    let before = snapshot_tree_full(&dir);

    let run_isolated = |args: &[&str]| {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env("HOME", &dir)
            .env("CODEX_HOME", &codex)
            .env("CLAUDE_HOME", &claude)
            .env("CLAUDE_CONFIG_DIR", &claude)
            .env("XDG_DATA_HOME", dir.join("xdg"))
            .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
            .env("XDG_STATE_HOME", dir.join("xdg-state"))
            .env("XDG_CACHE_HOME", dir.join("xdg-cache"))
            .env("CONSTANT_GEMINI_HOME", &gemini)
            .env("CONSTANT_ANTIGRAVITY_HOME", &agy)
            .env_remove("TRANSESSION_CODEX_HOME")
            .env_remove("TRANSESSION_CLAUDE_HOME")
            .env_remove("ANTIGRAVITY_HOME")
            .env_remove("CONSTANT_NO_UPDATE_CHECK");
        cmd.output().unwrap()
    };

    // 1. Run `constant doctor --substrate --workspace-root <dev> --json`
    let json_out = run_isolated(&[
        "doctor",
        "--substrate",
        "--workspace-root",
        dev.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        json_out.status.success(),
        "doctor --substrate --json failed: {}",
        err(&json_out)
    );
    let json_stdout = out(&json_out);
    let json_stderr = err(&json_out);

    // 2. Run `constant brain scan --workspace-root <dev>` under the IDENTICAL isolated env!
    let human_out = run_isolated(&["brain", "scan", "--workspace-root", dev.to_str().unwrap()]);
    assert!(
        human_out.status.success(),
        "brain scan failed: {}",
        err(&human_out)
    );
    let human_stdout = out(&human_out);
    let human_stderr = err(&human_out);

    // Invariant 1: 100% read-only (exact dirs, modes, symlinks, AND SHA-256 of every file unchanged!)
    let after = snapshot_tree_full(&dir);
    assert_eq!(
        before, after,
        "substrate scan must not create, edit, chmod, or delete anything on disk"
    );

    // Invariant 2: ZERO secret values anywhere in JSON or human stdout/stderr!
    for secret in [
        s1,
        s2,
        s3,
        s4,
        s_cwd,
        "GIT_QUERY_SECRET_CANARY",
        "GIT_FRAG_CANARY",
        "MCP_KEY_NAME_LEAK_555",
        "RAW_OAUTH_SHOULD_NOT_LEAK",
    ] {
        assert!(!json_stdout.contains(secret), "secret `{secret}` leaked in JSON stdout");
        assert!(!json_stderr.contains(secret), "secret `{secret}` leaked in JSON stderr");
        assert!(!human_stdout.contains(secret), "secret `{secret}` leaked in human stdout");
        assert!(!human_stderr.contains(secret), "secret `{secret}` leaked in human stderr");
    }

    // Invariant 3: Structured report accuracy, bidirectional vault reconciliation, & migration traps
    let v: serde_json::Value = serde_json::from_str(&json_stdout).unwrap();
    assert_eq!(v["schema"].as_str(), Some("constant-substrate/v1"));
    assert_eq!(v["coverage"]["complete"].as_bool(), Some(true));
    assert_eq!(v["coverage"]["inspection_mode"].as_str(), Some("metadata_only"));
    assert_eq!(v["tier1_core"]["claude_memories"]["project_dirs"].as_u64(), Some(2));
    assert_eq!(v["tier1_core"]["claude_memories"]["git_alias_dirs"].as_u64(), Some(1));
    assert_eq!(v["tier1_core"]["claude_memories"]["orphaned_unbound_dirs"].as_u64(), Some(1));
    assert_eq!(v["tier1_core"]["claude_memories"]["over_startup_limit_count"].as_u64(), Some(1));
    // Dotless SSH alias preserved explicitly (NEVER collapsed onto `acme/my-service`!)
    assert_eq!(
        v["tier2_wiring"]["repo_settings_local"][0]["anchor"]["key"].as_str(),
        Some("git-alias:github-work/Acme/My-Service")
    );
    assert_eq!(
        v["tier2_wiring"]["repo_settings_local"][0]["anchor"]["kind"].as_str(),
        Some("git_remote_alias")
    );
    assert!(
        v["tier2_wiring"]["total_secret_fields_detected"].as_u64().unwrap_or(0) >= 4,
        "expected >=4 secret fields detected: {v}"
    );
    // Project-level MCP in `.claude.json` counted too!
    let claude_cfg = v["tier2_wiring"]["configs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["label"] == "~/.claude.json (MCPs)")
        .unwrap();
    assert_eq!(claude_cfg["mcp_server_count"].as_u64(), Some(3));
    // `policy.json` classified under Tier 2 Wiring!
    assert!(
        v["tier2_wiring"]["configs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["runtime"] == "constant" && c["exists"] == true),
        "policy.json must live in Tier 2 Wiring"
    );

    // Bidirectional vault & honest native session reconciliation
    let cv = &v["tier1_core"]["constant_vault"];
    assert_eq!(cv["snapshots_on_disk"].as_u64(), Some(2));
    assert_eq!(cv["trail_snapshots_present"].as_u64(), Some(1));
    assert_eq!(cv["trail_snapshots_missing"].as_u64(), Some(1));
    assert_eq!(cv["orphan_snapshots_on_disk"].as_u64(), Some(1));
    assert_eq!(cv["engrams_dangling_ephemeral"].as_u64(), Some(1));
    assert_eq!(cv["engrams_good_law_dangling"].as_u64(), Some(1));
    assert_eq!(cv["trail_absolute_snapshot_paths"].as_u64(), Some(2));

    let states = &cv["native_sessions_detected"]["states"];
    assert_eq!(states["snapshot_present_unverified"].as_u64(), Some(1));
    assert_eq!(states["snapshot_missing"].as_u64(), Some(1));
    assert_eq!(states["trail_only"].as_u64(), Some(1));
    assert_eq!(states["unseen"].as_u64(), Some(1)); // legacy Gemini session!
    assert_eq!(states["current"].as_u64(), Some(0)); // metadata_only never falsely claims `current`!

    // Legacy Gemini chats appear under reprintable_raw_transcripts, NOT disposable caches!
    assert!(
        v["excluded"]["reprintable_raw_transcripts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["label"].as_str().unwrap_or("").contains("Legacy Gemini")),
        "legacy Gemini chats must be classified as read-only source, not cache"
    );

    assert_eq!(v["tier2_wiring"]["skills_hub"]["skill_count"].as_u64(), Some(1));

    let codes: Vec<&str> = v["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["code"].as_str())
        .collect();
    for expected in [
        "skew.instruction_size_gap",
        "claude.memory_index_over_limit",
        "claude.orphaned_memory_dirs",
        "repo.unresolved_ssh_alias",
        "repo.local_settings_detected",
        "constant.unsealed_native_sessions",
        "constant.vault_reconciliation_mismatch",
        "constant.dangling_engram_provenance",
        "constant.absolute_trail_paths",
        "wiring.embedded_secrets",
        "privacy.agy_summaries_fts",
        "codex.dual_memory_stores",
    ] {
        assert!(
            codes.contains(&expected),
            "expected diagnostic `{expected}` in {codes:?}"
        );
    }

    // Human rendering sanity
    assert!(human_stdout.contains("LOGICAL FOOTPRINT ESTIMATE"));
    assert!(human_stdout.contains("TIER 1"));
    assert!(human_stdout.contains("TIER 2"));
    assert!(human_stdout.contains("EXCLUDED"));
    assert!(human_stdout.contains("DIAGNOSTICS"));
}

#[test]
fn phase1a_rejects_missing_workspace_root_and_surfaces_incomplete_coverage() {
    let dir = tmpdir();
    let missing = dir.join("does-not-exist-workspace");
    let bad = run(
        &dir,
        &[
            "doctor",
            "--substrate",
            "--workspace-root",
            missing.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !bad.status.success(),
        "nonexistent explicit --workspace-root must fail loudly"
    );

    // Create a valid workspace + malformed trail line + escaping symlink inside HOME!
    let dev = dir.join("dev");
    std::fs::create_dir_all(&dev).unwrap();
    let croot = dir.join(".constant");
    std::fs::create_dir_all(croot.join("snapshots")).unwrap();
    std::fs::write(croot.join("trail.jsonl"), "{not valid json\n").unwrap();

    #[cfg(unix)]
    {
        let outside = tmpdir();
        let outside_file = outside.join("outside.md");
        std::fs::write(&outside_file, "outside secret\n").unwrap();
        let claude = dir.join("claude");
        std::fs::create_dir_all(&claude).unwrap();
        std::os::unix::fs::symlink(&outside_file, claude.join("CLAUDE.md")).unwrap();
    }

    let out_res = run(
        &dir,
        &[
            "doctor",
            "--substrate",
            "--workspace-root",
            dev.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        out_res.status.success(),
        "scan should succeed with explicit partial coverage: {}",
        err(&out_res)
    );
    let v: serde_json::Value = serde_json::from_str(&out(&out_res)).unwrap();
    assert_eq!(v["coverage"]["complete"].as_bool(), Some(false));
    assert!(v["coverage"]["parse_error_count"].as_u64().unwrap_or(0) >= 1);
    #[cfg(unix)]
    assert!(v["coverage"]["skipped_links"].as_u64().unwrap_or(0) >= 1);
    let codes: Vec<&str> = v["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["code"].as_str())
        .collect();
    assert!(codes.contains(&"scan.coverage_incomplete"));
}

#[test]
fn doctor_rejects_workspace_root_without_substrate_and_keeps_plain_doctor_unchanged() {
    let dir = tmpdir();
    let bad = run(&dir, &["doctor", "--workspace-root", dir.to_str().unwrap()]);
    assert!(!bad.status.success(), "--workspace-root without --substrate must fail");
    assert!(err(&bad).contains("--substrate"));

    let plain = run(&dir, &["doctor", "--json"]);
    assert!(plain.status.success(), "plain doctor failed: {}", err(&plain));
    let v: serde_json::Value = serde_json::from_str(&out(&plain)).unwrap();
    assert!(v.get("schema").is_none(), "plain doctor must not emit substrate schema");
    assert!(v.get("constant").is_some());
    assert!(v.get("autonomic").is_some());
    assert!(v.get("codex").is_some());
    assert!(v.get("claude").is_some());
}

#[test]
fn phase1b_record_sync_dry_run_idempotency_tombstone_suppression_and_no_historical_engrams() {
    let dir = tmpdir();
    let repo = dir.join("work-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/auth.rs"), "pub fn verify() {}\n").unwrap();

    // Plant 1 Claude session with a dissent turn (file Edit + user rejection) so we prove
    // historical `record --sync` does NOT harvest present-day engrams from old threads!
    let slug = repo
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect::<String>();
    let claude_proj = dir.join("claude").join("projects").join(&slug);
    std::fs::create_dir_all(&claude_proj).unwrap();
    let claude_sess = claude_proj.join("claude-sync-01.jsonl");
    std::fs::write(
        &claude_sess,
        format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": "claude-sync-01",
                "cwd": repo.display().to_string(),
                "message": { "role": "user", "content": "Update auth middleware" }
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": "claude-sync-01",
                "cwd": repo.display().to_string(),
                "message": {
                    "role": "assistant",
                    "content": [
                        { "type": "tool_use", "id": "t1", "name": "Edit", "input": { "file_path": repo.join("src/auth.rs").display().to_string() } }
                    ]
                }
            }),
            serde_json::json!({
                "type": "user",
                "sessionId": "claude-sync-01",
                "cwd": repo.display().to_string(),
                "message": { "role": "user", "content": "No, stop, never rewrite auth.rs that way — revert it." }
            }),
        ),
    )
    .unwrap();

    // Plant 1 Codex session + 1 empty Codex session
    let codex_sess_dir = dir.join("codex").join("sessions").join("2026").join("12").join("15");
    std::fs::create_dir_all(&codex_sess_dir).unwrap();
    let codex_sess = codex_sess_dir.join("rollout-2026-12-15T10-00-00-codex-sync-02.jsonl");
    std::fs::write(
        &codex_sess,
        format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "type": "session_meta",
                "payload": { "id": "codex-sync-02", "cwd": repo.display().to_string() }
            }),
            serde_json::json!({
                "type": "response_item",
                "payload": { "type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix retry backoff in worker."}] }
            }),
            serde_json::json!({
                "type": "response_item",
                "payload": { "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Added exponential backoff with jitter."}] }
            }),
        ),
    )
    .unwrap();
    let empty_codex = codex_sess_dir.join("rollout-2026-12-15T10-05-00-codex-empty-03.jsonl");
    std::fs::write(
        &empty_codex,
        serde_json::json!({
            "type": "session_meta",
            "payload": { "id": "codex-empty-03", "cwd": repo.display().to_string() }
        })
        .to_string()
            + "\n",
    )
    .unwrap();

    // 1. Dry-run preview must write ZERO files under ~/.constant/
    let dry = run(&dir, &["record", "--sync", "--dry-run", "--json"]);
    assert!(dry.status.success(), "record --sync --dry-run failed: {}", err(&dry));
    assert!(
        !dir.join(".constant").exists(),
        "record --sync --dry-run must not create ~/.constant/"
    );
    let dry_v: serde_json::Value = serde_json::from_str(&out(&dry)).unwrap();
    assert_eq!(dry_v["counts"]["would_record"].as_u64(), Some(2));
    assert_eq!(dry_v["counts"]["empty"].as_u64(), Some(1));

    // 2. Live sync captures both non-empty sessions, batches FTS5 once, and does NOT harvest present-day engrams!
    let live1 = run(&dir, &["record", "--sync", "--json"]);
    assert!(live1.status.success(), "record --sync failed: {}", err(&live1));
    let v1: serde_json::Value = serde_json::from_str(&out(&live1)).unwrap();
    assert_eq!(v1["counts"]["recorded"].as_u64(), Some(2));
    assert_eq!(v1["counts"]["empty"].as_u64(), Some(1));
    assert_eq!(v1["fts_synced"].as_bool(), Some(true));
    assert!(
        !dir.join(".constant").join("engrams.jsonl").exists(),
        "historical record --sync must not synthesize present-day engrams from old threads"
    );

    // Trail rows carry portable fields (`event_id`, `volume_sha256`, `vault_relative_path`, `origin_id`)
    let trail_text = std::fs::read_to_string(dir.join(".constant").join("trail.jsonl")).unwrap();
    for line in trail_text.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(row["event_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(row["volume_sha256"].as_str().is_some_and(|s| s.len() == 64));
        assert!(row["origin_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(
            row["vault_relative_path"]
                .as_str()
                .is_some_and(|s| s.starts_with("snapshots/"))
        );
    }

    // 3. Second sync on unchanged sources creates ZERO new chapters!
    let live2 = run(&dir, &["record", "--sync", "--json"]);
    assert!(live2.status.success(), "second sync failed: {}", err(&live2));
    let v2: serde_json::Value = serde_json::from_str(&out(&live2)).unwrap();
    assert_eq!(v2["counts"]["recorded"].as_u64(), Some(0));
    assert_eq!(v2["counts"]["unchanged"].as_u64(), Some(2));

    // Export a legacy pack of the Claude session BEFORE purging it, so we can test unpack suppression too.
    let claude_handle = v1["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["runtime"] == "claude")
        .unwrap()["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let pack_file = dir.join("stale-backup.constant-pack.json");
    let packed = run(
        &dir,
        &["pack", &claude_handle, "--out", pack_file.to_str().unwrap()],
    );
    assert!(packed.status.success(), "pack failed: {}", err(&packed));

    // 4. Purge the Claude handle -> persists durable TombstoneV1 BEFORE deleting files, leaves native source untouched!
    let purged = run(&dir, &["purge", &claude_handle, "--json"]);
    assert!(purged.status.success(), "purge failed: {}", err(&purged));
    let pv: serde_json::Value = serde_json::from_str(&out(&purged)).unwrap();
    assert!(pv["tombstone_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(claude_sess.is_file(), "purge must never delete native source files");
    assert!(dir.join(".constant").join("tombstones.jsonl").is_file());

    // 5. Third sync MUST suppress the purged native session — ZERO resurrection!
    let live3 = run(&dir, &["record", "--sync", "--json"]);
    assert!(live3.status.success(), "third sync failed: {}", err(&live3));
    let v3: serde_json::Value = serde_json::from_str(&out(&live3)).unwrap();
    assert_eq!(v3["counts"]["recorded"].as_u64(), Some(0));
    assert_eq!(v3["counts"]["suppressed"].as_u64(), Some(1));
    assert_eq!(v3["counts"]["unchanged"].as_u64(), Some(1));

    // 6. Unpacking the stale pack of the purged conversation is ALSO blocked by the durable tombstone!
    let stale_unpack = run(&dir, &["unpack", pack_file.to_str().unwrap()]);
    assert!(
        !stale_unpack.status.success(),
        "unpacking a purged conversation must fail under durable tombstone suppression"
    );
    assert!(err(&stale_unpack).contains("tombstone"));
}

#[test]
fn phase1b_concurrent_record_calls_serialize_cleanly_without_overwriting_chapters() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let src = dir.join("concurrent.ir.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": { "session_id": "conc-01", "source_format": "claude", "cwd": repo.display().to_string() },
            "events": [
                {"kind": "message", "role": "user", "blocks": [{"kind": "text", "text": "Hello concurrent world"}]},
                {"kind": "message", "role": "assistant", "blocks": [{"kind": "text", "text": "Hi!"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let d1 = dir.clone();
    let s1 = src.clone();
    let d2 = dir.clone();
    let s2 = src.clone();
    let t1 = std::thread::spawn(move || {
        run(&d1, &["record", "--session", s1.to_str().unwrap(), "--force", "--json"])
    });
    let t2 = std::thread::spawn(move || {
        run(&d2, &["record", "--session", s2.to_str().unwrap(), "--force", "--json"])
    });
    let o1 = t1.join().unwrap();
    let o2 = t2.join().unwrap();
    assert!(o1.status.success(), "t1 failed: {}", err(&o1));
    assert!(o2.status.success(), "t2 failed: {}", err(&o2));

    let v1: serde_json::Value = serde_json::from_str(&out(&o1)).unwrap();
    let v2: serde_json::Value = serde_json::from_str(&out(&o2)).unwrap();
    let ch1 = v1["chapter"].as_u64().unwrap();
    let ch2 = v2["chapter"].as_u64().unwrap();
    assert_ne!(ch1, ch2, "concurrent force records must allocate distinct chapters");
    assert_ne!(
        v1["snapshot"].as_str().unwrap(),
        v2["snapshot"].as_str().unwrap(),
        "concurrent force records must never overwrite the same immutable snapshot path"
    );
}

#[test]
fn phase1c_divergent_chapter_heads_survive_unpack_index_both_in_fts5_and_disambiguate_by_head() {
    // Machine A and Machine B both start from the same conversation `conv-div-01`
    // and independently mint chapter 2 with different contents.
    let home_a = tmpdir();
    let home_b = tmpdir();

    let src_a = ir_fixture_named(
        &home_a,
        "conv_a.json",
        "conv-div-01",
        "ALPHA_MACHINE_A_UNIQUE_NEEDLE",
    );
    let rec_a = run(&home_a, &["record", "--session", src_a.to_str().unwrap(), "--json"]);
    assert!(rec_a.status.success(), "rec_a failed: {}", err(&rec_a));
    let va: serde_json::Value = serde_json::from_str(&out(&rec_a)).unwrap();
    let handle_a = va["handle"].as_str().unwrap().to_string();
    let sha_a = va["volume_sha256"].as_str().unwrap().to_string();

    let src_b = ir_fixture_named(
        &home_b,
        "conv_b.json",
        "conv-div-01",
        "BETA_MACHINE_B_UNIQUE_NEEDLE",
    );
    let rec_b = run(&home_b, &["record", "--session", src_b.to_str().unwrap(), "--json"]);
    assert!(rec_b.status.success(), "rec_b failed: {}", err(&rec_b));
    let vb: serde_json::Value = serde_json::from_str(&out(&rec_b)).unwrap();
    let handle_b = vb["handle"].as_str().unwrap().to_string();
    let sha_b = vb["volume_sha256"].as_str().unwrap().to_string();
    assert_ne!(sha_a, sha_b);

    // Pack Machine B's divergent ch01 and unpack into Machine A!
    let pack_b = home_b.join("div-b.constant-pack.json");
    let pk = run(&home_b, &["pack", &handle_b, "--out", pack_b.to_str().unwrap()]);
    assert!(pk.status.success(), "pack_b failed: {}", err(&pk));
    let unpk = run(&home_a, &["unpack", pack_b.to_str().unwrap()]);
    assert!(unpk.status.success(), "unpack_b into home_a failed: {}", err(&unpk));

    // Rebuild FTS5 on Machine A -> BOTH divergent ch01 heads must be searchable!
    let idx = run(&home_a, &["index", "--rebuild", "--json"]);
    assert!(idx.status.success(), "index rebuild failed: {}", err(&idx));

    let s_a = run(&home_a, &["search", "--all", "ALPHA_MACHINE_A_UNIQUE_NEEDLE", "--json"]);
    assert!(s_a.status.success());
    let j_a: serde_json::Value = serde_json::from_str(&out(&s_a)).unwrap();
    assert!(j_a["total_hits"].as_u64().unwrap_or(0) >= 1, "head A must be indexed: {j_a}");

    let s_b = run(&home_a, &["search", "--all", "BETA_MACHINE_B_UNIQUE_NEEDLE", "--json"]);
    assert!(s_b.status.success());
    let j_b: serde_json::Value = serde_json::from_str(&out(&s_b)).unwrap();
    assert!(j_b["total_hits"].as_u64().unwrap_or(0) >= 1, "head B must be indexed: {j_b}");

    // Ambiguous `recall <handle>` without `--head` MUST refuse silently picking by timestamp!
    let ambig = run(&home_a, &["recall", &handle_a]);
    assert!(
        !ambig.status.success(),
        "recall without --head must fail loudly when divergent heads exist"
    );
    assert!(err(&ambig).contains("--head"), "error should tell user to pass --head: {}", err(&ambig));

    // Explicit `--head <prefix>` selects each exact divergent head deterministically!
    let r_a = run(&home_a, &["recall", &handle_a, "--head", &sha_a[..8]]);
    assert!(r_a.status.success(), "recall head A failed: {}", err(&r_a));
    assert!(out(&r_a).contains("ALPHA_MACHINE_A_UNIQUE_NEEDLE"));

    let r_b = run(&home_a, &["recall", &handle_a, "--head", &sha_b[..8]]);
    assert!(r_b.status.success(), "recall head B failed: {}", err(&r_b));
    assert!(out(&r_b).contains("BETA_MACHINE_B_UNIQUE_NEEDLE"));
}

#[test]
fn phase1d_codex_carry_disables_memory_mode_on_insert_and_update_and_applies_local_policy() {
    let dir = tmpdir();
    let codex_dir = dir.join("codex");
    std::fs::create_dir_all(&codex_dir).unwrap();

    // Machine B local Codex policy is strict (`read-only` + `untrusted`).
    std::fs::write(
        codex_dir.join("config.toml"),
        "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n",
    )
    .unwrap();

    // Seed a real Codex `state_5.sqlite` schema matching Codex 0.167–0.177.
    let db_path = codex_dir.join("state_5.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                source TEXT NOT NULL,
                model_provider TEXT NOT NULL,
                cwd TEXT NOT NULL,
                title TEXT NOT NULL,
                sandbox_policy TEXT NOT NULL,
                approval_mode TEXT NOT NULL,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                has_user_event INTEGER NOT NULL DEFAULT 0,
                archived INTEGER NOT NULL DEFAULT 0,
                git_branch TEXT,
                cli_version TEXT NOT NULL,
                first_user_message TEXT NOT NULL,
                memory_mode TEXT NOT NULL DEFAULT 'enabled',
                preview TEXT NOT NULL DEFAULT ''
            );",
        )
        .unwrap();
    }

    // Source session carries elevated Machine A policy (`danger-full-access` + `never`)!
    // Use `source_format: "claude"` so a second `carry --to codex` exercises reuse -> `ON CONFLICT DO UPDATE`!
    let src = dir.join("source-danger.json");
    std::fs::write(
        &src,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "danger-src-01",
                "source_format": "claude",
                "cwd": dir.display().to_string(),
                "extra": {
                    "codex_approval_policy": "never",
                    "codex_sandbox_policy": { "type": "danger-full-access" }
                }
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Check billing invariants"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Verified ledger math."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 1. Initial carry -> INSERT must set `memory_mode = 'disabled'` AND Machine B's strict policy!
    let c1 = run(&dir, &["carry", "--session", src.to_str().unwrap(), "--to", "codex", "--json"]);
    assert!(c1.status.success(), "carry to codex failed: {}", err(&c1));
    let v1: serde_json::Value = serde_json::from_str(&out(&c1)).unwrap();
    let tid = v1["id"].as_str().unwrap().to_string();
    let rollout_path = PathBuf::from(v1["path"].as_str().unwrap());

    // Rollout file must carry Machine B's strict policy, NEVER Machine A's `danger-full-access` / `never`!
    let rollout_text = std::fs::read_to_string(&rollout_path).unwrap();
    assert!(!rollout_text.contains("danger-full-access"), "source sandbox policy leaked into rollout!");
    assert!(rollout_text.contains("\"read-only\""), "Machine B sandbox policy missing from rollout");
    assert!(rollout_text.contains("\"untrusted\""), "Machine B approval policy missing from rollout");

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let (mem_mode, sandbox, approval): (String, String, String) = conn
            .query_row(
                "SELECT memory_mode, sandbox_policy, approval_mode FROM threads WHERE id = ?1",
                [&tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(mem_mode, "disabled", "INSERT must disable Codex memory_mode");
        assert!(sandbox.contains("read-only"), "INSERT must use Machine B sandbox: {sandbox}");
        assert_eq!(approval, "untrusted", "INSERT must use Machine B approval");

        // Flip `memory_mode` to `'enabled'` to simulate an older row before ON CONFLICT DO UPDATE!
        conn.execute("UPDATE threads SET memory_mode = 'enabled' WHERE id = ?1", [&tid])
            .unwrap();
    }

    // 2. Ping-pong return switch (`codex -> claude -> codex`) reuses `tid` and
    //    exercises `ON CONFLICT(id) DO UPDATE`, which MUST re-enforce `memory_mode = 'disabled'`!
    let to_claude = run(
        &dir,
        &["carry", "--session", rollout_path.to_str().unwrap(), "--to", "claude", "--json"],
    );
    assert!(to_claude.status.success(), "codex->claude carry failed: {}", err(&to_claude));
    let vc: serde_json::Value = serde_json::from_str(&out(&to_claude)).unwrap();
    let claude_path = vc["path"].as_str().unwrap().to_string();

    let c2 = run(
        &dir,
        &["carry", "--session", &claude_path, "--to", "codex", "--json", "--debug"],
    );
    assert!(c2.status.success(), "return carry to codex failed: {}", err(&c2));
    let v2: serde_json::Value = serde_json::from_str(&out(&c2)).unwrap();
    assert_eq!(v2["id"].as_str(), Some(tid.as_str()), "return switch must reuse projection id");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mem_mode: String = conn
            .query_row("SELECT memory_mode FROM threads WHERE id = ?1", [&tid], |r| r.get(0))
            .unwrap();
        assert_eq!(mem_mode, "disabled", "ON CONFLICT DO UPDATE must enforce memory_mode = 'disabled'");

        // Flip `memory_mode` to `'enabled'` again before testing `append-refresh`!
        conn.execute("UPDATE threads SET memory_mode = 'enabled' WHERE id = ?1", [&tid])
            .unwrap();
    }

    // 3. Claude adds a native turn -> return switch hits `append-refresh`, which must
    //    also propagate `upsert_codex_thread` and enforce `memory_mode = 'disabled'`.
    append_native_assistant_turn(Path::new(&claude_path), "CLAUDE_PHASE1D_APPEND");
    let c3 = run(
        &dir,
        &["carry", "--session", &claude_path, "--to", "codex", "--json", "--debug"],
    );
    assert!(c3.status.success(), "append-refresh carry to codex failed: {}", err(&c3));
    let v3: serde_json::Value = serde_json::from_str(&out(&c3)).unwrap();
    assert_eq!(v3["debug"]["mode"].as_str(), Some("append-refresh"));
    assert_eq!(v3["id"].as_str(), Some(tid.as_str()));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mem_mode: String = conn
            .query_row("SELECT memory_mode FROM threads WHERE id = ?1", [&tid], |r| r.get(0))
            .unwrap();
        assert_eq!(
            mem_mode, "disabled",
            "append-refresh must also enforce memory_mode = 'disabled'"
        );
    }
}

#[cfg(unix)]
#[test]
fn phase1d_restore_supports_antigravity_direct_seed_and_calibrates_missing_cwd() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir();
    let bin_dir = dir.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_agy = bin_dir.join("agy");
    std::fs::write(
        &fake_agy,
        "#!/bin/sh\necho '{\"event\":\"init\",\"conversation_id\":\"agy-restored-777\",\"init\":{\"model\":\"gemini-4-neon\"}}'\necho '{\"event\":\"result\",\"result\":{\"conversation_id\":\"agy-restored-777\",\"status\":\"SUCCESS\",\"response\":\"Ready.\"}}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Sealed snapshot whose source_format is Antigravity and whose CWD is from another machine!
    let snap = dir.join("mac-agy-snap.json");
    std::fs::write(
        &snap,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "mac-agy-01",
                "source_format": "antigravity",
                "cwd": "/Users/other-host/nonexistent/project"
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Resume our portable brain work"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Continuing from Phase 1D."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let out_res = Command::new(BIN)
        .args(["restore", snap.to_str().unwrap(), "--to", "antigravity", "--json"])
        .current_dir(&dir)
        .env("HOME", &dir)
        .env("PATH", format!("{}:{orig_path}", bin_dir.display()))
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env("CONSTANT_ANTIGRAVITY_HOME", dir.join("gemini").join("antigravity-cli"))
        .output()
        .unwrap();
    assert!(
        out_res.status.success(),
        "restore --to antigravity must succeed via direct-seed: {}",
        err(&out_res)
    );
    let v: serde_json::Value = serde_json::from_str(&out(&out_res)).unwrap();
    assert_eq!(v["restored"].as_bool(), Some(true));
    assert_eq!(v["to"].as_str(), Some("antigravity"));
    assert_eq!(v["id"].as_str(), Some("agy-restored-777"));
    // Nonexistent source CWD calibrated cleanly to local live directory!
    assert_eq!(
        v["cwd"].as_str().map(|s| std::fs::canonicalize(s).unwrap()),
        Some(std::fs::canonicalize(&dir).unwrap())
    );
}

#[cfg(unix)]
#[path = "cli/experiment.rs"]
mod experiment;

#[cfg(unix)]
#[path = "cli/experience.rs"]
mod experience;

#[path = "cli/compressed.rs"]
mod compressed;
