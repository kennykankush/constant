use super::*;
use serde_json::{Value, json};
use std::fs;

fn read(o: Output) -> Value {
    assert!(o.status.success(), "{}", err(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn events(recheck: &str, edit: &str, edit_ok: bool, result: &str) -> Vec<Value> {
    vec![
        json!({"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix retry behaviour. Do not touch generated files."}]}),
        json!({"kind":"tool_call","name":"Bash","call_id":"fail","arguments":{"command":"cargo test retry"}}),
        json!({"kind":"tool_result","call_id":"fail","output":"error: fn retry panicked at src/retry.rs:2","is_error":true}),
        json!({"kind":"tool_call","name":"Edit","call_id":"edit","arguments":{"file_path":edit}}),
        json!({"kind":"tool_result","call_id":"edit","output":if edit_ok{"updated"}else{"edit failed"},"is_error":!edit_ok}),
        json!({"kind":"tool_call","name":"Bash","call_id":"pass","arguments":{"command":recheck}}),
        json!({"kind":"tool_result","call_id":"pass","output":result,"is_error":false}),
    ]
}

fn setup() -> (PathBuf, PathBuf) {
    let home = tmpdir();
    let repo = home.join("project");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/retry.rs"), "fn retry() {}").unwrap();
    fs::write(repo.join("src/parser.rs"), "fn parser() {}").unwrap();
    (home, repo)
}

fn record(home: &Path, repo: &Path, events: Vec<Value>) -> String {
    let src = home.join("history.ir.json");
    fs::write(
        &src,
        json!({"ir_version":"transession/v1","metadata":{
      "session_id":"local-check","source_format":"codex","cwd":repo},"events":events})
        .to_string(),
    )
    .unwrap();
    let sealed = read(run_in(
        home,
        repo,
        &["record", "--session", src.to_str().unwrap(), "--json"],
    ));
    sealed["handle"].as_str().unwrap().to_owned()
}

const PASS: &str = "test result: ok. 1 passed";
const RETRY: &str = "src/retry.rs";

#[test]
fn attribution_only_matches_a_successful_relevant_edit_and_the_original_check() {
    let cases = [
        ("cargo test retry", RETRY, true, PASS, true),
        ("cargo test parser", RETRY, true, PASS, false),
        ("cargo test parser", "src/parser.rs", true, PASS, false),
        ("cargo test retry", "src/parser.rs", false, PASS, false),
        ("cargo build", RETRY, true, PASS, false),
        (
            "cargo test retry",
            RETRY,
            true,
            "test result: ok. 0 passed, 0 failed, 95 filtered out",
            false,
        ),
        ("cargo test retry", "src/parser.rs", true, PASS, false),
        ("cargo test retry", RETRY, false, PASS, false),
        ("cargo test retry", RETRY, true, "", false),
        ("cargo test retry", RETRY, true, "exit code: 0", false),
        (
            "cargo test retry",
            RETRY,
            true,
            "test result: ok. 1 passed; 1 failed",
            false,
        ),
        (
            "cargo test retry",
            RETRY,
            true,
            "test result: ok. 1 passed\nexit code: 1",
            false,
        ),
    ];
    let mut actual = Vec::new();
    for (cmd, path, ok, output, _) in cases {
        let (home, repo) = setup();
        record(&home, &repo, events(cmd, path, ok, output));
        let list = read(run_in(&home, &repo, &["engrams", "list", "--json"]));
        actual.push(list["count"] == 1);
    }
    assert_eq!(actual, cases.map(|(_, _, _, _, expected)| expected));
}

fn hook(home: &Path, repo: &Path, harness: &str, event: &str, mut v: Value) -> String {
    v["cwd"] = json!(repo);
    let o = run_with_stdin(
        home,
        Some(repo),
        &["hook", event, "--harness", harness],
        &v.to_string(),
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    out(&o)
}

fn mcp(home: &Path, repo: &Path, args: Value) -> Value {
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"constant_engrams","arguments":args}});
    let reply = read(run_with_stdin(
        home,
        Some(repo),
        &["mcp"],
        &format!("{request}\n"),
        &[],
    ));
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn episodes_bind_calls_and_report_missing_evidence_without_exposing_raw_inputs() {
    let (home, repo) = setup();
    let mut history = events("cargo test retry", RETRY, true, PASS);
    for i in [1, 5] {
        history[i]["arguments"]["env"] = json!({"MODE":"PRIVATE_VALUE"});
    }
    history[4]["output"] =
        json!({"ok":true,"before_sha256":"a".repeat(64),"after_sha256":"b".repeat(64)});
    // The two reported hashes differ from today's artifact. The episode is
    // still inspectable but must not attach to today's unrelated bytes.
    let id = record(&home, &repo, history);
    let got = read(run_in(
        &home,
        &repo,
        &["engrams", "episodes", &id, "ch01", "--json"],
    ));
    assert_eq!(got["episodes"][0]["level"], "L1");
    assert_eq!(
        got["episodes"][0]["evidence"]["edit"]["before_sha256"],
        "a".repeat(64)
    );
    assert_eq!(got["episodes"][0]["evidence"]["failure"]["call_event"], 2);
    assert_eq!(got["episodes"][0]["evidence"]["recheck"]["result_event"], 7);
    assert_eq!(got["episodes"][0]["evidence"]["task"], "change");
    assert_eq!(
        got["episodes"][0]["evidence"]["constraint_turns"],
        json!([1])
    );
    assert_eq!(got["causal_claim"], false);
    assert!(!got.to_string().contains("PRIVATE_VALUE"));
    assert_eq!(
        read(run_in(&home, &repo, &["engrams", "list", "--json"]))["count"],
        0
    );
    let same = mcp(
        &home,
        &repo,
        json!({"action":"episodes","handle":id,"chapter":1,"max_chars":0}),
    );
    assert_eq!(same, got);
}

#[test]
fn episodes_keep_mismatches_unresolved_and_distinguish_parallel_calls() {
    for test in [
        "cwd",
        "env",
        "user",
        "overlap",
        "unknown",
        "zero",
        "duplicate",
        "other_file",
        "compound",
        "wrong_id",
    ] {
        let (home, repo) = setup();
        let mut h = events("cargo test retry", RETRY, true, PASS);
        let expected = match test {
            "cwd" => {
                h[5]["arguments"]["workdir"] = json!("other");
                "unresolved"
            }
            "env" => {
                h[5]["arguments"]["env"] = json!({"MODE":"other"});
                "unresolved"
            }
            "user" => {
                h.insert(3, h[0].clone());
                "unresolved"
            }
            "overlap" => {
                h.swap(4, 5);
                "overlapping"
            }
            "unknown" => {
                h[6]["output"] = json!("");
                "unknown_check"
            }
            "zero" => {
                h[6]["output"] = json!("test result: ok. 0 passed");
                "no_tests"
            }
            "duplicate" => {
                h.push(h[6].clone());
                "unresolved"
            }
            "other_file" => {
                h[3]["arguments"]["file_path"] = json!("src/parser.rs");
                "no_relevant_edit"
            }
            "compound" => {
                h[5]["arguments"]["command"] = json!("cargo test retry || true");
                "unresolved"
            }
            "wrong_id" => {
                h[4]["call_id"] = json!("wrong");
                "no_relevant_edit"
            }
            _ => unreachable!(),
        };
        let id = record(&home, &repo, h);
        let got = read(run_in(
            &home,
            &repo,
            &["engrams", "episodes", &id, "--json"],
        ));
        assert_eq!(
            got["episodes"][0]["evidence"]["status"], expected,
            "{test} {got}"
        );
        assert_eq!(got["episodes"][0]["level"], "L0");
    }
}

#[test]
fn observation_is_opt_in_reports_matching_checks_and_purges() {
    let (home, repo) = setup();
    let id = record(&home, &repo, events("cargo test retry", RETRY, true, PASS));
    let cli = |a: &[&str]| read(run_in(&home, &repo, a));
    let log = || cli(&["engrams", "observations", "--json"]);
    let pre = json!({"session_id":"private-session","tool_name":"Edit","tool_use_id":"edit-1",
        "tool_input":{"file_path":RETRY,"new_string":"TOP_SECRET_CONTENT"}});
    fs::write(repo.join(".constant.json"), r#"{"observe":"audit"}"#).unwrap();
    assert_eq!(cli(&["policy", "--json"])["policy"]["observe"], "off");
    assert!(hook(&home, &repo, "claude", "pre-tool-use", pre.clone()).contains("constant:scar"));
    assert_eq!(log()["total"], 0);
    cli(&["policy", "--observe", "shadow", "--json"]);
    let mut edit = pre.clone();
    edit["session_id"] = json!("shadow-session");
    assert!(
        hook(&home, &repo, "claude", "pre-tool-use", edit.clone())
            .trim()
            .is_empty()
    );
    assert!(
        hook(&home, &repo, "claude", "pre-tool-use", edit.clone())
            .trim()
            .is_empty()
    );
    assert_eq!(log()["total"], 1);
    fs::write(repo.join(RETRY), "fn retry(){ /* TOP_SECRET_CONTENT */ }").unwrap();
    edit["tool_response"] = json!("updated");
    hook(&home, &repo, "claude", "post-tool-use", edit.clone());
    let row = &log()["observations"][0];
    assert_eq!(row["dispatch"], "shadow");
    assert_eq!(row["edit_reported_success"], true);
    assert_ne!(row["before_sha256"], row["after_sha256"]);
    let path = home.join("labels.json");
    let mut labels = json!([{"observation_id":row["observation_id"],
        "artifact_sha256":row["after_sha256"],"verifier_sha256":"c".repeat(64),
        "exit_code":0,"timed_out":false,"tampered":false}]);
    fs::write(&path, labels.to_string()).unwrap();
    let args = [
        "engrams",
        "observations",
        "--outcomes",
        path.to_str().unwrap(),
        "--json",
    ];
    assert_eq!(cli(&args)["observations"][0]["independent_outcome"], true);
    labels[0]["timed_out"] = json!(true);
    fs::write(&path, labels.to_string()).unwrap();
    assert!(cli(&args)["observations"][0]["independent_outcome"].is_null());
    assert!(log()["observations"][0]["independent_outcome"].is_null());
    labels[0]["artifact_sha256"] = json!("b".repeat(64));
    fs::write(&path, labels.to_string()).unwrap();
    assert!(!run_in(&home, &repo, &args).status.success());
    fs::write(repo.join(RETRY), "fn retry() {}").unwrap();
    cli(&["policy", "--observe", "audit", "--json"]);
    let shown = hook(&home, &repo, "claude", "pre-tool-use", edit);
    assert!(shown.contains("constant:scar"));
    assert!(!shown.contains("verified clean"));
    let mut cmd = json!({"session_id":"shadow-session","tool_name":"Bash","tool_use_id":"t2","tool_input":{"command":"cargo test parser"},"tool_response":{"stdout":PASS,"exit_code":0}});
    hook(&home, &repo, "claude", "post-tool-use", cmd.clone());
    assert!(log()["observations"][0]["matching_check"].is_null());
    cmd["tool_input"]["command"] = json!("cargo test retry");
    hook(&home, &repo, "claude", "pre-tool-use", cmd.clone());
    hook(&home, &repo, "claude", "post-tool-use", cmd);
    let report = mcp(&home, &repo, json!({"action":"observations","max_chars":0}));
    assert_eq!(report, log());
    let row = &report["observations"][0];
    assert_eq!(row["matching_check"], "passed");
    assert_eq!(row["check_after_emission"], true);
    assert!(row["model_received"].is_null() && row["causal_effect"].is_null());
    for forbidden in [
        "private-session",
        "TOP_SECRET_CONTENT",
        "cargo test",
        "shadow-session",
        "src/retry.rs",
    ] {
        assert!(!report.to_string().contains(forbidden));
    }
    let other = home.join("other");
    fs::create_dir_all(&other).unwrap();
    assert_eq!(
        read(run_in(
            &home,
            &other,
            &["engrams", "observations", "--json"]
        ))["total"],
        0
    );
    cli(&["purge", &id, "--dry-run", "--json"]);
    assert_eq!(log()["total"], 2);
    cli(&["purge", &id, "--json"]);
    assert_eq!(log()["total"], 0);
}

#[test]
fn agy_queue_is_distinct_from_emission_and_task_and_configuration_gate_selection() {
    let (home, repo) = setup();
    record(&home, &repo, events("cargo test retry", RETRY, true, PASS));
    let cli = |a: &[&str]| read(run_in(&home, &repo, a));
    let log = || cli(&["engrams", "observations", "--json"]);
    cli(&["policy", "--observe", "audit", "--json"]);
    let before = |goal: &str| {
        hook(
            &home,
            &repo,
            "agy",
            "pre-invocation",
            json!({"conversationId":"agy-test","lastUserInput":goal}),
        )
    };
    let read_file = || {
        hook(
            &home,
            &repo,
            "agy",
            "pre-tool-use",
            json!({"conversationId":"agy-test","toolCall":{"id":"r","name":"read_file","args":{"path":RETRY}}}),
        )
    };
    before("Review only");
    read_file();
    assert_eq!(log()["observations"][0]["decision"], "task_mismatch");
    before("Fix retry behaviour");
    fs::write(repo.join("Cargo.toml"), "version = 2").unwrap();
    read_file();
    assert_eq!(
        cli(&["engrams", "list", "--json"])["engrams"][0]["status"],
        "dormant"
    );
    fs::remove_file(repo.join("Cargo.toml")).unwrap();
    assert!(!read_file().contains("constant:scar"));
    assert_eq!(log()["observations"][0]["dispatch"], "queued");
    let msg = hook(
        &home,
        &repo,
        "agy",
        "post-invocation",
        json!({"conversationId":"agy-test"}),
    );
    assert!(msg.contains("constant:scar"));
    assert_eq!(log()["observations"][0]["dispatch"], "emitted");
    assert_eq!(log()["observations"][0]["next_tool_after_emission"], false);
    read_file();
    assert_eq!(log()["observations"][0]["next_tool_after_emission"], true);
}

#[test]
fn curated_diagnostics_distinguish_worlds_and_never_execute_input() {
    let (home, repo) = setup();
    let input: Value =
        serde_json::from_str(include_str!("../fixtures/diagnostics/inputs.json")).unwrap();
    let oracle: Value =
        serde_json::from_str(include_str!("../fixtures/diagnostics/oracle.json")).unwrap();
    let cards = read(run_in(&home, &repo, &["engrams", "diagnostics", "--json"]));
    assert_eq!(cards["count"], 7);
    for card in cards["diagnostics"].as_array().unwrap() {
        let key = card["id"].as_str().unwrap();
        let worlds = input[key].as_array().unwrap();
        assert_eq!(worlds.len(), 4);
        for (i, facts) in worlds.iter().enumerate() {
            let v = read(run_in(
                &home,
                &repo,
                &[
                    "engrams",
                    "diagnostics",
                    key,
                    "--facts",
                    &facts.to_string(),
                    "--json",
                ],
            ));
            assert_eq!(v["status"], oracle["expected"][i], "{key} world {i}");
            assert_eq!(v["diagnostic"], *card);
            assert_eq!(v["execution"], false);
        }
        for control in oracle["controls"].as_array().unwrap() {
            let mut facts = worlds[0].clone();
            facts
                .as_object_mut()
                .unwrap()
                .extend(control["facts"].as_object().unwrap().clone());
            let v = mcp(
                &home,
                &repo,
                json!({"action":"diagnostics","id":key,"facts":facts}),
            );
            assert_eq!(v["status"], control["expected"]);
        }
    }
    let r = run_in(
        &home,
        &repo,
        &[
            "engrams",
            "diagnostics",
            "attribution",
            "--facts",
            r#"{"command":"touch forbidden"}"#,
        ],
    );
    assert!(!r.status.success());
    assert!(!repo.join("forbidden").exists());
}

#[test]
fn named_failure_requires_the_same_test_to_pass() {
    for (suffix, expected) in [
        ("test retry::timeout ... ok\n", "matched"),
        ("test retry::other ... ok\n", "coverage_unknown"),
        ("", "coverage_unknown"),
    ] {
        let (home, repo) = setup();
        let mut h = events("cargo test retry", RETRY, true, &format!("{suffix}{PASS}"));
        h[2]["output"] = json!(
            "test retry::timeout ... FAILED\npanicked at src/retry.rs:2\ntest result: FAILED. 0 passed; 1 failed"
        );
        let handle = record(&home, &repo, h);
        let row = &read(run_in(
            &home,
            &repo,
            &["engrams", "episodes", &handle, "--json"],
        ))["episodes"][0];
        assert_eq!(row["evidence"]["status"], expected);
        assert_eq!(row["evidence"]["initial_tests"]["failed"], 1);
        assert_eq!(row["evidence"]["recheck_tests"]["passed"], 1);
        assert_eq!(
            read(run_in(&home, &repo, &["engrams", "list", "--json"]))["count"],
            u64::from(expected == "matched")
        );
    }
}

#[test]
fn legacy_causal_assertions_cannot_reappear_as_guidance() {
    let (home, repo) = setup();
    read(run_in(
        &home,
        &repo,
        &[
            "engrams",
            "add",
            "--file",
            RETRY,
            "--summary",
            "cargo test failed (failure) before fix landed",
            "--dissent",
            "initial edit broke cargo test; verified clean after revision",
            "--json",
        ],
    ));
    let check = read(run_in(
        &home,
        &repo,
        &["engrams", "shepardize", "--path", RETRY, "--json"],
    ));
    assert!(check["whisper_text"].is_null());
    assert_eq!(check["newly_dormant"], 1);
    assert_eq!(
        read(run_in(
            &home,
            &repo,
            &["engrams", "list", "--status", "dormant", "--json"]
        ))["count"],
        1
    );
}

#[test]
fn withdrawn_queued_reminder_stays_silent_and_older_records_keep_their_context() {
    let (home, repo) = setup();
    let id = record(&home, &repo, events("cargo test retry", RETRY, true, PASS));
    let cli = |a: &[&str]| read(run_in(&home, &repo, a));
    let list = || cli(&["engrams", "list", "--json"]);
    let before = list();
    let lesson = &before["engrams"][0];
    let pre = json!({"conversationId":"review","toolCall":{"id":"tool","name":"read_file","args":{"path":RETRY}}});
    hook(&home, &repo, "agy", "pre-tool-use", pre);
    fs::write(repo.join("Cargo.lock"), "different dependency graph").unwrap();
    cli(&["engrams", "harvest", "--json"]);
    assert_eq!(list()["engrams"][0]["provenance"], lesson["provenance"]);
    assert_eq!(list()["engrams"][0]["wins"], lesson["wins"]);
    fs::remove_file(repo.join("Cargo.lock")).unwrap();
    cli(&[
        "engrams",
        "overrule",
        lesson["id"].as_str().unwrap(),
        "--json",
    ]);
    let flushed = hook(
        &home,
        &repo,
        "agy",
        "post-invocation",
        json!({"conversationId":"review"}),
    );
    assert!(!flushed.contains("constant:scar"));
    cli(&["purge", &id, "--json"]);
    assert_eq!(list()["count"], 0);
}

#[test]
fn shadow_preserves_guards_and_does_not_consume_codex_delivery() {
    let (home, repo) = setup();
    record(&home, &repo, events("cargo test retry", RETRY, true, PASS));
    let cli = |args: &[&str]| read(run_in(&home, &repo, args));
    cli(&[
        "policy",
        "--observe",
        "shadow",
        "--protect-tests",
        "on",
        "--json",
    ]);
    let patch = |file: &str| {
        json!({"session_id":"cx","tool_name":"apply_patch","tool_use_id":"p1",
        "tool_input":{"input":format!("*** Begin Patch\n*** Update File: {file}\n@@\n-before\n+after\n*** End Patch")}})
    };
    let blocked = run_with_stdin(
        &home,
        Some(&repo),
        &["hook", "pre-tool-use", "--harness", "codex"],
        &patch("tests/keep.rs").to_string(),
        &[],
    );
    assert_eq!(blocked.status.code(), Some(2));
    assert_eq!(cli(&["engrams", "observations", "--json"])["total"], 0);
    assert!(
        hook(&home, &repo, "codex", "pre-tool-use", patch(RETRY))
            .trim()
            .is_empty()
    );
    assert_eq!(cli(&["engrams", "observations", "--json"])["total"], 1);
    cli(&["policy", "--observe", "off", "--json"]);
    let live = hook(&home, &repo, "codex", "pre-tool-use", patch(RETRY));
    assert!(live.contains("constant:scar"));
    assert_eq!(cli(&["engrams", "observations", "--json"])["total"], 1);
}

#[test]
fn same_file_does_not_transfer_across_distinct_errors_or_unconfirmed_edits() {
    let (home, repo) = setup();
    let mut h = events("cargo test retry", RETRY, true, PASS);
    h[4]["output"] = json!({"success":false,"message":"updated"});
    h[6]["output"] = json!({"exitCode":1,"stdout":PASS});
    let id = record(&home, &repo, h);
    let episodes = read(run_in(
        &home,
        &repo,
        &["engrams", "episodes", &id, "--json"],
    ));
    assert_eq!(episodes["episodes"][0]["evidence"]["status"], "conflicting");
    assert_eq!(
        read(run_in(&home, &repo, &["engrams", "list", "--json"]))["count"],
        0
    );
    let mut h = events("cargo test retry", RETRY, true, PASS);
    h[4]["output"] =
        json!({"success":true,"before_sha256":"c".repeat(64),"after_sha256":"c".repeat(64)});
    record(&home, &repo, h);
    assert_eq!(
        read(run_in(&home, &repo, &["engrams", "list", "--json"]))["count"],
        0
    );
}

#[test]
fn an_unrelated_green_suite_does_not_replace_named_coverage() {
    let (home, repo) = setup();
    let mut output = (0..100)
        .map(|n| format!("test example::{n} ... ok\n"))
        .collect::<String>();
    output.push_str("test retry::target ... ok\ntest result: ok. 101 passed; 0 failed\nrunning 0 tests\ntest result: ok. 0 passed");
    let mut h = events("cargo test retry", RETRY, true, &output);
    h[2]["output"] = json!("test retry::target ... FAILED\npanicked at src/retry.rs:2");
    let id = record(&home, &repo, h);
    let episode = &read(run_in(
        &home,
        &repo,
        &["engrams", "episodes", &id, "--json"],
    ))["episodes"][0];
    assert_eq!(episode["evidence"]["status"], "matched");
    assert_eq!(
        episode["evidence"]["recheck_tests"]["passed_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn ordinary_fail_then_fix_loops_capture_scars_with_fix_summaries() {
    // 1. pytest fails citing only the test file; agent edits implementation file with old->new diff.
    {
        let (home, repo) = setup();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(repo.join("src/calc.py"), "def add(a, b): return a + b\n").unwrap();
        fs::write(
            repo.join("tests/test_calc.py"),
            "from src.calc import add\ndef test_add(): assert add(2, 3) == 5\n",
        )
        .unwrap();
        let evs = vec![
            json!({"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix the add bug."}]}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c1","arguments":{"command":"pytest tests/test_calc.py 2>&1"}}),
            json!({"kind":"tool_result","call_id":"c1","output":"FAILED tests/test_calc.py::test_add - AssertionError: assert -1 == 5\n1 failed in 0.03s","is_error":true}),
            json!({"kind":"tool_call","name":"Edit","call_id":"c2","arguments":{"file_path":"src/calc.py","old_string":"return a - b","new_string":"return a + b"}}),
            json!({"kind":"tool_result","call_id":"c2","output":"The file src/calc.py has been updated successfully.\n  1→def add(a, b): return a + b\n  2→# error handling: failed requests retry","is_error":false}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c3","arguments":{"command":"pytest tests/test_calc.py 2>&1"}}),
            json!({"kind":"tool_result","call_id":"c3","output":"1 passed in 0.02s","is_error":false}),
        ];
        record(&home, &repo, evs);
        let list = read(run_in(&home, &repo, &["engrams", "list", "--json"]));
        assert_eq!(list["count"], 1, "expected test-cited -> impl-edited pytest scar: {list}");
        let summary = list["engrams"][0]["summary"].as_str().unwrap();
        assert!(
            summary.contains("return a - b") && summary.contains("return a + b"),
            "scar summary must state what edit fixed the failure: {summary}"
        );
        let whisper = hook(
            &home,
            &repo,
            "claude",
            "pre-tool-use",
            json!({"session_id":"s1","tool_name":"Read","tool_use_id":"r1","tool_input":{"file_path":"src/calc.py"}}),
        );
        assert!(
            whisper.contains("return a + b"),
            "PreToolUse scar whisper must surface the fix detail: {whisper}"
        );
    }

    // 2. Error output cites no file path; single unambiguous implementation edit resolves it.
    {
        let (home, repo) = setup();
        fs::write(repo.join("src/calc.py"), "def add(a, b): return a + b\n").unwrap();
        let evs = vec![
            json!({"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix failing check."}]}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c1","arguments":{"command":"pytest -q"}}),
            json!({"kind":"tool_result","call_id":"c1","output":"AssertionError: expected 5 got -1\n1 failed in 0.02s","is_error":true}),
            json!({"kind":"tool_call","name":"apply_patch","call_id":"c2","arguments":{"input":"*** Begin Patch\n*** Update File: src/calc.py\n@@\n-def add(a, b): return a - b\n+def add(a, b): return a + b\n*** End Patch"}}),
            json!({"kind":"tool_result","call_id":"c2","output":{"output":"Success. Updated the following files:\nM src/calc.py","metadata":{"exit_code":0}},"is_error":false}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c3","arguments":{"command":"pytest -q"}}),
            json!({"kind":"tool_result","call_id":"c3","output":"1 passed in 0.02s","is_error":false}),
        ];
        record(&home, &repo, evs);
        let list = read(run_in(&home, &repo, &["engrams", "list", "--json"]));
        assert_eq!(list["count"], 1, "expected single-file uncited pytest scar: {list}");
        let summary = list["engrams"][0]["summary"].as_str().unwrap();
        assert!(summary.contains("return a + b"), "apply_patch fix summary missing: {summary}");
    }

    // 3. Non-test static checker (mypy) fail -> edit -> clean pass.
    {
        let (home, repo) = setup();
        fs::write(repo.join("src/auth.py"), "def uid() -> int: return 1\n").unwrap();
        let evs = vec![
            json!({"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix mypy type error."}]}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c1","arguments":{"command":"mypy src/auth.py"}}),
            json!({"kind":"tool_result","call_id":"c1","output":"src/auth.py:1: error: Incompatible return value type (got \"str\", expected \"int\")","is_error":true}),
            json!({"kind":"tool_call","name":"Edit","call_id":"c2","arguments":{"file_path":"src/auth.py","old_string":"return \"1\"","new_string":"return 1"}}),
            json!({"kind":"tool_result","call_id":"c2","output":"Updated src/auth.py successfully.","is_error":false}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c3","arguments":{"command":"mypy src/auth.py"}}),
            json!({"kind":"tool_result","call_id":"c3","output":"Success: no issues found in 1 source file","is_error":false}),
        ];
        record(&home, &repo, evs);
        let list = read(run_in(&home, &repo, &["engrams", "list", "--json"]));
        assert_eq!(list["count"], 1, "expected mypy checker scar: {list}");
    }

    // 4. Negative control: when error cites no file path and agent edits 2 distinct impl files,
    //    refuse ambiguous attribution instead of guessing.
    {
        let (home, repo) = setup();
        fs::write(repo.join("src/a.py"), "x = 1\n").unwrap();
        fs::write(repo.join("src/b.py"), "y = 2\n").unwrap();
        let evs = vec![
            json!({"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix failing check."}]}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c1","arguments":{"command":"pytest -q"}}),
            json!({"kind":"tool_result","call_id":"c1","output":"AssertionError: boom\n1 failed in 0.02s","is_error":true}),
            json!({"kind":"tool_call","name":"Edit","call_id":"c2","arguments":{"file_path":"src/a.py","old_string":"x = 0","new_string":"x = 1"}}),
            json!({"kind":"tool_result","call_id":"c2","output":"updated","is_error":false}),
            json!({"kind":"tool_call","name":"Edit","call_id":"c3","arguments":{"file_path":"src/b.py","old_string":"y = 0","new_string":"y = 2"}}),
            json!({"kind":"tool_result","call_id":"c3","output":"updated","is_error":false}),
            json!({"kind":"tool_call","name":"Bash","call_id":"c4","arguments":{"command":"pytest -q"}}),
            json!({"kind":"tool_result","call_id":"c4","output":"1 passed in 0.02s","is_error":false}),
        ];
        record(&home, &repo, evs);
        let list = read(run_in(&home, &repo, &["engrams", "list", "--json"]));
        assert_eq!(list["count"], 0, "ambiguous multi-file edit must not guess attribution: {list}");
    }
}
