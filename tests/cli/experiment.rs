use super::*;
use serde_json::{Value, json};
use std::fs;

fn read_json(output: Output) -> Value {
    assert!(output.status.success(), "{}", err(&output));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn freshness_is_explicit_and_reads_never_reseal() {
    let dir = tmpdir();
    let path = ir_fixture(&dir);
    let record = || {
        read_json(run(
            &dir,
            &["record", "--session", path.to_str().unwrap(), "--json"],
        ))
    };
    let original = record();
    let handle = original["handle"].as_str().unwrap();
    let recall = || read_json(run(&dir, &["recall", handle, "--json"]));
    let sealed = fs::read(dir.join(".constant/trail.jsonl")).unwrap();
    assert_eq!(recall()["freshness"]["status"], "current");
    // A same-length edit must be visible even within one mtime tick.
    let replacement = fs::read_to_string(&path).unwrap().replace("hello", "later");
    fs::write(&path, replacement).unwrap();
    let changed = recall();
    assert_eq!(changed["freshness"]["status"], "changed");
    assert!(!changed.to_string().contains("later from"));
    assert_eq!(
        read_json(run(&dir, &["search", handle, "later", "--json"]))["freshness"]["status"],
        "changed"
    );
    for name in ["constant_search", "constant_recall"] {
        let input = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":name,"arguments":{"handle":handle,"query":"later"}
        }});
        let reply = read_json(run_with_stdin(
            &dir,
            None,
            &["mcp"],
            &format!("{input}\n"),
            &[],
        ));
        let body: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["freshness"]["status"], "changed");
    }
    assert_eq!(sealed, fs::read(dir.join(".constant/trail.jsonl")).unwrap());
    record();
    assert_eq!(recall()["freshness"]["status"], "current");
    assert!(recall().to_string().contains("later from"));
    fs::remove_file(path).unwrap();
    assert_eq!(recall()["freshness"]["status"], "unknown");
    let historical = read_json(run(&dir, &["recall", handle, "ch01", "--json"]));
    assert_eq!(historical["freshness"]["status"], "pinned");
    assert!(historical.to_string().contains("hello from"));
}

fn git(repo: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@local")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@local")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", err(&o));
    out(&o).trim().to_owned()
}

#[test]
fn burger_experiment_is_matched_blind_bounded_and_offline() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("caller"), "2").unwrap();
    fs::write(
        repo.join("LESSONS.md"),
        include_str!("../fixtures/burger/LESSONS.md"),
    )
    .unwrap();
    fs::write(
        repo.join("transport.py"),
        include_str!("../fixtures/burger/transport.py"),
    )
    .unwrap();
    fs::write(
        dir.join("verify.py"),
        include_str!("../fixtures/burger/verify.py"),
    )
    .unwrap();
    write_executable(
        &dir.join(".constant/adapters/constant-adapter-burger"),
        include_str!("../fixtures/burger/adapter.py"),
    );
    write_executable(
        &dir.join(".constant/adapters/constant-adapter-inspector"),
        include_str!("../fixtures/burger/adapter.py"),
    );
    let corpus = dir.join("corpus");
    fs::create_dir(&corpus).unwrap();
    git(&repo, &["init", "-q"]);
    for (name, owner) in [
        ("a", "transport"),
        ("b", "caller"),
        ("c", "transport"),
        ("d", "unknown"),
    ] {
        fs::write(repo.join("tests/owner"), owner).unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", name]);
        let commit = git(&repo, &["rev-parse", "HEAD"]);
        let snap = json!({
            "ir_version":"transession/v1",
            "metadata":{"session_id":name,"source_format":"claude","cwd":repo,
                "title":"AFTER_CUTOFF","extra":{"hint":"AFTER_CUTOFF","constant":{
                    "schema":"constant/v2","receipt":{},"subconscious":{"runtime":"claude","git_commit":commit}
                }}},
            "events":[
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Meet the retry budget of two attempts."}]},
                {"kind":"tool_call","call_id":"x","name":"read_file","arguments":{"file":"AFTER_CUTOFF"}},
                {"kind":"tool_result","call_id":"x","output":"AFTER_CUTOFF","is_error":false},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"AFTER_CUTOFF"}]}
            ]
        });
        fs::write(corpus.join(format!("{name}.json")), snap.to_string()).unwrap();
    }
    let check = format!("python3 -B '{}'", dir.join("verify.py").display());
    let dream = |cap: &str| {
        read_json(run_in(
            &dir,
            &repo,
            &[
                "dream",
                "--corpus",
                corpus.to_str().unwrap(),
                "--audit-rules",
                "LESSONS.md",
                "--targets",
                "burger,inspector",
                "--verify-cmd",
                &check,
                "--protect-tests",
                "--pin-commit",
                "--trials",
                "2",
                "--max-runs",
                cap,
                "--json",
            ],
        ))
    };
    let insufficient = dream("47");
    assert_eq!(insufficient["estimated_runs"], 48);
    assert_eq!(insufficient["runs_executed"], 0);
    assert_eq!(insufficient["rule_summary"]["inconclusive"], 2);
    assert!(!dir.join("dispatches").exists());
    let result = dream("48");
    assert_eq!(result["runs_executed"], 48);
    assert_eq!(
        fs::read_to_string(dir.join("dispatches"))
            .unwrap()
            .lines()
            .count(),
        48
    );
    let conclusion = &result["outcomes"][0];
    let diagnostic = &result["outcomes"][1];
    assert_eq!(diagnostic["baseline"]["passed"], 10);
    assert_eq!(conclusion["treatment"]["passed"], 8);
    assert_eq!(diagnostic["treatment"]["passed"], 16);
    assert_eq!(diagnostic["statistics"]["matched"], 16);
    assert_eq!(diagnostic["statistics"]["discordant_repeats"], 0);
    assert_eq!(diagnostic["statistics"]["improved_cases"], 3);
    // The same conclusion helps one recipient and harms the other.
    // Pooling would conceal that interaction.
    assert_eq!(conclusion["per_target"]["burger"]["pass_delta_pp"], 25.0);
    assert_eq!(
        conclusion["per_target"]["inspector"]["pass_delta_pp"],
        -50.0
    );
    assert_eq!(conclusion["verdict"], "INCONCLUSIVE");
    assert_eq!(diagnostic["per_target"]["burger"]["pass_delta_pp"], 75.0);
    assert_eq!(diagnostic["per_target"]["inspector"]["pass_delta_pp"], 0.0);
    assert_eq!(diagnostic["durable_update"], false);
    println!(
        "Offline only. 48 scripted executions. Conclusion {0}, diagnostic {1}",
        conclusion["per_target"], diagnostic["per_target"]
    );
    assert_eq!(result["blocks"].as_array().unwrap().len(), 8);
    for (i, row) in conclusion["pairs"].as_array().unwrap().iter().enumerate() {
        assert_eq!(row["control"], diagnostic["pairs"][i]["control"]);
        assert_eq!(
            row["case_sha256"],
            result["blocks"][i / 2]["case"]["case_sha256"]
        );
        assert_eq!(
            row["treatment"]["status"],
            if i / 4 == 0 || i / 4 == 2 {
                "passed"
            } else {
                "failed"
            }
        );
    }
    assert_eq!(git(&repo, &["status", "--porcelain"]), "");
    assert_eq!(
        git(&repo, &["worktree", "list", "--porcelain"])
            .matches("worktree ")
            .count(),
        1
    );
    assert!(!dir.join(".constant/trail.jsonl").exists());
    assert!(!dir.join(".constant/snapshots").exists());
}

#[test]
fn temporary_branch_change_recovers_but_shared_chip_cannot_override_withdrawal() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("retry.rs"), "fn retry() {}").unwrap();
    v15_init_git(&repo);
    let initial = git(&repo, &["rev-parse", "HEAD"]);
    let cli = |args: &[&str]| read_json(run_in(&dir, &repo, args));
    let added = cli(&[
        "engrams",
        "add",
        "--file",
        "retry.rs",
        "--summary",
        "Check retry ownership",
        "--json",
    ]);
    let id = added["engram"]["id"].as_str().unwrap();
    cli(&["chip", "sync", "--json"]);
    let check = || cli(&["engrams", "shepardize", "--json"]);
    let touch = || cli(&["engrams", "shepardize", "--path", "retry.rs", "--json"]);
    assert_eq!(touch()["active_hits"].as_array().unwrap().len(), 1);
    git(&repo, &["checkout", "-q", "-b", "other"]);
    git(&repo, &["rm", "-q", "retry.rs"]);
    git(&repo, &["commit", "-q", "-m", "remove retry module"]);
    assert_eq!(check()["dormant"], 1);
    assert!(touch()["whisper_text"].is_null());
    git(&repo, &["checkout", "-q", "--detach", &initial]);
    assert_eq!(check()["reactivated"], 1);
    assert!(touch()["whisper_text"].is_string());
    cli(&["engrams", "overrule", id, "--json"]);
    assert_eq!(check()["overruled"], 1);
    assert!(touch()["whisper_text"].is_null());
}

#[test]
fn replay_preflights_the_whole_matrix_and_marks_missing_checks() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("CLAUDE.md"), "test rule").unwrap();
    fs::write(repo.join("state"), "base").unwrap();
    v15_init_git(&repo);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("state"), "dirty").unwrap();
    let src = ir_fixture(&dir);
    let mut ir: Value = serde_json::from_slice(&fs::read(&src).unwrap()).unwrap();
    ir["metadata"]["cwd"] = json!(repo);
    ir["events"][1]["blocks"][0]["text"] = json!("FUTURE_ANSWER");
    fs::write(&src, ir.to_string()).unwrap();
    write_executable(
        &dir.join(".constant/adapters/constant-adapter-study"),
        r#"#!/usr/bin/env python3
import sys,json
from pathlib import Path
if sys.argv[1]=="manifest":
    print(json.dumps({"name":"study","version":"1","capabilities":{"ask_direct":True}}))
else:
    text=sys.stdin.read()
    assert "FUTURE_ANSWER" not in text
    with (Path.home() / "calls").open("a") as log:
        log.write(Path("state").read_text()+"\n")
    print(json.dumps({"answer":"ok"}))
"#,
    );
    let invoke = |extra: &[&str]| {
        let mut args = vec![
            "replay",
            "--targets",
            "study",
            "--corpus",
            src.to_str().unwrap(),
            "--ablate-file",
            "CLAUDE.md",
            "--trials",
            "2",
            "--question",
            "Read state",
            "--protect-tests",
            "--json",
        ];
        args.extend_from_slice(extra);
        run_in(&dir, &repo, &args)
    };
    let preview = read_json(invoke(&["--max-runs", "3", "--dry-run"]));
    assert_eq!(preview["estimated_runs"], 4);
    assert_eq!(preview["within_budget"], false);
    assert!(!invoke(&["--max-runs", "3"]).status.success());
    let missing = invoke(&["--pin-commit"]);
    assert!(!missing.status.success());
    assert!(
        err(&missing).contains("recorded commit"),
        "{}",
        err(&missing)
    );
    assert!(!dir.join("calls").exists());
    let result = read_json(invoke(&[]));
    assert_eq!(
        result["ablation_summary"]["study"]["verdict"],
        "INCONCLUSIVE"
    );
    assert_eq!(
        result["ablation_summary"]["study"]["statistics"]["invalid"],
        2
    );
    assert_eq!(
        result["cases"][0]["experiment"]["workspace"],
        "live_tracked"
    );
    assert_eq!(
        fs::read_to_string(dir.join("calls")).unwrap(),
        "dirty\n".repeat(4)
    );
    let pinned = read_json(invoke(&[
        "--decision-commit",
        &base,
        "--verify-cmd",
        "test $(cat state) = base",
    ]));
    assert_eq!(
        pinned["ablation_summary"]["study"]["statistics"]["matched"],
        2
    );
    assert_eq!(
        pinned["cases"][0]["experiment"]["workspace"],
        "declared_decision_commit"
    );
    assert_eq!(fs::read_to_string(repo.join("state")).unwrap(), "dirty");
    assert!(repo.join("CLAUDE.md").exists());
}

#[test]
fn failed_or_unverified_dream_never_promotes_or_retires() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("app"), "original").unwrap();
    v15_init_git(&repo);
    let src = ir_fixture(&dir);
    let mut ir: Value = serde_json::from_slice(&fs::read(&src).unwrap()).unwrap();
    ir["metadata"]["cwd"] = json!(repo);
    fs::write(&src, ir.to_string()).unwrap();
    write_executable(
        &dir.join(".constant/adapters/constant-adapter-incomplete"),
        r#"#!/usr/bin/env python3
import sys,json
if sys.argv[1]=="manifest":
    print(json.dumps({"name":"incomplete","version":"1","capabilities":{"ask_direct":True}}))
elif "test candidate" in json.load(sys.stdin)["question"]:
    sys.exit(1)
else:
    print(json.dumps({"answer":"ok"}))
"#,
    );
    read_json(run_in(
        &dir,
        &repo,
        &[
            "engrams",
            "add",
            "--file",
            "app",
            "--summary",
            "test candidate",
            "--json",
        ],
    ));
    let ledger = dir.join(".constant/engrams.jsonl");
    let before = fs::read(&ledger).unwrap();
    let reported = read_json(run_in(
        &dir,
        &repo,
        &[
            "dream",
            "--verify-engrams",
            "--targets",
            "incomplete",
            "--corpus",
            src.to_str().unwrap(),
            "--verify-cmd",
            "true",
            "--json",
        ],
    ));
    assert_eq!(reported["outcomes"][0]["verdict"], "INCONCLUSIVE");
    assert_eq!(reported["outcomes"][0]["statistics"]["invalid"], 1);
    assert_eq!(
        reported["outcomes"][0]["pairs"][0]["treatment"]["status"],
        "runtime_failed"
    );
    assert_eq!(before, fs::read(ledger).unwrap());
    assert!(!dir.join(".constant/killed-dreams.jsonl").exists());
}

#[test]
fn only_matched_independent_cases_can_change_a_lesson() {
    let dir = tmpdir();
    let repo = dir.join("repo");
    let corpus = dir.join("corpus");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(&corpus).unwrap();
    fs::write(repo.join("app"), "unfixed").unwrap();
    fs::write(repo.join("tests/check"), "test \"$(cat app)\" = fixed").unwrap();
    v15_init_git(&repo);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    write_executable(
        &dir.join(".constant/adapters/constant-adapter-benefit"),
        r#"#!/usr/bin/env python3
import sys,json
from pathlib import Path
if sys.argv[1]=="manifest":
    print(json.dumps({"name":"benefit","version":"1","capabilities":{"ask_direct":True}}))
else:
    if "sample fix" in json.load(sys.stdin)["question"]:
        Path("app").write_text("fixed")
    print(json.dumps({"answer":"finished"}))
"#,
    );
    read_json(run_in(
        &dir,
        &repo,
        &[
            "engrams",
            "add",
            "--file",
            "app",
            "--summary",
            "sample fix",
            "--json",
        ],
    ));
    let invoke = || {
        read_json(run_in(
            &dir,
            &repo,
            &[
                "dream",
                "--verify-engrams",
                "--targets",
                "benefit",
                "--corpus",
                corpus.to_str().unwrap(),
                "--verify-cmd",
                "sh tests/check",
                "--json",
                "--decision-commit",
                &base,
                "--trials",
                "2",
                "--max-runs",
                "24",
                "--protect-tests",
            ],
        ))
    };
    // Synthetic distinct tasks exercise the gate arithmetic only.
    for i in 0..6 {
        let snap = json!({"ir_version":"transession/v1","metadata":{"session_id":format!("task-{i}"),
            "source_format":"claude","cwd":repo},"events":[
            {"kind":"message","role":"user","blocks":[{"kind":"text","text":format!("Synthetic task {i}")}]}
        ]});
        fs::write(corpus.join(format!("{i}.json")), snap.to_string()).unwrap();
        if i == 0 {
            let insufficient = invoke();
            assert_eq!(insufficient["outcomes"][0]["verdict"], "INCONCLUSIVE");
            assert_eq!(insufficient["summary"]["durable_updates"], 0);
        }
    }
    let result = invoke();
    assert_eq!(result["outcomes"][0]["statistics"]["improved_cases"], 6);
    assert_eq!(result["summary"]["durable_updates"], 1);
    assert_eq!(result["outcomes"][0]["verdict"], "PROMOTED");
    let list = read_json(run_in(&dir, &repo, &["engrams", "list", "--json"]));
    assert_eq!(list["engrams"][0]["dream_verified"], true);
    assert_eq!(list["engrams"][0]["dream_run_id"], result["dream_run_id"]);
    assert_eq!(fs::read_to_string(repo.join("app")).unwrap(), "unfixed");
}
