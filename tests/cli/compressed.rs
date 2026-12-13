use super::*;
use serde_json::{Value, json};
use std::fs;

const SID: &str = "01970000-0000-7000-8000-00000000000b";
fn native(home: &Path, id: &str, compressed: bool, archived: bool, text: &str) -> PathBuf {
    let folder = if archived {
        "archived_sessions"
    } else {
        "sessions/2026/07/01"
    };
    let dir = home.join("codex").join(folder);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!(
        "rollout-2026-07-01T00-00-01-{id}.jsonl{}",
        if compressed { ".zst" } else { "" }
    ));
    let rows = [
        json!({"type":"session_meta","payload":{"id":id,"cwd":home,"cli_version":"0.167.0","history_mode":"paginated"}}),
        json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":text}]}}),
        json!({"type":"response_item","payload":{"type":"function_call","name":"read_file","call_id":"1","arguments":"{}"}}),
        json!({"type":"response_item","payload":{"type":"function_call_output","call_id":"1","output":"tool-needle sk-proj-verySecretKey1234567890123456"}}),
        json!({"type":"response_item","payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"secret-thought"}]}}),
        json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"assistant response"}]}}),
        json!({"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":140,"output_tokens":11}}}}),
    ];
    let jsonl = rows.iter().map(|v| format!("{v}\n")).collect::<String>();
    let bytes = if compressed {
        let (a, b) = jsonl.as_bytes().split_at(jsonl.len() / 2);
        [a, b]
            .into_iter()
            .flat_map(|slice| zstd::stream::encode_all(slice, 1).unwrap())
            .collect()
    } else {
        jsonl.into_bytes()
    };
    fs::write(&path, bytes).unwrap();
    path
}

fn cli(home: &Path, args: &[&str]) -> Value {
    let o = run_in(home, home, args);
    assert!(o.status.success(), "{}", err(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn mcp(home: &Path, name: &str, args: Value) -> Value {
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let o = run_with_stdin(home, Some(home), &["mcp"], &format!("{req}\n"), &[]);
    assert!(o.status.success(), "{}", err(&o));
    let val: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_ne!(val["result"]["isError"], true, "{val}");
    serde_json::from_str(val["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn compressed_codex_scout_record_and_recall() {
    let home = tmpdir();
    let decision = "Disable checkout retries. A timeout could create a duplicate order.";
    let path = native(&home, SID, true, false, decision);
    let original = fs::read(&path).unwrap();
    let rows = cli(
        &home,
        &[
            "sessions",
            "--from",
            "codex",
            "--titles",
            "--contains",
            "\"checkout retries\"",
            "--json",
        ],
    );
    assert_eq!(rows[0]["id"], SID);
    assert_eq!(rows[0]["has_conversation"], true);
    assert_eq!(rows[0]["title"], decision);
    assert_eq!(rows[0]["path"], path.to_str().unwrap());
    let scout = mcp(
        &home,
        "constant_sessions",
        json!({"from":"codex","contains":"tool-needle","all":true}),
    );
    assert_eq!(scout["sessions"][0]["id"], SID);
    assert!(!scout.to_string().contains("verySecretKey"));
    let rec = cli(&home, &["record", "--session", SID, "--json"]);
    assert_eq!(rec["receipt"]["turns"], 2);
    assert_eq!(rec["receipt"]["tools"], 2);
    let handle = rec["handle"].as_str().unwrap();
    let hit = mcp(
        &home,
        "constant_search",
        json!({"handle":handle,"role":"user","query":"\"checkout retries\""}),
    );
    assert_eq!(hit["total_hits"], 1);
    assert_eq!(hit["hits"][0]["turn"], 1);
    let again = mcp(&home, "constant_record", json!({"session":path}));
    assert_eq!(again["unchanged"], true);
    assert_eq!(again["source_sha256"], rec["source_sha256"]);
    let recall = mcp(
        &home,
        "constant_recall",
        json!({"handle":handle,"tools":true,"max_chars":0}),
    );
    assert_eq!(recall["freshness"]["status"], "current");
    assert!(recall.to_string().contains(decision));
    assert!(recall.to_string().contains("tool-needle"));
    assert!(!recall.to_string().contains("verySecretKey"));
    assert!(!recall.to_string().contains("secret-thought"));
    let search = cli(
        &home,
        &["search", "--all", "tool-needle", "--tools", "--json"],
    );
    assert_eq!(search["total_hits"], 1);
    let active = cli(
        &home,
        &[
            "carry",
            "--from",
            "codex",
            "--to",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(active["root"], decision);
    let usage =
        constant::usage::extract_from_native_session(constant::runtime::Runtime::Codex, &path)
            .unwrap();
    assert_eq!(usage.input_tokens, 140);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn resumes_after_empty_and_hit_limited_pages_with_equal_mtimes() {
    let home = tmpdir();
    let never = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    for i in 0..7 {
        let id = format!("01970000-0000-7000-8000-0000000001{i:02}");
        let path = native(&home, &id, i % 2 == 0, false, "checkout retries");
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(never)
            .unwrap();
    }
    let mut args = json!({"from":"codex","all":true,"contains":"no-such-keyword","scan_limit":2,"max_chars":0});
    let mut examined = 0;
    for page in 1..=4 {
        let result = mcp(&home, "constant_sessions", args.clone());
        examined += result["scanned"].as_u64().unwrap();
        assert_eq!(result["coverage"]["examined_total"], examined);
        assert_eq!(result["coverage"]["complete"], page == 4);
        assert_eq!(result["budget_hit"], page != 4);
        assert_eq!(result["shown"], 0);
        if page < 4 {
            assert_eq!(result["coverage"]["stop_reason"], "scan_limit");
        }
        args["cursor"] = result["next_cursor"].clone();
    }
    assert_eq!(examined, 7);
    let mut seen = std::collections::BTreeSet::new();
    let mut cursor = None;
    for page in 1..=7 {
        let mut flags = vec![
            "sessions",
            "--all",
            "--from",
            "codex",
            "--contains",
            "checkout",
            "--json",
            "--coverage",
            "--limit",
            "1",
        ];
        if let Some(token) = cursor.as_deref() {
            flags.extend(["--cursor", token]);
        }
        let result = cli(&home, &flags);
        assert_eq!(result["shown"], 1);
        assert!(seen.insert(result["sessions"][0]["id"].as_str().unwrap().to_owned()));
        assert_eq!(result["coverage"]["examined_total"], page);
        assert_eq!(result["coverage"]["remaining"], 7 - page);
        if page == 1 {
            let old = result["next_cursor"].as_str().unwrap();
            let other = run_in(
                &home,
                &home,
                &[
                    "sessions",
                    "--all",
                    "--from",
                    "codex",
                    "--contains",
                    "different",
                    "--cursor",
                    old,
                    "--json",
                ],
            );
            assert!(!other.status.success());
            assert!(err(&other).contains("cursor"));
        }
        cursor = result["next_cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(seen.len(), 7);
    assert!(cursor.is_none());
}

#[test]
fn compressed_errors_are_not_empty_search_results_or_partial_records() {
    let home = tmpdir();
    let path = native(&home, SID, true, false, "checkout retries");
    let dir = path.parent().unwrap();
    let mut bytes = fs::read(&path).unwrap();
    // A complete, readable frame followed by a truncated one. Early hits
    // must not mask a failure to finish decoding.
    let mut tail = zstd::stream::encode_all(&b"trailing frame"[..], 1).unwrap();
    tail.pop();
    bytes.extend(tail);
    fs::write(&path, &bytes).unwrap();
    fs::write(dir.join("rollout-bad.jsonl.zst"), b"not a frame").unwrap();
    fs::write(dir.join("rollout-unsupported.jsonl.gz"), b"ignored").unwrap();
    native(&home, "healthy", false, false, "checkout retries");
    let page = cli(
        &home,
        &[
            "sessions",
            "--from",
            "codex",
            "--all",
            "--json",
            "--coverage",
            "--contains",
            "checkout",
        ],
    );
    let cov = &page["coverage"];
    assert_eq!(cov["inventory"]["zstd"], 2);
    assert_eq!(cov["inventory"]["plain"], 1);
    assert_eq!(cov["inventory"]["unsupported"], 1);
    assert_eq!(cov["inventory"]["unreadable_headers"], 1);
    assert_eq!(cov["read_errors"], 1);
    assert_eq!(cov["inaccessible"], 3);
    assert_eq!(cov["codex_files"], 4);
    assert_eq!(cov["complete"], false);
    assert!(page["next_cursor"].is_null());
    assert_eq!(page["shown"], 1);
    assert_eq!(page["sessions"][0]["id"], "healthy");
    let result = run_in(&home, &home, &["record", "--session", SID, "--json"]);
    assert!(!result.status.success());
    assert!(!home.join(".constant/trail.jsonl").exists());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn archive_is_explicit_but_native_id_always_resolves() {
    let home = tmpdir();
    let path = native(&home, SID, true, true, "订单重试");
    let default = mcp(
        &home,
        "constant_sessions",
        json!({"from":"codex","all":true}),
    );
    assert_eq!(default["shown"], 0);
    let page = mcp(
        &home,
        "constant_sessions",
        json!({"from":"codex","all":true,
        "include_archived":true,"contains":"订单重试"}),
    );
    assert_eq!(page["sessions"][0]["archived"], true);
    assert_eq!(page["sessions"][0]["format"], "jsonl.zst");
    assert_eq!(page["coverage"]["inventory"]["archived"], 1);
    let export = cli(&home, &["export", "--session", SID]);
    assert_eq!(export["metadata"]["session_id"], SID);
    assert_eq!(export["events"][0]["blocks"][0]["text"], "订单重试");
    let output = run_in(
        &home,
        &home,
        &["export", "--session", SID, "--out", path.to_str().unwrap()],
    );
    assert!(!output.status.success());
    assert!(
        !run_in(
            &home,
            &home,
            &[
                "carry",
                "--from",
                "codex",
                "--to",
                "claude",
                "--dry-run",
                "--json"
            ]
        )
        .status
        .success()
    );
}

#[test]
fn mcp_size_limited_pages_keep_every_hit_and_do_not_leak_bodies() {
    let home = tmpdir();
    for i in 0..12 {
        native(
            &home,
            &format!("session-{i}"),
            i % 2 == 0,
            false,
            "user-canary",
        );
    }
    let mut args =
        json!({"from":"codex","all":true,"contains":"tool-needle","limit":50,"max_chars":2500});
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..12 {
        let page = mcp(&home, "constant_sessions", args.clone());
        assert!(serde_json::to_string_pretty(&page).unwrap().chars().count() <= 2500);
        assert!(!page.to_string().contains("user-canary"));
        assert!(!page.to_string().contains("verySecretKey"));
        for row in page["sessions"].as_array().unwrap() {
            assert!(seen.insert(row["id"].as_str().unwrap().to_owned()));
        }
        if page["next_cursor"].is_null() {
            assert_eq!(page["coverage"]["complete"], true);
            break;
        }
        assert_eq!(page["coverage"]["stop_reason"], "response_budget");
        args["cursor"] = page["next_cursor"].clone();
    }
    assert_eq!(seen.len(), 12);
}

#[test]
fn same_id_files_are_all_searchable_and_newest_declared_copy_wins() {
    let home = tmpdir();
    let old = native(&home, SID, true, false, "old specific text");
    let latest = native(&home, SID, false, false, "latest version");
    fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
        .unwrap();
    let page = cli(
        &home,
        &[
            "sessions",
            "--from",
            "codex",
            "--all",
            "--contains",
            "specific",
            "--json",
            "--coverage",
        ],
    );
    assert_eq!(page["sessions"][0]["duplicate_id"], true);
    assert_eq!(page["coverage"]["unique_codex_ids"], 1);
    assert_eq!(page["coverage"]["inventory"]["duplicates"], 1);
    assert_eq!(
        cli(&home, &["export", "--session", SID])["events"][0]["blocks"][0]["text"],
        "latest version"
    );
    fs::remove_file(latest).unwrap();
    fs::rename(&old, old.with_file_name("rollout-renamed.jsonl.zst")).unwrap();
    assert_eq!(
        cli(&home, &["export", "--session", SID])["events"][0]["blocks"][0]["text"],
        "old specific text"
    );
}

#[test]
fn compressed_sources_support_partial_utf8_and_cross_chunk_ascii_queries() {
    let home = tmpdir();
    let path = native(&home, SID, true, false, "needle");
    let content = zstd::stream::decode_all(&fs::read(&path).unwrap()[..]).unwrap();
    let original = String::from_utf8(content).unwrap();
    let start = original.find("needle").unwrap();
    let modified = original.replacen(
        "needle",
        &format!("{}Mixed-Case Phrase 漢字", "a".repeat(65530 - start)),
        1,
    );
    fs::write(
        &path,
        zstd::stream::encode_all(modified.as_bytes(), 1).unwrap(),
    )
    .unwrap();
    for term in [
        "\"mixed-case phrase\"",
        "漢字",
        "unused OR \"mixed-case phrase\"",
    ] {
        let page = cli(
            &home,
            &[
                "sessions",
                "--from",
                "codex",
                "--contains",
                term,
                "--json",
                "--coverage",
            ],
        );
        assert_eq!(page["sessions"][0]["id"], SID, "{term}: {page}");
    }
}

#[test]
fn time_limited_empty_page_resumes_with_the_next_body() {
    let home = tmpdir();
    let old = native(&home, "last", true, false, "checkout retries");
    fs::File::options()
        .write(true)
        .open(old)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
        .unwrap();
    // A highly compressible body with many partial prefix matches makes
    // the one millisecond page expire during its first session.
    native(
        &home,
        "first",
        true,
        false,
        &"checkout retrieX ".repeat(250_000),
    );
    let mut args =
        json!({"from":"codex","all":true,"contains":"\"checkout retries\"","budget_ms":1});
    let page = mcp(&home, "constant_sessions", args.clone());
    assert_eq!(page["coverage"]["stop_reason"], "time_limit");
    assert_eq!(page["coverage"]["remaining"], 1);
    assert_eq!(page["shown"], 0);
    assert_eq!(page["scanned"], 1);
    args["cursor"] = page["next_cursor"].clone();
    let final_page = mcp(&home, "constant_sessions", args);
    assert_eq!(final_page["coverage"]["complete"], true);
    assert_eq!(final_page["sessions"][0]["id"], "last");
    assert_eq!(final_page["coverage"]["examined_total"], 2);
}

#[test]
fn inventory_changes_stay_visible_after_the_last_page() {
    let home = tmpdir();
    let mut paths = Vec::new();
    for i in 1..=3 {
        let path = native(
            &home,
            &format!("source-{i}"),
            true,
            false,
            "checkout retries",
        );
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 + i))
            .unwrap();
        paths.push(path);
    }
    let mut args = json!({"from":"codex","all":true,"limit":1});
    let first = mcp(&home, "constant_sessions", args.clone());
    assert_eq!(first["sessions"][0]["id"], "source-3");
    // Replacement behind the cursor preserves its rank and file count.
    fs::rename(
        &paths[0],
        paths[0].with_file_name("rollout-moved.jsonl.zst"),
    )
    .unwrap();
    args["cursor"] = first["next_cursor"].clone();
    let second = mcp(&home, "constant_sessions", args.clone());
    assert_eq!(second["coverage"]["inventory_changed"], true);
    args["cursor"] = second["next_cursor"].clone();
    let third = mcp(&home, "constant_sessions", args);
    assert_eq!(third["coverage"]["inventory_changed"], true);
    assert_eq!(third["coverage"]["remaining"], 0);
    assert_eq!(third["coverage"]["complete"], false);
    assert!(third["next_cursor"].is_null());
}

#[test]
fn an_empty_index_points_to_tool_evidence_and_native_discovery() {
    let home = tmpdir();
    native(&home, SID, true, false, "checkout retries");
    let result = mcp(
        &home,
        "constant_search",
        json!({"all":true,"query":"checkout"}),
    );
    assert_eq!(result["total_hits"], 0);
    assert_eq!(result["scope"], "latest_sealed_chapters");
    let hint = result["next_step"].as_str().unwrap();
    assert!(hint.contains("tools=true") && hint.contains("constant_sessions"));
    let result = cli(&home, &["search", "--all", "checkout", "--json"]);
    assert!(result["next_step"].as_str().unwrap().contains("--coverage"));
    let tiny = mcp(
        &home,
        "constant_sessions",
        json!({"from":"codex","all":true,"max_chars":400}),
    );
    assert_eq!(tiny["coverage"]["stop_reason"], "response_too_small");
    assert_eq!(tiny["coverage"]["complete"], false);
    assert!(
        tiny["budget"]["next_call"]
            .as_str()
            .unwrap()
            .contains("cursor")
    );
    assert!(!home.join(".constant/trail.jsonl").exists());
}

#[test]
fn rolling_a_recorded_source_preserves_history_and_checks_the_new_bytes() {
    let home = tmpdir();
    let plain = native(&home, SID, false, false, "original words");
    let record = cli(&home, &["record", "--session", SID, "--json"]);
    let handle = record["handle"].as_str().unwrap();
    let compressed = plain.with_extension("jsonl.zst");
    let bytes = zstd::stream::encode_all(&fs::read(&plain).unwrap()[..], 1).unwrap();
    fs::write(&compressed, &bytes).unwrap();
    fs::remove_file(&plain).unwrap();
    let prior = cli(&home, &["recall", handle, "--json"]);
    assert_eq!(prior["freshness"]["status"], "changed");
    assert!(prior.to_string().contains("original words"));
    let refreshed = cli(&home, &["record", "--session", SID, "--json"]);
    assert_eq!(refreshed["handle"], handle);
    assert_ne!(refreshed["source_sha256"], record["source_sha256"]);
    assert_eq!(
        cli(&home, &["recall", handle, "--json"])["freshness"]["status"],
        "current"
    );
    assert_eq!(fs::read(&compressed).unwrap(), bytes);
    assert!(!plain.exists());
}

#[test]
fn mixed_runtime_discovery_reports_a_store_it_cannot_read() {
    let home = tmpdir();
    native(&home, SID, true, false, "original words");
    let broken = home.join("xdg/opencode/opencode.db");
    fs::create_dir_all(broken.parent().unwrap()).unwrap();
    fs::write(&broken, b"invalid database").unwrap();
    let mixed = cli(&home, &["sessions", "--all", "--json", "--coverage"]);
    assert_eq!(mixed["coverage"]["inventory"]["walk_errors"], 1);
    assert_eq!(mixed["coverage"]["complete"], false);
    assert_eq!(mixed["shown"], 1);
    let codex = cli(
        &home,
        &[
            "sessions",
            "--all",
            "--from",
            "codex",
            "--json",
            "--coverage",
        ],
    );
    assert_eq!(codex["coverage"]["complete"], true);
    assert_eq!(codex["coverage"]["codex_files"], 1);
    assert_eq!(fs::read(&broken).unwrap(), b"invalid database");
}

#[test]
fn reordering_within_a_page_is_safe_but_crossing_the_cursor_is_not() {
    let home = tmpdir();
    let stamp = |path: &Path, rank: u64| {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 + rank),
            )
            .unwrap();
    };
    let sources = (0..5)
        .map(|i| {
            let path = native(
                &home,
                &format!("source-{i}"),
                true,
                false,
                "checkout retries",
            );
            stamp(&path, i);
            path
        })
        .collect::<Vec<_>>();
    let first = mcp(
        &home,
        "constant_sessions",
        json!({"from":"codex","all":true,"limit":3}),
    );
    let resume = || {
        mcp(
            &home,
            "constant_sessions",
            json!({"from":"codex","all":true,"cursor":first["next_cursor"]}),
        )
    };
    stamp(&sources[3], 5);
    let reordered = resume();
    assert_eq!(reordered["coverage"]["inventory_changed"], false);
    assert_eq!(reordered["coverage"]["complete"], true);
    assert_eq!(reordered["shown"], 2);
    // Two identities change sides while the count stays fixed.
    stamp(&sources[4], 0);
    stamp(&sources[1], 6);
    let swapped = resume();
    assert_eq!(swapped["shown"], 2);
    assert_eq!(swapped["coverage"]["inventory_changed"], true);
    assert_eq!(swapped["coverage"]["complete"], false);
}
