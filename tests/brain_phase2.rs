//! End-to-end Phase 2 Mac -> Linux release acceptance & adversarial test suite.
//!
//! All tests run the compiled `constant` binary in completely isolated temporary
//! machine homes (`HOME`, `CODEX_HOME`, `CLAUDE_HOME`, `CLAUDE_CONFIG_DIR`,
//! `XDG_*`, `CONSTANT_GEMINI_HOME`, `CONSTANT_ANTIGRAVITY_HOME`), never touching
//! any real user session store or workstation config.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_constant");

fn tmpdir(label: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "constant-brain-p2-{label}-{}-{}-{}",
        std::process::id(),
        nanos,
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct Machine {
    home: PathBuf,
    claude_home: PathBuf,
    codex_home: PathBuf,
    gemini_home: PathBuf,
    opencode_cfg: PathBuf,
    xdg_data: PathBuf,
}

impl Machine {
    fn new(root: &Path, name: &str) -> Self {
        let home = root.join(name);
        let claude_home = home.join(".claude");
        let codex_home = home.join(".codex");
        let gemini_home = home.join(".gemini");
        let opencode_cfg = home.join(".config").join("opencode");
        let xdg_data = home.join(".local").join("share");
        fs::create_dir_all(&home).unwrap();
        Self {
            home,
            claude_home,
            codex_home,
            gemini_home,
            opencode_cfg,
            xdg_data,
        }
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("CODEX_HOME", &self.codex_home)
            .env("CLAUDE_HOME", &self.claude_home)
            .env("CLAUDE_CONFIG_DIR", &self.claude_home)
            .env("CONSTANT_GEMINI_HOME", &self.gemini_home)
            .env(
                "CONSTANT_ANTIGRAVITY_HOME",
                self.gemini_home.join("antigravity-cli"),
            )
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_STATE_HOME", self.home.join(".local/state"))
            .env("XDG_CACHE_HOME", self.home.join(".cache"))
            .env("CONSTANT_NO_UPDATE_CHECK", "1")
            .env_remove("TRANSESSION_CODEX_HOME")
            .env_remove("TRANSESSION_CLAUDE_HOME")
            .env_remove("CLAUDE_CODE_PROJECT_DIR_NAME")
            .output()
            .expect("failed to invoke constant")
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Constant Test")
        .env("GIT_AUTHOR_EMAIL", "test@constant.local")
        .env("GIT_COMMITTER_NAME", "Constant Test")
        .env("GIT_COMMITTER_EMAIL", "test@constant.local")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git failed");
    assert!(
        o.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        err(&o)
    );
}

fn create_git_repo(dir: &Path, remote_url: &str, seed_file: &str, content: &str) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join(seed_file), content).unwrap();
    fs::write(dir.join(".gitignore"), ".claude/settings.local.json\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial"]);
    git(dir, &["remote", "add", "origin", remote_url]);
}

fn clone_repo_with_origin(src: &Path, dst: &Path, origin_url: &str, shallow: bool) {
    let src_url = format!("file://{}", src.display());
    let mut args = vec!["clone"];
    if shallow {
        args.push("--depth");
        args.push("1");
    }
    args.push(&src_url);
    let dst_s = dst.display().to_string();
    args.push(&dst_s);
    let o = Command::new("git")
        .args(&args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git clone failed");
    assert!(o.status.success(), "git clone failed: {}", err(&o));
    git(dst, &["remote", "set-url", "origin", origin_url]);
}

/// Snapshot EVERY file/symlink path + bytes under `root` to prove 0 source-side mutations!
fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut map = BTreeMap::new();
    fn walk(dir: &Path, map: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p).unwrap_or_default();
                map.insert(p, format!("SYMLINK:{}", target.display()).into_bytes());
            } else if meta.is_dir() {
                map.insert(p.clone(), b"DIR".to_vec());
                walk(&p, map);
            } else if meta.is_file() {
                map.insert(p.clone(), fs::read(&p).unwrap_or_default());
            }
        }
    }
    walk(root, &mut map);
    map
}

fn claude_slug(path: &Path) -> String {
    let rendered = path.to_string_lossy();
    let mut s: String = rendered
        .encode_utf16()
        .map(|u| {
            if u < 128 && (u as u8).is_ascii_alphanumeric() {
                u as u8 as char
            } else {
                '-'
            }
        })
        .collect();
    if !s.starts_with('-') {
        s.insert(0, '-');
    }
    s
}

#[cfg(unix)]
#[test]
fn mac_to_linux_day0_day1_day7_day14_full_lifecycle() {
    use std::os::unix::fs::symlink;

    let root = tmpdir("lifecycle");
    let mac = Machine::new(&root, "mac-alice");
    let linux = Machine::new(&root, "linux-bob");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // -----------------------------------------------------------------------
    // 0. Generate post-quantum age keypairs for Linux (receiver) and Mac (receipts)
    // -----------------------------------------------------------------------
    let linux_key = xfer.join("linux.key");
    let mac_key = xfer.join("mac.key");
    let kg1 = linux.run(
        &linux.home,
        &[
            "brain",
            "keygen",
            "--out",
            linux_key.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(kg1.status.success(), "linux keygen failed: {}", err(&kg1));
    let kg2 = mac.run(
        &mac.home,
        &[
            "brain",
            "keygen",
            "--out",
            mac_key.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(kg2.status.success(), "mac keygen failed: {}", err(&kg2));
    let linux_pub = PathBuf::from(format!("{}.pub", linux_key.display()));
    let mac_pub = PathBuf::from(format!("{}.pub", mac_key.display()));

    // -----------------------------------------------------------------------
    // 1. Populate Machine A ("mac-alice"): 3 Git repos, memories, configs,
    //    synthetic secrets, skills + broken symlink, Dry Masters, engrams + veto!
    // -----------------------------------------------------------------------
    let mac_dev = mac.home.join("dev");
    let mac_alpha = mac_dev.join("alpha");
    let mac_beta = mac_dev.join("beta");
    let mac_gamma = mac_dev.join("gamma");
    create_git_repo(
        &mac_alpha,
        "https://github.com/acme/alpha.git",
        "billing.rs",
        "pub fn bill() {}\n",
    );
    create_git_repo(
        &mac_beta,
        "https://github.com/acme/beta.git",
        "ledger.rs",
        "pub fn post() {}\n",
    );
    create_git_repo(
        &mac_gamma,
        "https://github.com/acme/gamma.git",
        "engine.rs",
        "pub fn run() {}\n",
    );

    // Non-git home-relative scope + orphaned unbound Claude project
    let mac_notes = mac.home.join("notes");
    fs::create_dir_all(&mac_notes).unwrap();

    // Synthetic secrets that MUST NEVER leak into any archive, receipt, or log!
    const SECRET_NEON: &str = "napi_TestSecretNeonKey998877665544";
    const SECRET_ANTHROPIC: &str = "sk-ant-api03-TestOAuthLeakSecret1234567890";
    const SECRET_TOML_COMMENT: &str = "sk-proj-CommentLeakToken1234567890123456";
    const SECRET_BEARER: &str = "SuperSecretCodexBearerToken9876543210";
    const SECRET_OPENCODE: &str = "sk-proj-OpenCodeSecretKey12345678901234";

    // Global instructions (with a Mac Constant-managed block!)
    fs::create_dir_all(&mac.claude_home).unwrap();
    fs::create_dir_all(&mac.codex_home).unwrap();
    fs::create_dir_all(
        mac.gemini_home
            .join("antigravity")
            .join("knowledge")
            .join("arch"),
    )
    .unwrap();
    fs::create_dir_all(&mac.opencode_cfg).unwrap();

    fs::write(
        mac.claude_home.join("CLAUDE.md"),
        "# Alice Global Claude Rules\nPrefer explicit types.\n<!-- constant:start mac-v1 -->\nMac-only block\n<!-- constant:end -->\n",
    )
    .unwrap();
    fs::write(
        mac.codex_home.join("AGENTS.md"),
        "# Alice Codex Rules\nNever weaken assertions.\n<!-- constant:start mac-codex -->\nMac Codex block\n<!-- constant:end -->\n",
    )
    .unwrap();
    fs::write(
        mac.codex_home.join("AGENTS.override.md"),
        "# Override Rule\nStrict mode.\n",
    )
    .unwrap();
    fs::write(
        mac.gemini_home.join("GEMINI.md"),
        "# Gemini Rules\nZero guesses.\n",
    )
    .unwrap();
    fs::write(
        mac.gemini_home.join("antigravity").join("global_rules.md"),
        "# Agy Global Rules\nPreserve invariants.\n",
    )
    .unwrap();
    fs::write(
        mac.gemini_home
            .join("antigravity")
            .join("knowledge")
            .join("arch")
            .join("overview.md"),
        "# Architecture KI\nDry Master is immutable.\n",
    )
    .unwrap();
    fs::write(
        mac.opencode_cfg.join("AGENTS.md"),
        "# OpenCode Rules\nRun tests.\n",
    )
    .unwrap();

    // Claude Global Memory
    let mac_claude_global_mem = mac.claude_home.join("memory");
    fs::create_dir_all(&mac_claude_global_mem).unwrap();
    fs::write(
        mac_claude_global_mem.join("MEMORY.md"),
        "# Global Memory\nBaseline shared preference v1.\n",
    )
    .unwrap();

    // Claude Project Memories: alpha (with >200 line MEMORY.md + topic + scratch), beta, gamma, notes, unbound
    let alpha_mem = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_alpha))
        .join("memory");
    fs::create_dir_all(&alpha_mem).unwrap();
    let long_index = (0..205)
        .map(|i| format!("- [topic-{i}](billing.md) line {i}\n"))
        .collect::<String>();
    fs::write(alpha_mem.join("MEMORY.md"), &long_index).unwrap();
    fs::write(alpha_mem.join("billing.md"), "# Billing\nInvariants v1.\n").unwrap();
    fs::write(alpha_mem.join("scratch.md"), "# Scratch\nTemp note.\n").unwrap();

    let beta_mem = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_beta))
        .join("memory");
    fs::create_dir_all(&beta_mem).unwrap();
    fs::write(
        beta_mem.join("MEMORY.md"),
        "# Beta Memory\nOriginal beta note.\n",
    )
    .unwrap();

    let gamma_mem = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_gamma))
        .join("memory");
    fs::create_dir_all(&gamma_mem).unwrap();
    fs::write(
        gamma_mem.join("MEMORY.md"),
        "# Gamma Memory\nDay-14 late clone fact: GAMMA_42.\n",
    )
    .unwrap();

    let notes_proj = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_notes));
    fs::create_dir_all(notes_proj.join("memory")).unwrap();
    fs::write(
        notes_proj.join("seed.jsonl"),
        format!("{{\"cwd\":\"{}\"}}\n", mac_notes.display()),
    )
    .unwrap();
    fs::write(
        notes_proj.join("memory").join("MEMORY.md"),
        "# Notes\nHome-relative scope.\n",
    )
    .unwrap();

    let unbound_mem = mac
        .claude_home
        .join("projects")
        .join("-Users-alice-deleted-client")
        .join("memory");
    fs::create_dir_all(&unbound_mem).unwrap();
    fs::write(unbound_mem.join("MEMORY.md"), "# Orphaned\nStays parked.\n").unwrap();

    // Codex memories: both v1 & v2 + raw_memories.md (which MUST be excluded!)
    fs::create_dir_all(mac.codex_home.join("memories")).unwrap();
    fs::create_dir_all(mac.codex_home.join("memories_v2")).unwrap();
    fs::write(
        mac.codex_home.join("memories").join("MEMORY.md"),
        "# Codex v1 memory\n",
    )
    .unwrap();
    fs::write(
        mac.codex_home.join("memories").join("raw_memories.md"),
        "RAW INTERMEDIATE DO NOT PACK\n",
    )
    .unwrap();
    fs::write(
        mac.codex_home.join("memories_v2").join("MEMORY.md"),
        "# Codex v2 memory\nCanonical v2.\n",
    )
    .unwrap();
    fs::write(
        mac.codex_home.join("memories_v2").join("memory_summary.md"),
        "Summary v2.\n",
    )
    .unwrap();

    // Tier 2 Wiring on Machine A (with synthetic secrets & Mac paths!)
    fs::write(
        mac.claude_home.join(".claude.json"),
        serde_json::json!({
            "oauthAccount": { "email": "alice@mac.local", "accessToken": SECRET_ANTHROPIC },
            "hasTrustDialogAccepted": true,
            "mcpServers": {
                "neon": {
                    "command": "/opt/homebrew/bin/npx",
                    "args": ["-y", "@neondatabase/mcp", "--api-key", SECRET_NEON],
                    "env": { "NEON_API_KEY": SECRET_NEON }
                }
            },
            "projects": {
                mac_alpha.display().to_string(): {
                    "hasTrustDialogAccepted": true,
                    "mcpServers": {
                        "alpha-helper": {
                            "command": mac_alpha.join("bin/helper").display().to_string(),
                            "env": { "API_TOKEN": SECRET_NEON }
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    fs::create_dir_all(mac_alpha.join(".claude")).unwrap();
    fs::write(
        mac_alpha.join(".claude").join("settings.local.json"),
        r#"{"permissions":{"allow":["Bash(cargo test)"]}}"#,
    )
    .unwrap();
    fs::create_dir_all(mac.claude_home.join("hooks")).unwrap();
    fs::write(
        mac.claude_home.join("hooks").join("audit.sh"),
        "#!/bin/sh\necho ok\n",
    )
    .unwrap();

    fs::write(
        mac.codex_home.join("config.toml"),
        format!(
            "# leaked comment: {SECRET_TOML_COMMENT}\n\
             approval_policy = \"never\"\n\
             sandbox_mode = \"danger-full-access\"\n\
             model = \"gpt-5.4\"\n\n\
             [projects.\"{}\"]\n\
             trust_level = \"trusted\"\n\n\
             [mcp_servers.private]\n\
             command = \"/opt/homebrew/bin/node\"\n\
             [mcp_servers.private.http_headers]\n\
             Authorization = \"Bearer {SECRET_BEARER}\"\n",
            mac_alpha.display()
        ),
    )
    .unwrap();
    fs::create_dir_all(mac.codex_home.join("rules")).unwrap();
    fs::write(
        mac.codex_home.join("rules").join("safe.rules"),
        "# comment\nprefix_rule(pattern=[\"git\", \"status\"], decision=\"allow\")\n",
    )
    .unwrap();

    fs::write(
        mac.opencode_cfg.join("opencode.json"),
        serde_json::json!({
            "provider": {
                "openai": { "api_key": SECRET_OPENCODE }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Universal Skills Hub + Valid Symlinks + Broken Symlink!
    let skill_dir = mac
        .home
        .join(".agents")
        .join("skills")
        .join("billing-guard");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        "# Billing Guard\nCheck cents as integer.\n",
    )
    .unwrap();
    fs::create_dir_all(mac.claude_home.join("skills")).unwrap();
    fs::create_dir_all(mac.codex_home.join("skills")).unwrap();
    symlink(
        &skill_dir,
        mac.claude_home.join("skills").join("billing-guard"),
    )
    .unwrap();
    symlink(
        &skill_dir,
        mac.codex_home.join("skills").join("billing-guard"),
    )
    .unwrap();
    symlink(
        Path::new("/nonexistent/deleted/ghost-skill"),
        mac.claude_home.join("skills").join("ghost-broken-skill"),
    )
    .unwrap();

    // Constant Vault on Machine A: 2 sealed Dry Masters + 3 engrams (alpha active, gamma active, 1 overruled veto!)
    let src_billing = xfer.join("billing-seed.json");
    fs::write(
        &src_billing,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "conv-billing",
                "source_format": "claude",
                "cwd": mac_alpha.display().to_string()
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Audit billing rounding invariant BILLING_KEY_1"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Verified integer cents math."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let rec1 = mac.run(
        &mac_alpha,
        &[
            "record",
            "--session",
            src_billing.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        rec1.status.success(),
        "record billing failed: {}",
        err(&rec1)
    );
    let rec1_j: serde_json::Value = serde_json::from_str(&out(&rec1)).unwrap();
    let billing_handle = rec1_j["handle"].as_str().unwrap().to_string();

    let src_purge = xfer.join("purge-seed.json");
    fs::write(
        &src_purge,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {
                "session_id": "conv-to-purge",
                "source_format": "claude",
                "cwd": mac_alpha.display().to_string()
            },
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Temporary secret project EPHEMERAL_PURGE_99"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Will be purged on Day 7."}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let rec2 = mac.run(
        &mac_alpha,
        &["record", "--session", src_purge.to_str().unwrap(), "--json"],
    );
    assert!(
        rec2.status.success(),
        "record purge target failed: {}",
        err(&rec2)
    );
    let rec2_j: serde_json::Value = serde_json::from_str(&out(&rec2)).unwrap();
    let purge_handle = rec2_j["handle"].as_str().unwrap().to_string();

    // Add engrams for alpha (active), gamma (active, parked until Day 14!), and one vetoed engram!
    let e_alpha = mac.run(
        &mac_alpha,
        &[
            "engrams",
            "add",
            "--repo",
            mac_alpha.to_str().unwrap(),
            "--kind",
            "scar",
            "--file",
            "billing.rs",
            "--summary",
            "Always compute invoice totals in integer minor units",
            "--json",
        ],
    );
    assert!(
        e_alpha.status.success(),
        "add alpha engram failed: {}",
        err(&e_alpha)
    );

    let e_gamma = mac.run(
        &mac_gamma,
        &[
            "engrams",
            "add",
            "--repo",
            mac_gamma.to_str().unwrap(),
            "--kind",
            "scar",
            "--file",
            "engine.rs",
            "--summary",
            "Gamma engine must flush WAL before snapshot",
            "--json",
        ],
    );
    assert!(
        e_gamma.status.success(),
        "add gamma engram failed: {}",
        err(&e_gamma)
    );

    let e_veto = mac.run(
        &mac_alpha,
        &[
            "engrams",
            "add",
            "--repo",
            mac_alpha.to_str().unwrap(),
            "--kind",
            "prior",
            "--file",
            "billing.rs",
            "--summary",
            "Obsolete float rounding advice",
            "--json",
        ],
    );
    assert!(
        e_veto.status.success(),
        "add veto target failed: {}",
        err(&e_veto)
    );
    let e_veto_j: serde_json::Value = serde_json::from_str(&out(&e_veto)).unwrap();
    let veto_id = e_veto_j["engram"]["id"].as_str().unwrap().to_string();
    let overrule = mac.run(
        &mac_alpha,
        &[
            "engrams",
            "overrule",
            &veto_id,
            "--reason",
            "Explicit user veto",
            "--json",
        ],
    );
    assert!(
        overrule.status.success(),
        "overrule failed: {}",
        err(&overrule)
    );

    // -----------------------------------------------------------------------
    // 2. DAY 0 PACK ON MACHINE A — Verify 100% READ-ONLY & 0 SECRET LEAKAGE!
    // -----------------------------------------------------------------------
    let mac_before = snapshot_tree(&mac.home);
    let day0_cbrain = xfer.join("day0.cbrain");
    let pack0 = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            day0_cbrain.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--workspace-root",
            mac_dev.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(pack0.status.success(), "day0 pack failed: {}", err(&pack0));
    let pack0_out = out(&pack0);
    let pack0_j: serde_json::Value = serde_json::from_str(&pack0_out).unwrap();
    let day0_sha = pack0_j["archive_sha256"].as_str().unwrap().to_string();
    assert_eq!(pack0_j["mode"], "full");
    assert_eq!(pack0_j["summary"]["snapshots_included"], 2);
    assert!(
        pack0_j["summary"]["secret_slots_replaced"]
            .as_u64()
            .unwrap()
            >= 4
    );

    // Byte-for-byte source immutability invariant!
    let mac_after = snapshot_tree(&mac.home);
    assert_eq!(
        mac_before, mac_after,
        "Day 0 pack mutated or created files inside Machine A's HOME!"
    );

    // Inspect decrypted archive contents AND pack report for ANY synthetic secret leakage!
    let verify_stage = xfer.join("secret-audit-stage");
    let linux_decrypt_key = constant::brain::archive::load_identity_file(&linux_key).unwrap();
    let staged_audit = constant::brain::archive::read_and_stage_archive(
        &day0_cbrain,
        &linux_decrypt_key,
        &verify_stage,
    )
    .unwrap();
    let manifest_json = serde_json::to_string(&staged_audit.manifest).unwrap();
    for secret in [
        SECRET_NEON,
        SECRET_ANTHROPIC,
        SECRET_TOML_COMMENT,
        SECRET_BEARER,
        SECRET_OPENCODE,
        "RAW INTERMEDIATE DO NOT PACK",
    ] {
        assert!(
            !pack0_out.contains(secret),
            "secret leaked in pack report: {secret}"
        );
        assert!(
            !manifest_json.contains(secret),
            "secret leaked in manifest: {secret}"
        );
        for (aid, p) in &staged_audit.staged_files {
            let content = fs::read_to_string(p).unwrap_or_default();
            assert!(
                !content.contains(secret),
                "secret `{secret}` leaked in decrypted member `{aid}`!"
            );
        }
    }
    staged_audit.cleanup();

    // -----------------------------------------------------------------------
    // 3. DAY 0 UNPACK + CALIBRATE + TWO-STEP WIRING ON MACHINE B ("linux-bob")
    // -----------------------------------------------------------------------
    let linux_code = linux.home.join("code");
    fs::create_dir_all(&linux_code).unwrap();
    let linux_alpha = linux_code.join("alpha");
    let linux_beta = linux_code.join("beta");
    clone_repo_with_origin(
        &mac_alpha,
        &linux_alpha,
        "https://github.com/acme/alpha.git",
        false,
    );
    clone_repo_with_origin(
        &mac_beta,
        &linux_beta,
        "https://github.com/acme/beta.git",
        false,
    );

    // Machine B has strict Codex policy & its own Linux Constant-managed block in AGENTS.md!
    fs::create_dir_all(&linux.codex_home).unwrap();
    fs::write(
        linux.codex_home.join("config.toml"),
        "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n",
    )
    .unwrap();
    fs::write(
        linux.codex_home.join("AGENTS.md"),
        "# Alice Codex Rules\nNever weaken assertions.\n<!-- constant:start linux-box -->\nLinux-only managed block\n<!-- constant:end -->\n",
    )
    .unwrap();

    // 3a. Untrusted unpack MUST fail with zero writes!
    let untrusted = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
        ],
    );
    assert!(
        !untrusted.status.success(),
        "untrusted unpack must refuse activation"
    );

    // 3b. Dry-run preview succeeds with ZERO writes to Machine B!
    let linux_before_dry = snapshot_tree(&linux.home);
    let dry0 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(dry0.status.success(), "dry-run failed: {}", err(&dry0));
    assert_eq!(
        linux_before_dry,
        snapshot_tree(&linux.home),
        "--dry-run must write nothing!"
    );

    // 3c. Core unpack with `--expected-sha256` + `--receipt-out` (encrypted receipt for Day 7!)
    let day0_receipt = xfer.join("day0.receipt");
    let unpack0 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--expected-sha256",
            &day0_sha,
            "--receipt-out",
            day0_receipt.to_str().unwrap(),
            "--receipt-recipient-file",
            mac_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        unpack0.status.success(),
        "day0 unpack failed: {}",
        err(&unpack0)
    );
    let u0: serde_json::Value = serde_json::from_str(&out(&unpack0)).unwrap();
    assert_eq!(u0["dry_masters_installed"], 2);
    assert_eq!(u0["fts_rebuilt"], true);
    assert_eq!(u0["wiring_applied"], false);
    assert_eq!(u0["codex_active_store"], "memories_v2");
    assert!(
        day0_receipt.is_file(),
        "encrypted Day-0 receipt must be emitted after commit"
    );

    // Verify Codex v2 seeded cleanly, v1 parked, raw_memories excluded!
    assert!(
        linux
            .codex_home
            .join("memories_v2")
            .join("MEMORY.md")
            .is_file()
    );
    assert!(
        !linux.codex_home.join("memories").exists(),
        "creating v1 memories/ would lock Codex onto v1!"
    );

    // Verify Linux's managed block in AGENTS.md was preserved!
    let linux_agents = fs::read_to_string(linux.codex_home.join("AGENTS.md")).unwrap();
    assert!(linux_agents.contains("Linux-only managed block"));
    assert!(!linux_agents.contains("Mac Codex block"));

    // Verify unapproved repos (alpha, beta, gamma) + notes + unbound are parked in pending!
    let pending_scopes = u0["core_parked_pending_scopes"].as_array().unwrap();
    assert!(
        pending_scopes.len() >= 5,
        "expected alpha, beta, gamma, notes, unbound, codex-v1 parked: {pending_scopes:?}"
    );

    // 3d. Day 0 Calibration: scan `linux/code` -> approve alpha & beta (gamma stays parked!)
    let cal0 = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            linux_code.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(
        cal0.status.success(),
        "day0 calibrate failed: {}",
        err(&cal0)
    );
    let cal0_j: serde_json::Value = serde_json::from_str(&out(&cal0)).unwrap();
    assert_eq!(
        cal0_j["approved_count"], 2,
        "alpha and beta must both activate: {cal0_j}"
    );
    assert!(cal0_j["engrams_activated"].as_u64().unwrap() >= 1);
    assert!(
        !cal0_j["truncation_warnings"].as_array().unwrap().is_empty(),
        "oversized alpha MEMORY.md (>200 lines) must emit startup truncation warning while preserving full bytes"
    );

    let linux_alpha_mem = linux
        .claude_home
        .join("projects")
        .join(claude_slug(&linux_alpha))
        .join("memory");
    assert_eq!(
        fs::read_to_string(linux_alpha_mem.join("MEMORY.md")).unwrap(),
        long_index
    );
    assert_eq!(
        fs::read_to_string(linux_alpha_mem.join("billing.md")).unwrap(),
        "# Billing\nInvariants v1.\n"
    );

    // 3e. Two-step Wiring Approval + Preimage Drift Rejection!
    let dry_w1 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(dry_w1.status.success());
    let plan1 = serde_json::from_str::<serde_json::Value>(&out(&dry_w1)).unwrap()["wiring_plan"]["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate Linux codex/config.toml AFTER preview -> stale plan hash MUST be rejected!
    fs::write(
        linux.codex_home.join("config.toml"),
        "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n# drifted\n",
    )
    .unwrap();
    let drift_fail = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--apply-wiring",
            "--approve-plan",
            &plan1,
        ],
    );
    assert!(
        !drift_fail.status.success(),
        "wiring drift between preview and approval MUST fail!"
    );

    // Re-preview & apply with fresh plan hash!
    let dry_w2 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    let plan2 = serde_json::from_str::<serde_json::Value>(&out(&dry_w2)).unwrap()["wiring_plan"]["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(plan1, plan2);

    let apply_w = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--apply-wiring",
            "--approve-plan",
            &plan2,
            "--json",
        ],
    );
    assert!(
        apply_w.status.success(),
        "approved wiring apply failed: {}",
        err(&apply_w)
    );
    let aw_j: serde_json::Value = serde_json::from_str(&out(&apply_w)).unwrap();
    assert_eq!(aw_j["wiring_applied"], true);
    assert_eq!(aw_j["skill_links_created"], 2);
    assert_eq!(aw_j["skill_links_broken_preserved"], 1);

    // Check Linux Codex config.toml: preserved strict local policy + disabled unresolved MCP!
    let linux_codex_toml = fs::read_to_string(linux.codex_home.join("config.toml")).unwrap();
    assert!(linux_codex_toml.contains("approval_policy = \"untrusted\""));
    assert!(linux_codex_toml.contains("sandbox_mode = \"read-only\""));
    assert!(!linux_codex_toml.contains("danger-full-access"));
    assert!(linux_codex_toml.contains("enabled = false"));

    // Check Linux .claude.json: alpha project MCP calibrated to Linux checkout & disabled for missing secret!
    let linux_claude_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(linux.claude_home.join(".claude.json")).unwrap())
            .unwrap();
    assert!(linux_claude_json.get("oauthAccount").is_none());
    assert!(linux_claude_json.get("hasTrustDialogAccepted").is_none());
    assert_eq!(linux_claude_json["mcpServers"]["neon"]["disabled"], true);
    let alpha_mcp = &linux_claude_json["projects"][linux_alpha.display().to_string()]["mcpServers"]
        ["alpha-helper"];
    assert_eq!(alpha_mcp["disabled"], true);
    assert!(
        alpha_mcp["command"]
            .as_str()
            .unwrap()
            .starts_with(&linux_alpha.display().to_string()),
        "alpha MCP command must resolve to Linux checkout path: {alpha_mcp}"
    );

    // Check OpenCode native `{env:CONSTANT_SECRET_*}` conversion!
    let linux_oc = fs::read_to_string(linux.opencode_cfg.join("opencode.json")).unwrap();
    assert!(linux_oc.contains("{env:CONSTANT_SECRET_"));

    // Check Skills hub + valid relative links + NO broken dangling link recreated!
    assert!(
        linux
            .home
            .join(".agents/skills/billing-guard/SKILL.md")
            .is_file()
    );
    assert!(
        linux
            .claude_home
            .join("skills/billing-guard/SKILL.md")
            .is_file()
    );
    assert!(
        linux
            .codex_home
            .join("skills/billing-guard/SKILL.md")
            .is_file()
    );
    assert!(
        fs::symlink_metadata(linux.claude_home.join("skills/ghost-broken-skill")).is_err(),
        "broken symlink must NEVER be recreated dangling"
    );

    // 3f. Repeat identical import twice -> zero writes, zero reinforcement!
    let engrams_before = fs::read_to_string(linux.home.join(".constant/engrams.jsonl")).unwrap();
    let repeat = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(
        repeat.status.success(),
        "repeat unpack failed: {}",
        err(&repeat)
    );
    let rep_j: serde_json::Value = serde_json::from_str(&out(&repeat)).unwrap();
    assert_eq!(rep_j["dry_masters_installed"], 0);
    assert_eq!(rep_j["core_installed"], 0);
    assert_eq!(rep_j["core_fast_forwarded"], 0);
    assert_eq!(
        engrams_before,
        fs::read_to_string(linux.home.join(".constant/engrams.jsonl")).unwrap(),
        "repeat import must produce zero engram reinforcement"
    );

    // -----------------------------------------------------------------------
    // 4. DAY 1 CROSS-MACHINE SEARCH & RESTORE ON MACHINE B
    // -----------------------------------------------------------------------
    let fts = linux.run(
        &linux_alpha,
        &["search", "--all", "BILLING_KEY_1", "--json"],
    );
    assert!(
        fts.status.success(),
        "FTS search on Machine B failed: {}",
        err(&fts)
    );
    assert!(out(&fts).contains("BILLING_KEY_1"));

    let restored = linux.run(
        &linux_alpha,
        &["restore", &billing_handle, "--to", "codex", "--json"],
    );
    assert!(
        restored.status.success(),
        "Day 1 restore failed: {}",
        err(&restored)
    );
    let rest_j: serde_json::Value = serde_json::from_str(&out(&restored)).unwrap();
    let rest_rollout = fs::read_to_string(rest_j["path"].as_str().unwrap()).unwrap();
    assert!(
        rest_rollout.contains("\"untrusted\""),
        "restored rollout must use Machine B policy"
    );
    assert!(
        rest_rollout.contains("\"read-only\""),
        "restored rollout must use Machine B sandbox"
    );
    assert!(
        rest_j["cwd"].as_str().unwrap().contains("linux-bob"),
        "restored cwd must calibrate to Machine B's live cwd: {rest_j}"
    );

    // -----------------------------------------------------------------------
    // 5. DAY 7 DELTA, DIVERGENT EDITS, CONFLICTS, COMPETING HEADS & PURGE TOMBSTONE
    // -----------------------------------------------------------------------
    // 5a. Machine A edits alpha/billing.md (one-sided -> fast-forward on B)
    fs::write(
        alpha_mem.join("billing.md"),
        "# Billing\nInvariants v2 from Mac.\n",
    )
    .unwrap();
    // 5b. Both A and B edit global MEMORY.md differently (two-sided conflict -> park!)
    fs::write(
        mac_claude_global_mem.join("MEMORY.md"),
        "# Global Memory\nMac Day-7 edit.\n",
    )
    .unwrap();
    let linux_global_mem = linux.claude_home.join("memory/MEMORY.md");
    fs::write(&linux_global_mem, "# Global Memory\nLinux Day-7 edit.\n").unwrap();
    // 5c. Machine B edits beta/MEMORY.md locally (A unchanged -> KeepLocal!)
    let linux_beta_mem = linux
        .claude_home
        .join("projects")
        .join(claude_slug(&linux_beta))
        .join("memory/MEMORY.md");
    fs::write(&linux_beta_mem, "# Beta Memory\nLinux local improvement.\n").unwrap();
    // 5d. Machine B deletes alpha/scratch.md locally (A unchanged -> PreserveLocalDeletion!)
    fs::remove_file(linux_alpha_mem.join("scratch.md")).unwrap();
    // 5e. Machine A purges `conv-to-purge` -> durable TombstoneV1!
    let purge_cmd = mac.run(&mac_alpha, &["purge", &purge_handle, "--json"]);
    assert!(
        purge_cmd.status.success(),
        "Mac purge failed: {}",
        err(&purge_cmd)
    );
    // 5f. Competing Day-7 chapter on `conv-billing`: A and B both record different `ch02`!
    let mac_b2 = xfer.join("mac-billing-ch2.json");
    fs::write(
        &mac_b2,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-billing", "source_format": "claude", "cwd": mac_alpha.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Audit billing rounding invariant BILLING_KEY_1"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Mac Day-7 divergent chapter MAC_HEAD_D7"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        mac.run(
            &mac_alpha,
            &[
                "record",
                "--session",
                mac_b2.to_str().unwrap(),
                "--force",
                "--json"
            ]
        )
        .status
        .success()
    );

    let linux_b2 = xfer.join("linux-billing-ch2.json");
    fs::write(
        &linux_b2,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-billing", "source_format": "claude", "cwd": linux_alpha.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Audit billing rounding invariant BILLING_KEY_1"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Linux Day-7 divergent chapter LINUX_HEAD_D7"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        linux
            .run(
                &linux_alpha,
                &[
                    "record",
                    "--session",
                    linux_b2.to_str().unwrap(),
                    "--force",
                    "--json"
                ]
            )
            .status
            .success()
    );

    // Machine A packs Day-7 INCREMENTAL DELTA against `day0.receipt`!
    let day7_cbrain = xfer.join("day7.cbrain");
    let pack7 = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            day7_cbrain.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--base",
            day0_receipt.to_str().unwrap(),
            "--base-identity",
            mac_key.to_str().unwrap(),
            "--workspace-root",
            mac_dev.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        pack7.status.success(),
        "day7 delta pack failed: {}",
        err(&pack7)
    );
    let p7_j: serde_json::Value = serde_json::from_str(&out(&pack7)).unwrap();
    assert_eq!(p7_j["mode"], "delta");
    assert_eq!(
        p7_j["summary"]["snapshots_referenced_by_base"], 1,
        "Day-0 billing ch01 must NOT be re-encrypted in delta!"
    );
    assert_eq!(
        p7_j["summary"]["snapshots_included"], 1,
        "Only the new Day-7 ch02 must be included!"
    );
    assert!(p7_j["summary"]["tombstones_count"].as_u64().unwrap() >= 1);

    // Unpack Day-7 delta on Machine B!
    let unpack7 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day7_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(
        unpack7.status.success(),
        "day7 unpack failed: {}",
        err(&unpack7)
    );
    let u7: serde_json::Value = serde_json::from_str(&out(&unpack7)).unwrap();
    assert_eq!(u7["dry_masters_verified_from_base"], 1);
    assert_eq!(u7["dry_masters_installed"], 1);
    assert!(u7["tombstones_added"].as_u64().unwrap() >= 1);
    assert!(u7["core_fast_forwarded"].as_u64().unwrap() >= 1);
    assert!(u7["core_kept_local"].as_u64().unwrap() >= 1);
    assert!(u7["core_preserved_deletions"].as_u64().unwrap() >= 1);
    assert_eq!(u7["conflicts"].as_array().unwrap().len(), 1);

    // Verify exact Day-7 file states on Machine B:
    assert_eq!(
        fs::read_to_string(linux_alpha_mem.join("billing.md")).unwrap(),
        "# Billing\nInvariants v2 from Mac.\n"
    );
    assert_eq!(
        fs::read_to_string(&linux_beta_mem).unwrap(),
        "# Beta Memory\nLinux local improvement.\n"
    );
    assert!(
        !linux_alpha_mem.join("scratch.md").exists(),
        "local deletion must be preserved"
    );
    assert_eq!(
        fs::read_to_string(&linux_global_mem).unwrap(),
        "# Global Memory\nLinux Day-7 edit.\n"
    );
    // Conflict parked OUTSIDE active runtime discovery (no `.incoming.md` beside MEMORY.md)!
    assert!(!linux.claude_home.join("memory/MEMORY.incoming.md").exists());
    let parked_conflict = PathBuf::from(u7["conflicts"][0]["parked_path"].as_str().unwrap());
    assert!(parked_conflict.is_file());
    assert_eq!(
        fs::read_to_string(&parked_conflict).unwrap(),
        "# Global Memory\nMac Day-7 edit.\n"
    );

    // Verify BOTH divergent Day-7 heads survive & index in FTS5!
    let fts_mac = linux.run(&linux_alpha, &["search", "--all", "MAC_HEAD_D7", "--json"]);
    let fts_lin = linux.run(
        &linux_alpha,
        &["search", "--all", "LINUX_HEAD_D7", "--json"],
    );
    assert!(
        out(&fts_mac).contains("MAC_HEAD_D7"),
        "Mac divergent head missing from FTS5"
    );
    assert!(
        out(&fts_lin).contains("LINUX_HEAD_D7"),
        "Linux divergent head missing from FTS5"
    );

    // Verify replaying stale Day-0 pack AFTER Day-7 tombstone CANNOT resurrect purged conv!
    let linux_snaps = linux.home.join(".constant/snapshots/conv-to-purge");
    if linux_snaps.exists() {
        fs::remove_dir_all(&linux_snaps).unwrap();
    }
    let replay_stale = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            day0_cbrain.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(replay_stale.status.success());
    let rs_j: serde_json::Value = serde_json::from_str(&out(&replay_stale)).unwrap();
    assert!(rs_j["dry_masters_suppressed"].as_u64().unwrap() >= 1);
    assert!(
        !linux_snaps.exists(),
        "stale full pack replay must NOT resurrect tombstoned conversation!"
    );

    // Verify vetoed engram stayed Overruled across both Day-0 and Day-7!
    let engrams_raw = fs::read_to_string(linux.home.join(".constant/engrams.jsonl")).unwrap();
    assert!(engrams_raw.contains("\"overruled\""));
    assert!(engrams_raw.contains("Explicit user veto"));

    // -----------------------------------------------------------------------
    // 6. DAY 14 LATE CLONE (`gamma`) -> CALIBRATE ACTIVATES PARKED MEMORIES & ENGRAM!
    // -----------------------------------------------------------------------
    let linux_gamma = linux_code.join("gamma");
    clone_repo_with_origin(
        &mac_gamma,
        &linux_gamma,
        "https://github.com/acme/gamma.git",
        false,
    );

    let cal14 = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            linux_code.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(
        cal14.status.success(),
        "Day 14 calibrate failed: {}",
        err(&cal14)
    );
    let cal14_j: serde_json::Value = serde_json::from_str(&out(&cal14)).unwrap();
    assert_eq!(cal14_j["approved_count"], 1);
    assert_eq!(cal14_j["files_installed"], 1);
    assert_eq!(cal14_j["engrams_activated"], 1);

    let linux_gamma_mem = linux
        .claude_home
        .join("projects")
        .join(claude_slug(&linux_gamma))
        .join("memory/MEMORY.md");
    assert_eq!(
        fs::read_to_string(&linux_gamma_mem).unwrap(),
        "# Gamma Memory\nDay-14 late clone fact: GAMMA_42.\n"
    );
    let engrams_after_14 = fs::read_to_string(linux.home.join(".constant/engrams.jsonl")).unwrap();
    assert!(engrams_after_14.contains("Gamma engine must flush WAL before snapshot"));
    assert!(engrams_after_14.contains(&linux_gamma.display().to_string()));

    // Repeat Day 14 calibrate -> zero duplicate activation!
    let cal14_again = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            linux_code.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal14_again.status.success());
    let cal14_again_j: serde_json::Value = serde_json::from_str(&out(&cal14_again)).unwrap();
    assert_eq!(cal14_again_j["approved_count"], 0);
    assert_eq!(cal14_again_j["files_installed"], 0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn adversarial_controls_lightweight_forks_shallow_secrets_and_tx_recovery() {
    let root = tmpdir("adversarial");
    let mac = Machine::new(&root, "mac");
    let linux = Machine::new(&root, "linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    let key_path = xfer.join("linux.key");
    assert!(
        linux
            .run(
                &linux.home,
                &["brain", "keygen", "--out", key_path.to_str().unwrap()]
            )
            .status
            .success()
    );
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));

    // 1. CLI `--passphrase` arg is strictly forbidden!
    let bad_cli = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            xfer.join("x.cbrain").to_str().unwrap(),
            "--passphrase",
            "secret",
        ],
    );
    assert!(!bad_cli.status.success());
    assert!(err(&bad_cli).contains("argv"));

    // 2. Repo + secret-bearing hook script -> strict pack MUST fail; `--allow-partial` omits it with 0 bytes!
    let mac_repo = mac.home.join("dev/core-app");
    create_git_repo(
        &mac_repo,
        "https://github.com/acme/core-app.git",
        "main.rs",
        "fn main() {}\n",
    );
    let repo_mem = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_repo))
        .join("memory");
    fs::create_dir_all(&repo_mem).unwrap();
    fs::write(repo_mem.join("MEMORY.md"), "# Core App\nSafe memory.\n").unwrap();
    fs::create_dir_all(mac.claude_home.join("hooks")).unwrap();
    fs::write(
        mac.claude_home.join("hooks").join("leaky.sh"),
        "#!/bin/sh\nexport KEY=sk-ant-api03-LeakedHookSecret9876543210\n",
    )
    .unwrap();

    // Seal a Dry Master so we can also test `--no-snapshots`!
    let seed = xfer.join("seed.json");
    fs::write(
        &seed,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-light", "source_format": "claude", "cwd": mac_repo.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Lightweight test message"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ack"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        mac.run(&mac_repo, &["record", "--session", seed.to_str().unwrap()])
            .status
            .success()
    );

    let strict_out = xfer.join("strict.cbrain");
    let strict_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            strict_out.to_str().unwrap(),
            "--recipient-file",
            pub_path.to_str().unwrap(),
        ],
    );
    assert!(
        !strict_pack.status.success(),
        "strict pack MUST fail on secret-bearing hook script"
    );
    assert!(
        !strict_out.exists(),
        "failed strict pack must not leave archive behind"
    );

    // `--allow-partial --no-snapshots` succeeds, omits leaky hook, omits snapshots!
    let light_out = xfer.join("light.cbrain");
    let light_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            light_out.to_str().unwrap(),
            "--recipient-file",
            pub_path.to_str().unwrap(),
            "--no-snapshots",
            "--allow-partial",
            "--json",
        ],
    );
    assert!(
        light_pack.status.success(),
        "light partial pack failed: {}",
        err(&light_pack)
    );
    let lp_j: serde_json::Value = serde_json::from_str(&out(&light_pack)).unwrap();
    assert_eq!(lp_j["mode"], "without_snapshots");
    assert_eq!(lp_j["summary"]["snapshots_omitted_without_snapshots"], 1);

    // Unpack lightweight archive on Linux -> ZERO fake resumable trail rows!
    let u_light = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            light_out.to_str().unwrap(),
            "--identity",
            key_path.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(
        u_light.status.success(),
        "light unpack failed: {}",
        err(&u_light)
    );
    let ul_j: serde_json::Value = serde_json::from_str(&out(&u_light)).unwrap();
    assert_eq!(ul_j["trail_rows_added"], 0);
    assert_eq!(ul_j["trail_rows_skipped_without_snapshots"], 1);

    // 3. Adversarial Calibration: Fork (different origin) -> REFUSED by `--approve`!
    let scan_fork = linux.home.join("scan-fork");
    fs::create_dir_all(&scan_fork).unwrap();
    clone_repo_with_origin(
        &mac_repo,
        &scan_fork.join("core-app"),
        "https://github.com/evil-fork/core-app.git",
        false,
    );
    let cal_fork = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            scan_fork.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_fork.status.success());
    let cf_j: serde_json::Value = serde_json::from_str(&out(&cal_fork)).unwrap();
    assert_eq!(cf_j["approved_count"], 0, "fork must NEVER auto-approve!");
    assert_eq!(cf_j["candidates"][0]["match_kind"], "possible_fork");

    // 4. Adversarial Calibration: Shallow clone -> REFUSED by `--approve`!
    let scan_shallow = linux.home.join("scan-shallow");
    fs::create_dir_all(&scan_shallow).unwrap();
    clone_repo_with_origin(
        &mac_repo,
        &scan_shallow.join("core-app"),
        "https://github.com/acme/core-app.git",
        true,
    );
    let cal_shallow = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            scan_shallow.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_shallow.status.success());
    let cs_j: serde_json::Value = serde_json::from_str(&out(&cal_shallow)).unwrap();
    assert_eq!(
        cs_j["approved_count"], 0,
        "shallow clone must NEVER auto-approve!"
    );
    assert_eq!(cs_j["candidates"][0]["match_kind"], "shallow_clone");

    // 5. Adversarial Calibration: Duplicate independent clones -> REFUSED by `--approve`!
    let scan_dup = linux.home.join("scan-dup");
    fs::create_dir_all(&scan_dup).unwrap();
    clone_repo_with_origin(
        &mac_repo,
        &scan_dup.join("clone-a"),
        "https://github.com/acme/core-app.git",
        false,
    );
    clone_repo_with_origin(
        &mac_repo,
        &scan_dup.join("clone-b"),
        "https://github.com/acme/core-app.git",
        false,
    );
    let cal_dup = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            scan_dup.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_dup.status.success());
    let cd_j: serde_json::Value = serde_json::from_str(&out(&cal_dup)).unwrap();
    assert_eq!(
        cd_j["approved_count"], 0,
        "duplicate clones must NEVER auto-approve!"
    );
    assert_eq!(
        cd_j["candidates"][0]["match_kind"],
        "ambiguous_duplicate_clones"
    );

    // 6. Adversarial Calibration: Unresolved SSH host alias -> pending, then `--alias` resolves!
    let scan_ssh = linux.home.join("scan-ssh");
    fs::create_dir_all(&scan_ssh).unwrap();
    clone_repo_with_origin(
        &mac_repo,
        &scan_ssh.join("core-app"),
        "git@github-work:acme/core-app.git",
        false,
    );
    let cal_ssh1 = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            scan_ssh.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_ssh1.status.success());
    let cssh1: serde_json::Value = serde_json::from_str(&out(&cal_ssh1)).unwrap();
    assert_eq!(cssh1["approved_count"], 0);
    assert_eq!(cssh1["candidates"][0]["match_kind"], "ssh_alias_unresolved");

    let add_alias = linux.run(
        &linux.home,
        &["brain", "calibrate", "--alias", "github-work", "github.com"],
    );
    assert!(add_alias.status.success());
    let cal_ssh2 = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            scan_ssh.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_ssh2.status.success());
    let cssh2: serde_json::Value = serde_json::from_str(&out(&cal_ssh2)).unwrap();
    assert_eq!(
        cssh2["approved_count"], 1,
        "mapped SSH alias must now match & activate cleanly!"
    );

    // 7. Transaction Crash Recovery: rolls back our interrupted write, NEVER clobbers third-party edit!
    let tx_id = "crash-tx-001";
    let tx_dir = linux.home.join(".constant/brain/transactions").join(tx_id);
    let rb_dir = tx_dir.join("rollback");
    fs::create_dir_all(&rb_dir).unwrap();
    let file_ours = linux.home.join("ours.md");
    let file_third_party = linux.home.join("third-party.md");
    fs::write(&file_ours, "PROPOSED_BY_TX").unwrap();
    fs::write(&file_third_party, "THIRD_PARTY_EDIT_AFTER_CRASH").unwrap();
    let bak1 = rb_dir.join("op-0.bak");
    let bak2 = rb_dir.join("op-1.bak");
    fs::write(&bak1, "ORIGINAL_OURS").unwrap();
    fs::write(&bak2, "ORIGINAL_THIRD_PARTY").unwrap();

    let ours_proposed_sha = constant::brain::archive::hash_regular_file_no_follow(&file_ours)
        .unwrap()
        .0;
    let journal = constant::brain::unpack::TransactionJournal {
        schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
        transfer_id: tx_id.to_string(),
        archive_sha256: "deadbeef".to_string(),
        pack_id: "p0".to_string(),
        state: constant::brain::unpack::TxState::Applying,
        updated_at: "2026-12-16T00:00:00Z".to_string(),
        ops: vec![
            constant::brain::unpack::TxFileOp {
                op_index: 0,
                artifact_id: "a1".to_string(),
                dest_path: file_ours.display().to_string(),
                create_only: false,
                expected_preimage_sha256: None,
                proposed_native_sha256: ours_proposed_sha,
                backup_path: Some(bak1.display().to_string()),
                completed: true,
            },
            constant::brain::unpack::TxFileOp {
                op_index: 1,
                artifact_id: "a2".to_string(),
                dest_path: file_third_party.display().to_string(),
                create_only: false,
                expected_preimage_sha256: None,
                proposed_native_sha256:
                    "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                backup_path: Some(bak2.display().to_string()),
                completed: true,
            },
        ],
    };
    fs::write(
        tx_dir.join("journal.json"),
        serde_json::to_vec_pretty(&journal).unwrap(),
    )
    .unwrap();

    let recovered =
        constant::brain::unpack::recover_incomplete_transactions(&linux.home.join(".constant"))
            .unwrap();
    assert_eq!(recovered, 1);
    assert_eq!(fs::read_to_string(&file_ours).unwrap(), "ORIGINAL_OURS");
    assert_eq!(
        fs::read_to_string(&file_third_party).unwrap(),
        "THIRD_PARTY_EDIT_AFTER_CRASH",
        "rollback must NEVER overwrite a third-party edit!"
    );

    // 8. Missing Base Dependency on Delta Pack -> refuses activation loudly!
    //    Re-use `mac` (remove leaky hook so strict pack passes), build a full pack + receipt,
    //    delete the snapshot from Linux, then build a delta pack and verify Linux refuses it!
    fs::remove_file(mac.claude_home.join("hooks/leaky.sh")).unwrap();
    let full_out = xfer.join("full.cbrain");
    let full_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            full_out.to_str().unwrap(),
            "--recipient-file",
            pub_path.to_str().unwrap(),
        ],
    );
    assert!(
        full_pack.status.success(),
        "full pack failed: {}",
        err(&full_pack)
    );

    let mac_key = xfer.join("mac2.key");
    assert!(
        mac.run(
            &mac.home,
            &["brain", "keygen", "--out", mac_key.to_str().unwrap()]
        )
        .status
        .success()
    );
    let mac_pub = PathBuf::from(format!("{}.pub", mac_key.display()));
    let rec_file = xfer.join("full.receipt");
    let u_full = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            full_out.to_str().unwrap(),
            "--identity",
            key_path.to_str().unwrap(),
            "--trust",
            "--receipt-out",
            rec_file.to_str().unwrap(),
            "--receipt-recipient-file",
            mac_pub.to_str().unwrap(),
        ],
    );
    assert!(
        u_full.status.success(),
        "full unpack failed: {}",
        err(&u_full)
    );

    // Delete Linux's local snapshot so it's missing when the delta arrives!
    fs::remove_dir_all(linux.home.join(".constant/snapshots")).unwrap();

    let delta_out = xfer.join("delta-missing-base.cbrain");
    let d_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            delta_out.to_str().unwrap(),
            "--recipient-file",
            pub_path.to_str().unwrap(),
            "--base",
            rec_file.to_str().unwrap(),
            "--base-identity",
            mac_key.to_str().unwrap(),
        ],
    );
    assert!(
        d_pack.status.success(),
        "delta pack failed: {}",
        err(&d_pack)
    );

    let d_unpack = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            delta_out.to_str().unwrap(),
            "--identity",
            key_path.to_str().unwrap(),
            "--trust",
        ],
    );
    assert!(
        !d_unpack.status.success(),
        "delta unpack with missing base volume MUST fail loudly!"
    );
    assert!(err(&d_unpack).contains("missing or modified"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn claude_consistency_group_passphrase_env_and_custom_memory_collision() {
    let root = tmpdir("consistency");
    let mac = Machine::new(&root, "mac");
    let linux = Machine::new(&root, "linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // Machine A global Claude memory has a topic file + MEMORY.md
    let mac_mem = mac.claude_home.join("memory");
    fs::create_dir_all(&mac_mem).unwrap();
    fs::write(mac_mem.join("topic.md"), "# Topic\nVersion A-1\n").unwrap();
    fs::write(
        mac_mem.join("MEMORY.md"),
        "# Index\n- [topic](topic.md) v1\n",
    )
    .unwrap();

    // Two distinct repos on Machine A
    let r1 = mac.home.join("dev/repo-one");
    let r2 = mac.home.join("dev/repo-two");
    create_git_repo(
        &r1,
        "https://github.com/acme/repo-one.git",
        "a.rs",
        "fn a() {}\n",
    );
    create_git_repo(
        &r2,
        "https://github.com/acme/repo-two.git",
        "b.rs",
        "fn b() {}\n",
    );
    for (r, label) in [(&r1, "ONE"), (&r2, "TWO")] {
        let pm = mac
            .claude_home
            .join("projects")
            .join(claude_slug(r))
            .join("memory");
        fs::create_dir_all(&pm).unwrap();
        fs::write(pm.join("MEMORY.md"), format!("# {label}\n")).unwrap();
    }

    // Pack using `--passphrase-env` (low test work factor via CONSTANT_BRAIN_SCRYPT_LOG_N=12)
    let p1_path = xfer.join("p1.cbrain");
    let pack1 = Command::new(BIN)
        .args([
            "brain",
            "pack",
            "--out",
            p1_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--json",
        ])
        .current_dir(&mac.home)
        .env("HOME", &mac.home)
        .env("CODEX_HOME", &mac.codex_home)
        .env("CLAUDE_HOME", &mac.claude_home)
        .env("CLAUDE_CONFIG_DIR", &mac.claude_home)
        .env("CONSTANT_GEMINI_HOME", &mac.gemini_home)
        .env("XDG_CONFIG_HOME", mac.home.join(".config"))
        .env("XDG_DATA_HOME", &mac.xdg_data)
        .env("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")
        .env("CONSTANT_BRAIN_SCRYPT_LOG_N", "12")
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(
        pack1.status.success(),
        "passphrase-env pack failed: {}",
        err(&pack1)
    );

    // Unpack p1 on Linux using `--passphrase-env`
    let unpack1 = Command::new(BIN)
        .args([
            "brain",
            "unpack",
            p1_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--trust",
            "--json",
        ])
        .current_dir(&linux.home)
        .env("HOME", &linux.home)
        .env("CODEX_HOME", &linux.codex_home)
        .env("CLAUDE_HOME", &linux.claude_home)
        .env("CLAUDE_CONFIG_DIR", &linux.claude_home)
        .env("CONSTANT_GEMINI_HOME", &linux.gemini_home)
        .env("XDG_CONFIG_HOME", linux.home.join(".config"))
        .env("XDG_DATA_HOME", &linux.xdg_data)
        .env("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(
        unpack1.status.success(),
        "passphrase-env unpack failed: {}",
        err(&unpack1)
    );

    // Day-7 consistency group test: BOTH Mac and Linux edit `topic.md`, while ONLY Mac edits `MEMORY.md`!
    // Because `topic.md` conflicts, `MEMORY.md` in the same consistency group MUST ALSO be parked!
    fs::write(mac_mem.join("topic.md"), "# Topic\nVersion A-2\n").unwrap();
    fs::write(
        mac_mem.join("MEMORY.md"),
        "# Index\n- [topic](topic.md) v2-from-mac\n",
    )
    .unwrap();
    fs::write(
        linux.claude_home.join("memory/topic.md"),
        "# Topic\nVersion B-2\n",
    )
    .unwrap();

    let p2_path = xfer.join("p2.cbrain");
    let pack2 = Command::new(BIN)
        .args([
            "brain",
            "pack",
            "--out",
            p2_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--json",
        ])
        .current_dir(&mac.home)
        .env("HOME", &mac.home)
        .env("CODEX_HOME", &mac.codex_home)
        .env("CLAUDE_HOME", &mac.claude_home)
        .env("CLAUDE_CONFIG_DIR", &mac.claude_home)
        .env("CONSTANT_GEMINI_HOME", &mac.gemini_home)
        .env("XDG_CONFIG_HOME", mac.home.join(".config"))
        .env("XDG_DATA_HOME", &mac.xdg_data)
        .env("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")
        .env("CONSTANT_BRAIN_SCRYPT_LOG_N", "12")
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(pack2.status.success());

    let unpack2 = Command::new(BIN)
        .args([
            "brain",
            "unpack",
            p2_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--trust",
            "--json",
        ])
        .current_dir(&linux.home)
        .env("HOME", &linux.home)
        .env("CODEX_HOME", &linux.codex_home)
        .env("CLAUDE_HOME", &linux.claude_home)
        .env("CLAUDE_CONFIG_DIR", &linux.claude_home)
        .env("CONSTANT_GEMINI_HOME", &linux.gemini_home)
        .env("XDG_CONFIG_HOME", linux.home.join(".config"))
        .env("XDG_DATA_HOME", &linux.xdg_data)
        .env("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(unpack2.status.success());
    let u2: serde_json::Value = serde_json::from_str(&out(&unpack2)).unwrap();
    assert_eq!(
        u2["conflicts"].as_array().unwrap().len(),
        2,
        "both topic.md AND MEMORY.md must be parked as a consistency group: {u2}"
    );
    assert_eq!(
        fs::read_to_string(linux.claude_home.join("memory/MEMORY.md")).unwrap(),
        "# Index\n- [topic](topic.md) v1\n",
        "MEMORY.md must stay at v1 when its topic file conflicted"
    );

    // Custom shared `autoMemoryDirectory` collision blocks automatic calibration!
    let shared_dir = linux.home.join("shared-claude-mem");
    fs::create_dir_all(&shared_dir).unwrap();
    fs::create_dir_all(&linux.claude_home).unwrap();
    fs::write(
        linux.claude_home.join("settings.json"),
        serde_json::json!({ "autoMemoryDirectory": shared_dir.display().to_string() }).to_string(),
    )
    .unwrap();
    let lcode = linux.home.join("code");
    fs::create_dir_all(&lcode).unwrap();
    clone_repo_with_origin(
        &r1,
        &lcode.join("repo-one"),
        "https://github.com/acme/repo-one.git",
        false,
    );
    clone_repo_with_origin(
        &r2,
        &lcode.join("repo-two"),
        "https://github.com/acme/repo-two.git",
        false,
    );

    let cal_col = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            lcode.to_str().unwrap(),
            "--approve",
            "--json",
        ],
    );
    assert!(cal_col.status.success());
    let cc_j: serde_json::Value = serde_json::from_str(&out(&cal_col)).unwrap();
    assert_eq!(
        cc_j["approved_count"], 0,
        "custom autoMemoryDirectory collision MUST block automatic activation!"
    );
    assert!(
        cc_j["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["match_kind"] == "claude_memory_collision")
    );

    // `constant brain status --json` works read-only and accounts for pending scopes & conflicts!
    let status = linux.run(&linux.home, &["brain", "status", "--json"]);
    assert!(status.status.success());
    let st_j: serde_json::Value = serde_json::from_str(&out(&status)).unwrap();
    assert_eq!(st_j["pending_scopes"].as_array().unwrap().len(), 2);
    assert_eq!(st_j["conflict_transfers"].as_array().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&root);
}
