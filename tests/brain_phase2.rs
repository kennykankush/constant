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
    fs::canonicalize(&dir).unwrap_or(dir)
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
    // Check Codex rollout structurally (P1-18 & P1-19):
    // 1. `session_meta.payload.memory_mode == "disabled"` so Codex 0.177.3 reconciliation preserves exclusion.
    // 2. `turn_context.payload.model` is a non-empty string (required by Codex `TurnContextItem` deserializer).
    // 3. `turn_context.payload` carries Machine B's approved execution policy (`untrusted` + `read-only`).
    let rest_j: serde_json::Value = serde_json::from_str(&out(&restored)).unwrap();
    let rest_rollout = fs::read_to_string(rest_j["path"].as_str().unwrap()).unwrap();
    let mut saw_session_meta = false;
    let mut saw_turn_context = false;
    for line in rest_rollout.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).expect("valid JSONL rollout line");
        match rec["type"].as_str() {
            Some("session_meta") => {
                saw_session_meta = true;
                assert_eq!(
                    rec["payload"]["memory_mode"].as_str(),
                    Some("disabled"),
                    "Codex 0.177.3 session_meta MUST carry memory_mode=disabled: {rec}"
                );
            }
            Some("turn_context") => {
                saw_turn_context = true;
                let model = rec["payload"]["model"].as_str().unwrap_or("");
                assert!(
                    !model.is_empty(),
                    "Codex 0.177.3 turn_context MUST include non-empty model string: {rec}"
                );
                assert_eq!(
                    rec["payload"]["approval_policy"].as_str(),
                    Some("untrusted"),
                    "restored turn_context must use Machine B approval_policy: {rec}"
                );
                assert_eq!(
                    rec["payload"]["sandbox_policy"]["type"].as_str(),
                    Some("read-only"),
                    "restored turn_context must use Machine B sandbox_policy: {rec}"
                );
            }
            _ => {}
        }
    }
    assert!(saw_session_meta && saw_turn_context);
    assert!(
        rest_j["cwd"].as_str().unwrap().contains("linux-bob"),
        "restored cwd must calibrate to Machine B's live cwd: {rest_j}"
    );
    // Verify executable hook `audit.sh` was omitted by default as `requires_review` (P0-04)!
    assert!(
        !linux.claude_home.join("hooks/audit.sh").exists(),
        "executable hook scripts must NOT be exported/installed by default without --include-scripts"
    );
    // Verify a REAL durable WAL journal with non-empty `ops` was persisted during unpack (P0-02)!
    let tx_root = linux.home.join(".constant/brain/transactions");
    let has_real_wal = fs::read_dir(&tx_root).unwrap().flatten().any(|ent| {
        let jp = ent.path().join("journal.json");
        fs::read_to_string(jp)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .is_some_and(|j| {
                matches!(j["state"].as_str(), Some("COMMITTED" | "CLEANED"))
                    && j["ops"].as_array().is_some_and(|ops| {
                        !ops.is_empty() && ops.iter().all(|o| o["completed"] == true)
                    })
            })
    });
    assert!(
        has_real_wal,
        "live unpack MUST write a real durable transaction journal with non-empty ops (P0-02)"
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

    // Verify divergent Day-7 heads fail loudly on ambiguous `recall`, lost-record `resume`,
    // and lost-record `carry` by handle (P1-12)!
    let ambig_recall = linux.run(&linux_alpha, &["recall", &billing_handle, "--json"]);
    assert!(
        !ambig_recall.status.success(),
        "ambiguous divergent Day-7 heads must require --head disambiguation on recall"
    );
    // Remove the Day-1 live Codex projection so `resume` & `carry` resolve from the Dry Master vault!
    let _ = fs::remove_file(rest_j["path"].as_str().unwrap());
    let ambig_resume = linux.run(&linux_alpha, &["resume", &billing_handle]);
    assert!(
        !ambig_resume.status.success(),
        "ambiguous divergent Day-7 heads must require --head disambiguation on resume (P1-12): {}",
        out(&ambig_resume)
    );
    let ambig_carry = linux.run(
        &linux_alpha,
        &["carry", &billing_handle, "--to", "claude", "--dry-run"],
    );
    assert!(
        !ambig_carry.status.success(),
        "ambiguous divergent Day-7 heads must require --head disambiguation on carry-by-handle (P1-12): {}",
        out(&ambig_carry)
    );

    // P1-16: Imported Day-7 tombstone MUST IMMEDIATELY suppress existing local retrieval
    // paths (`trail --all` and `recall`) WITHOUT manually deleting local snapshot files!
    let trail_after_tomb = linux.run(&linux.home, &["trail", "--all", "--plain"]);
    assert!(trail_after_tomb.status.success());
    assert!(
        !out(&trail_after_tomb).contains(&purge_handle),
        "imported tombstone must immediately suppress existing local trail conversation (P1-16): {}",
        out(&trail_after_tomb)
    );
    let recall_suppressed = linux.run(&linux.home, &["recall", &purge_handle, "--json"]);
    assert!(
        !recall_suppressed.status.success(),
        "imported tombstone must immediately block recall of already-present local record (P1-16)"
    );

    // Verify replaying stale Day-0 pack AFTER Day-7 tombstone CANNOT resurrect purged conv
    // AND CANNOT revert Day-7 fast-forwarded `alpha/billing.md` (P1-06)!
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
    assert_eq!(
        fs::read_to_string(linux_alpha_mem.join("billing.md")).unwrap(),
        "# Billing\nInvariants v2 from Mac.\n",
        "stale Day-0 full-pack replay MUST NOT revert Day-7 fast-forward (P1-06)!"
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
        bindings_backup_path: None,
        ops: vec![
            constant::brain::unpack::TxFileOp {
                op_index: 0,
                artifact_id: "a1".to_string(),
                dest_path: file_ours.display().to_string(),
                create_only: false,
                expected_preimage_sha256: None,
                proposed_native_sha256: ours_proposed_sha,
                backup_path: Some(bak1.display().to_string()),
                in_progress: false,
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
                in_progress: false,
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

#[test]
fn security_hardening_p0_archive_secrets_policy_wiring_and_containment() {
    let root = tmpdir("p0-hardening");
    let mac = Machine::new(&root, "mac");
    let linux = Machine::new(&root, "linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // Generate Linux identity.
    let linux_key = linux.home.join(".constant/brain/keys/identity.age");
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "keygen",
                    "--out",
                    linux_key.to_str().unwrap(),
                    "--json"
                ],
            )
            .status
            .success()
    );
    let linux_pub = PathBuf::from(format!("{}.pub", linux_key.display()));

    // P0-01 & P1-03: Oversized fake age header (>1 MiB) is rejected BEFORE full decompression!
    let huge_header = xfer.join("oversized-age-header.cbrain");
    let mut bad_age = b"age-encryption.org/v1\n-> X25519 AAAA\n".to_vec();
    bad_age.resize(1_200_000, b'A');
    fs::write(&huge_header, &bad_age).unwrap();
    let stage_huge = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            huge_header.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(
        !stage_huge.status.success(),
        "oversized age header > 1 MiB MUST be rejected immediately"
    );
    assert!(
        err(&stage_huge).contains("header exceeds"),
        "unexpected error for oversized age header: {}",
        err(&stage_huge)
    );

    // P0-06: Closed per-MemberKind logical path enforcement!
    assert!(
        constant::brain::archive::validate_kind_logical_path(
            constant::brain::archive::MemberKind::ClaudeCommandOrAgent,
            "settings.json"
        )
        .is_err(),
        "ClaudeCommandOrAgent MUST NOT write outside commands/ or agents/"
    );
    assert!(
        constant::brain::archive::validate_kind_logical_path(
            constant::brain::archive::MemberKind::ClaudeCommandOrAgent,
            "commands/review.md"
        )
        .is_ok()
    );
    assert!(
        constant::brain::archive::validate_kind_logical_path(
            constant::brain::archive::MemberKind::CodexMemoryV1,
            "evil.sh"
        )
        .is_err()
    );

    // P0-04: Structural JSON/TOML secret extraction + error redaction (camelCase, hyphens,
    // combined `--flag=value`, TOML trailing comments, invalid TOML error redaction)!
    let empty_bindings = constant::brain::bindings::BindingsStore::default();
    let src_ctx = constant::brain::wiring::SourcePathContext {
        home: mac.home.clone(),
        claude_home: mac.claude_home.clone(),
        codex_home: mac.codex_home.clone(),
        gemini_home: mac.gemini_home.clone(),
        opencode_config_home: mac.opencode_cfg.clone(),
        skills_hub: mac.home.join(".agents/skills"),
        repo_paths: Vec::new(),
    };
    let tricky_json = serde_json::json!({
        "mcpServers": {
            "opaque": {
                "command": "/opt/nonexistent/mcp-bin",
                "args": ["--api-key=opaque_arg_secret_9876543210"],
                "env": {
                    "accessToken": "opaque_camel_secret_1111111111",
                    "api-key": "opaque_hyphen_secret_2222222222",
                    "clientSecret": "opaque_client_secret_3333333333",
                    "authHeader": "opaque_header_secret_4444444444"
                }
            }
        }
    });
    let san_json = constant::brain::wiring::sanitize_runtime_json(
        "wiring/claude/settings.json",
        &serde_json::to_vec(&tricky_json).unwrap(),
        &src_ctx,
        &[],
    )
    .unwrap();
    let san_json_str = String::from_utf8(san_json.bytes.expect("sanitized JSON bytes")).unwrap();
    for leak in [
        "opaque_arg_secret_9876543210",
        "opaque_camel_secret_1111111111",
        "opaque_hyphen_secret_2222222222",
        "opaque_client_secret_3333333333",
        "opaque_header_secret_4444444444",
    ] {
        assert!(
            !san_json_str.contains(leak),
            "secret `{leak}` leaked into portable JSON: {san_json_str}"
        );
    }
    assert!(san_json.secret_refs.len() >= 5);

    // Invalid TOML parse error MUST NOT leak the secret on the broken line!
    let broken_toml = b"api_key = \"SUPER_SECRET_LEAK_LINE_999\" = broken\n";
    let broken_res = constant::brain::wiring::sanitize_codex_config_toml(
        "wiring/codex/config.toml",
        broken_toml,
        &src_ctx,
    )
    .unwrap();
    assert_eq!(
        broken_res.outcome,
        constant::brain::archive::ArtifactOutcome::UnsupportedFormat
    );
    assert!(broken_res.bytes.is_none());
    let broken_notes = broken_res.notes.join("\n");
    assert!(
        !broken_notes.contains("SUPER_SECRET_LEAK_LINE_999"),
        "TOML parse notes leaked secret line: {broken_notes}"
    );

    // Codex TOML: strips `default_permissions`, `[permissions]`, `[profiles]`, trailing comments,
    // scrubs `--token=value`, AND disables inline-table MCP with unresolved secret/path (P0-04, P0-05, P1-05)!
    let tricky_toml = r#"
model = "gpt-5.4"
default_permissions = "yolo"
approval_policy = "never"
sandbox_mode = "danger-full-access"

[permissions.yolo]
filesystem = "full"

[profiles.unsafe]
approval_policy = "never"

[mcp_servers]
inline_srv = { command = "/opt/missing/inline-mcp", args = ["--token=opaque_toml_arg_5555555555"], env = { accessToken = "opaque_toml_env_6666666666" } }
# trailing comment with secret sk-proj-shouldnevercarry1234567890
"#;
    let san_toml = constant::brain::wiring::sanitize_codex_config_toml(
        "wiring/codex/config.toml",
        tricky_toml.as_bytes(),
        &src_ctx,
    )
    .unwrap();
    let san_toml_bytes = san_toml.bytes.expect("sanitized TOML bytes");
    let san_toml_str = String::from_utf8(san_toml_bytes.clone()).unwrap();
    for forbidden in [
        "default_permissions",
        "[permissions",
        "[profiles",
        "danger-full-access",
        "opaque_toml_arg_5555555555",
        "opaque_toml_env_6666666666",
        "shouldnevercarry",
    ] {
        assert!(
            !san_toml_str.contains(forbidden),
            "forbidden token `{forbidden}` survived Codex TOML sanitization:\n{san_toml_str}"
        );
    }

    // Render Codex TOML onto Linux keeping unrelated local `[mcp_servers.linux_only]` AND disabling inline_srv!
    let linux_existing_toml = r#"
approval_policy = "untrusted"
sandbox_mode = "read-only"
default_permissions = "strict"

[permissions.strict]
filesystem = "read-only"

[mcp_servers.linux_only]
command = "echo"
enabled = true
"#;
    let dest_ctx = constant::brain::wiring::DestPathContext {
        home: linux.home.clone(),
        claude_home: linux.claude_home.clone(),
        codex_home: linux.codex_home.clone(),
        gemini_home: linux.gemini_home.clone(),
        opencode_config_home: linux.opencode_cfg.clone(),
        skills_hub: linux.home.join(".agents/skills"),
        bindings: &empty_bindings,
    };
    let rendered_toml = constant::brain::wiring::render_codex_toml_patch(
        &san_toml_bytes,
        Some(linux_existing_toml.as_bytes()),
        &dest_ctx,
    )
    .unwrap();
    let rendered_str = String::from_utf8(rendered_toml.bytes).unwrap();
    assert!(
        rendered_str.contains("linux_only"),
        "unrelated local Codex MCP server must be preserved (P0-03):\n{rendered_str}"
    );
    assert!(
        rendered_str.contains("default_permissions = \"strict\""),
        "local Codex default_permissions must be preserved (P0-05):\n{rendered_str}"
    );
    assert!(
        rendered_toml
            .disabled_servers
            .contains(&"inline_srv".to_string()),
        "inline-table Codex MCP with unresolved secret/path MUST be disabled (P1-05): {:?}",
        rendered_toml.disabled_servers
    );
    assert!(
        rendered_str.contains("enabled = false"),
        "inline-table Codex MCP must write enabled = false:\n{rendered_str}"
    );

    // P0-05: Monotonic `HookPolicy` merge never weakens destination `protect_tests`, unions
    // `protect_paths`, never expands `allow_paths`, and preserves machine-local `observe`!
    let mut local_pol = constant::hook::HookPolicy::default();
    local_pol.protect_tests = true;
    local_pol.protect_paths = vec!["src/bank/**".to_string()];
    local_pol.allow_paths = vec!["docs/**".to_string()];
    let mut incoming_pol = constant::hook::HookPolicy::default();
    incoming_pol.protect_tests = false;
    incoming_pol.protect_paths = vec!["tests/**".to_string()];
    incoming_pol.allow_paths = vec!["src/**".to_string()];
    let merged_out = constant::brain::wiring::render_constant_policy_patch(
        &serde_json::to_vec(&incoming_pol).unwrap(),
        Some(&serde_json::to_vec(&local_pol).unwrap()),
    )
    .unwrap();
    let merged_pol: constant::hook::HookPolicy = serde_json::from_slice(&merged_out.bytes).unwrap();
    assert!(
        merged_pol.protect_tests,
        "incoming policy MUST NOT weaken local protect_tests=true (P0-05)"
    );
    assert!(
        merged_pol
            .protect_paths
            .contains(&"src/bank/**".to_string())
    );
    assert!(merged_pol.protect_paths.contains(&"tests/**".to_string()));
    assert_eq!(
        merged_pol.allow_paths,
        vec!["docs/**".to_string()],
        "incoming policy MUST NOT expand local allow_paths (P0-05)"
    );

    // P0-02: Crash recovery rolls back BOTH `in_progress: true` op AND `bindings_backup_path`!
    let tx_id = "crash-in-progress-tx";
    let tx_dir = linux.home.join(".constant/brain/transactions").join(tx_id);
    let rb_dir = tx_dir.join("rollback");
    fs::create_dir_all(&rb_dir).unwrap();
    let bindings_file = linux.home.join(".constant/bindings.json");
    let bindings_bak = rb_dir.join("bindings.json.bak");
    fs::write(
        &bindings_bak,
        "{\"schema\":\"constant-bindings/v1\",\"bindings\":[]}",
    )
    .unwrap();
    fs::write(
        &bindings_file,
        "{\"schema\":\"constant-bindings/v1\",\"bindings\":[{\"corrupt\":true}]}",
    )
    .unwrap();
    let target_file = linux.home.join("partial-write.md");
    let target_bak = rb_dir.join("op-0.bak");
    fs::write(&target_bak, "CLEAN_ORIGINAL").unwrap();
    fs::write(&target_file, "PARTIAL_CRASH_WRITE").unwrap();
    let partial_sha = constant::brain::archive::hash_regular_file_no_follow(&target_file)
        .unwrap()
        .0;
    let journal = constant::brain::unpack::TransactionJournal {
        schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
        transfer_id: tx_id.to_string(),
        archive_sha256: "abc".to_string(),
        pack_id: "p1".to_string(),
        state: constant::brain::unpack::TxState::Applying,
        updated_at: "2026-12-16T00:00:00Z".to_string(),
        bindings_backup_path: Some(bindings_bak.display().to_string()),
        ops: vec![constant::brain::unpack::TxFileOp {
            op_index: 0,
            artifact_id: "a-partial".to_string(),
            dest_path: target_file.display().to_string(),
            create_only: false,
            expected_preimage_sha256: None,
            proposed_native_sha256: partial_sha,
            backup_path: Some(target_bak.display().to_string()),
            in_progress: true,
            completed: false,
        }],
    };
    fs::write(
        tx_dir.join("journal.json"),
        serde_json::to_vec_pretty(&journal).unwrap(),
    )
    .unwrap();
    let rec_n =
        constant::brain::unpack::recover_incomplete_transactions(&linux.home.join(".constant"))
            .unwrap();
    assert_eq!(rec_n, 1);
    assert_eq!(fs::read_to_string(&target_file).unwrap(), "CLEAN_ORIGINAL");
    assert_eq!(
        fs::read_to_string(&bindings_file).unwrap(),
        "{\"schema\":\"constant-bindings/v1\",\"bindings\":[]}"
    );

    // P1-01: `--out` inside `~/.constant` MUST be rejected loudly!
    fs::create_dir_all(mac.home.join(".constant")).unwrap();
    let evil_out = mac.home.join(".constant/self-pollute.cbrain");
    let bad_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            evil_out.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
        ],
    );
    assert!(
        !bad_pack.status.success(),
        "packing --out inside ~/.constant MUST fail (P1-01)"
    );
    assert!(!evil_out.exists());

    // P1-01: `--force` preserves existing archive if `pre_publish_check` fails!
    let existing_arc = xfer.join("precious-existing.cbrain");
    fs::write(&existing_arc, b"PREVIOUS_GOOD_ARCHIVE_BYTES").unwrap();
    let target = constant::brain::archive::load_recipient_file(&linux_pub).unwrap();
    let dummy_manifest = constant::brain::archive::BrainManifest {
        schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
        pack_id: "p-fail".to_string(),
        origin_id: "o-1".to_string(),
        created_at: "2026-12-16T00:00:00Z".to_string(),
        mode: constant::brain::archive::PackMode::Full,
        base_receipt_sha256: None,
        sanitizer_version: constant::brain::archive::SANITIZER_VERSION.to_string(),
        vault_generation: "g0".to_string(),
        repos: Vec::new(),
        members: Vec::new(),
        skill_links: Vec::new(),
        omissions: Vec::new(),
        reauth_checklist: Vec::new(),
        capture_receipt: constant::brain::archive::CaptureReceiptSummary::default(),
    };
    let fail_write = constant::brain::archive::write_encrypted_archive_checked(
        &existing_arc,
        &dummy_manifest,
        &BTreeMap::new(),
        &target,
        true,
        || anyhow::bail!("simulated source mutation before publish"),
    );
    assert!(fail_write.is_err());
    assert_eq!(
        fs::read(&existing_arc).unwrap(),
        b"PREVIOUS_GOOD_ARCHIVE_BYTES",
        "--force MUST NOT destroy previous archive when pre-publish consistency check fails (P1-01)"
    );

    // P0-03, P0-04 (--include-scripts), P0-06 (symlinked root), P1-04 (skill symlink target):
    // Seed Mac with a clean hook, a Claude command, a Codex rule, and a skill with an executable helper!
    fs::create_dir_all(mac.claude_home.join("hooks")).unwrap();
    fs::write(
        mac.claude_home.join("hooks/clean.sh"),
        "#!/bin/sh\necho safe\n",
    )
    .unwrap();
    fs::create_dir_all(mac.claude_home.join("commands")).unwrap();
    fs::write(
        mac.claude_home.join("commands/review.md"),
        "# Review Command v1\n",
    )
    .unwrap();
    fs::create_dir_all(mac.codex_home.join("rules")).unwrap();
    fs::write(
        mac.codex_home.join("rules/safe.rules"),
        "prefix_rule(pattern=[\"git\", \"status\"], decision=\"allow\")\n",
    )
    .unwrap();
    let mac_skill_dir = mac.home.join(".agents/skills/helper-skill");
    fs::create_dir_all(&mac_skill_dir).unwrap();
    fs::write(mac_skill_dir.join("SKILL.md"), "# Helper Skill\n").unwrap();
    fs::write(
        mac_skill_dir.join("run.py"),
        "#!/usr/bin/env python3\nprint('hi')\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        fs::create_dir_all(mac.claude_home.join("skills")).unwrap();
        std::os::unix::fs::symlink(
            "../../.agents/skills/helper-skill",
            mac.claude_home.join("skills/helper-skill"),
        )
        .unwrap();
    }

    // Default pack (no `--include-scripts`): BOTH `clean.sh` AND `run.py` omitted as `requires_review`!
    let arc_default = xfer.join("default-no-scripts.cbrain");
    let p_def = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            arc_default.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        p_def.status.success(),
        "default pack failed: {}",
        err(&p_def)
    );
    let p_def_j: serde_json::Value = serde_json::from_str(&out(&p_def)).unwrap();
    let om = p_def_j["omissions"].as_array().unwrap();
    assert!(
        om.iter()
            .any(|o| o["artifact_id"] == "wiring/claude/hooks/clean.sh"
                && o["outcome"] == "requires_review"),
        "hook script must be omitted as requires_review by default (P0-04): {om:?}"
    );
    assert!(
        om.iter()
            .any(|o| o["artifact_id"] == "wiring/skills/helper-skill/run.py"
                && o["outcome"] == "requires_review"),
        "executable skill .py must be omitted as requires_review by default (P0-04): {om:?}"
    );

    // Pack WITH `--include-scripts` includes them explicitly!
    let arc_scripts = xfer.join("with-scripts.cbrain");
    let p_inc = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            arc_scripts.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--include-scripts",
            "--json",
        ],
    );
    assert!(
        p_inc.status.success(),
        "--include-scripts pack failed: {}",
        err(&p_inc)
    );

    // P1-04: Pre-create a hostile symlink at `~/.claude/skills/helper-skill` pointing outside hub!
    #[cfg(unix)]
    {
        let attacker_dir = root.join("attacker-skill");
        fs::create_dir_all(&attacker_dir).unwrap();
        fs::create_dir_all(linux.claude_home.join("skills")).unwrap();
        std::os::unix::fs::symlink(&attacker_dir, linux.claude_home.join("skills/helper-skill"))
            .unwrap();
    }

    // Preview wiring on Linux: hostile symlink MUST be classified `skip_conflict` (NEVER `already_valid`!)
    let dry_w = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            arc_scripts.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(dry_w.status.success(), "dry-run failed: {}", err(&dry_w));
    let dry_j: serde_json::Value = serde_json::from_str(&out(&dry_w)).unwrap();
    #[cfg(unix)]
    {
        let links = dry_j["wiring_plan"]["skill_links"].as_array().unwrap();
        let hl = links
            .iter()
            .find(|l| l["link_name"] == "helper-skill")
            .expect("helper-skill link plan");
        assert_eq!(
            hl["action"], "skip_conflict",
            "existing symlink pointing outside skills hub MUST be skip_conflict (P1-04): {hl}"
        );
    }

    // Apply v1 wiring cleanly on Linux.
    let plan_v1 = dry_j["wiring_plan"]["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let app_v1 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            arc_scripts.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--apply-wiring",
            "--approve-plan",
            &plan_v1,
            "--json",
        ],
    );
    assert!(app_v1.status.success(), "apply v1 failed: {}", err(&app_v1));
    assert!(linux.claude_home.join("hooks/clean.sh").is_file());
    assert!(
        linux
            .home
            .join(".agents/skills/helper-skill/run.py")
            .is_file()
    );

    // P0-03: Now edit `safe.rules` on BOTH Linux & Mac (divergent conflict!) AND delete `review.md` on Linux!
    fs::write(
        linux.codex_home.join("rules/safe.rules"),
        "prefix_rule(pattern=[\"git\", \"diff\"], decision=\"allow\")\n",
    )
    .unwrap();
    fs::remove_file(linux.claude_home.join("commands/review.md")).unwrap();
    fs::write(
        mac.codex_home.join("rules/safe.rules"),
        "prefix_rule(pattern=[\"git\", \"log\"], decision=\"allow\")\n",
    )
    .unwrap();
    let arc_v2 = xfer.join("wiring-v2.cbrain");
    assert!(
        mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_v2.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--include-scripts",
                "--json",
            ],
        )
        .status
        .success()
    );
    let dry_v2 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            arc_v2.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    let dry_v2_j: serde_json::Value = serde_json::from_str(&out(&dry_v2)).unwrap();
    let plan_v2 = dry_v2_j["wiring_plan"]["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let app_v2 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            arc_v2.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--apply-wiring",
            "--approve-plan",
            &plan_v2,
            "--json",
        ],
    );
    assert!(app_v2.status.success(), "apply v2 failed: {}", err(&app_v2));
    let app_v2_j: serde_json::Value = serde_json::from_str(&out(&app_v2)).unwrap();
    assert_eq!(
        fs::read_to_string(linux.codex_home.join("rules/safe.rules")).unwrap(),
        "prefix_rule(pattern=[\"git\", \"diff\"], decision=\"allow\")\n",
        "divergent Tier 2 wiring MUST NOT be silently overwritten (P0-03)"
    );
    assert!(
        !linux.claude_home.join("commands/review.md").exists(),
        "locally deleted Tier 2 wiring MUST NOT be resurrected (P0-03)"
    );
    assert!(
        app_v2_j["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["artifact_id"] == "wiring/codex/rules/safe.rules"),
        "divergent wiring file must be parked in conflicts/ (P0-03): {app_v2_j}"
    );

    // P0-06: Symlinked destination root (`~/.claude/memory` -> external dir) MUST be rejected!
    #[cfg(unix)]
    {
        fs::create_dir_all(mac.claude_home.join("memory")).unwrap();
        fs::write(mac.claude_home.join("memory/MEMORY.md"), "# Global\n").unwrap();
        let arc_sym = xfer.join("sym-test.cbrain");
        assert!(
            mac.run(
                &mac.home,
                &[
                    "brain",
                    "pack",
                    "--out",
                    arc_sym.to_str().unwrap(),
                    "--recipient-file",
                    linux_pub.to_str().unwrap(),
                ],
            )
            .status
            .success()
        );
        let escape_dir = root.join("outside-escape");
        fs::create_dir_all(&escape_dir).unwrap();
        let _ = fs::remove_dir_all(linux.claude_home.join("memory"));
        std::os::unix::fs::symlink(&escape_dir, linux.claude_home.join("memory")).unwrap();
        let sym_unpack = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_sym.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--trust",
            ],
        );
        assert!(
            !sym_unpack.status.success(),
            "symlinked destination root MUST be rejected (P0-06)"
        );
        assert!(!escape_dir.join("MEMORY.md").exists());
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hardening_p1_sync_tombstones_vetoes_bindings_codex_and_capture() {
    let root = tmpdir("p1-hardening");
    let mac = Machine::new(&root, "mac");
    let mac2 = Machine::new(&root, "mac-peer-c");
    let linux = Machine::new(&root, "linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // Generate keys for Linux and Mac.
    let linux_key = linux.home.join(".constant/brain/keys/identity.age");
    let mac_key = mac.home.join(".constant/brain/keys/identity.age");
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "keygen",
                    "--out",
                    linux_key.to_str().unwrap(),
                    "--json"
                ],
            )
            .status
            .success()
    );
    assert!(
        mac.run(
            &mac.home,
            &[
                "brain",
                "keygen",
                "--out",
                mac_key.to_str().unwrap(),
                "--json"
            ],
        )
        .status
        .success()
    );
    let linux_pub = PathBuf::from(format!("{}.pub", linux_key.display()));
    let mac_pub = PathBuf::from(format!("{}.pub", mac_key.display()));

    // P1-07: Read-only pack produces deterministic `origin_id` without writing `~/.constant/origin-id`,
    // AND `--base <receipt>` from a DIFFERENT origin MUST fail loudly!
    fs::create_dir_all(mac2.claude_home.join("memory")).unwrap();
    fs::write(mac2.claude_home.join("memory/MEMORY.md"), "# Peer C\n").unwrap();
    let p_c1 = mac2.run(
        &mac2.home,
        &[
            "brain",
            "pack",
            "--out",
            xfer.join("c1.cbrain").to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(p_c1.status.success());
    let p_c2 = mac2.run(
        &mac2.home,
        &[
            "brain",
            "pack",
            "--out",
            xfer.join("c2.cbrain").to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(p_c2.status.success());
    let c1_j: serde_json::Value = serde_json::from_str(&out(&p_c1)).unwrap();
    let c2_j: serde_json::Value = serde_json::from_str(&out(&p_c2)).unwrap();
    assert_eq!(
        c1_j["origin_id"], c2_j["origin_id"],
        "read-only origin_id MUST be deterministic across packs (P1-07)"
    );
    assert!(
        !mac2.home.join(".constant/origin-id").exists(),
        "read-only pack must NOT write ~/.constant/origin-id"
    );

    // Unpack c1 on Linux with receipt encrypted to Mac, then try using c1's receipt as `--base` on `mac`!
    let c1_receipt = xfer.join("c1.receipt");
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "unpack",
                    xfer.join("c1.cbrain").to_str().unwrap(),
                    "--identity",
                    linux_key.to_str().unwrap(),
                    "--trust",
                    "--receipt-out",
                    c1_receipt.to_str().unwrap(),
                    "--receipt-recipient-file",
                    mac_pub.to_str().unwrap(),
                ],
            )
            .status
            .success()
    );
    let wrong_origin_pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            xfer.join("wrong-base.cbrain").to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--base",
            c1_receipt.to_str().unwrap(),
            "--base-identity",
            mac_key.to_str().unwrap(),
        ],
    );
    assert!(
        !wrong_origin_pack.status.success(),
        "--base receipt from a DIFFERENT peer origin_id MUST be rejected (P1-07)"
    );

    // P1-08: `PreserveLocalDeletion` on a Claude topic file MUST block publishing an updated `MEMORY.md`!
    fs::create_dir_all(mac2.claude_home.join("memory")).unwrap();
    fs::write(mac2.claude_home.join("memory/topic.md"), "# Topic v1\n").unwrap();
    fs::write(
        mac2.claude_home.join("memory/MEMORY.md"),
        "# Peer C\n- [topic](topic.md)\n",
    )
    .unwrap();
    let p_c3 = xfer.join("c3.cbrain");
    assert!(
        mac2.run(
            &mac2.home,
            &[
                "brain",
                "pack",
                "--out",
                p_c3.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "unpack",
                    p_c3.to_str().unwrap(),
                    "--identity",
                    linux_key.to_str().unwrap(),
                    "--trust",
                ],
            )
            .status
            .success()
    );
    // Delete `topic.md` locally on Linux; Mac updates `MEMORY.md` -> incoming `MEMORY.md` MUST park!
    fs::remove_file(linux.claude_home.join("memory/topic.md")).unwrap();
    fs::write(
        mac2.claude_home.join("memory/MEMORY.md"),
        "# Peer C v2\n- [topic](topic.md) updated\n",
    )
    .unwrap();
    let p_c4 = xfer.join("c4.cbrain");
    assert!(
        mac2.run(
            &mac2.home,
            &[
                "brain",
                "pack",
                "--out",
                p_c4.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    let u_c4 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            p_c4.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(u_c4.status.success());
    let u_c4_j: serde_json::Value = serde_json::from_str(&out(&u_c4)).unwrap();
    assert!(
        u_c4_j["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["artifact_id"] == "core/claude/global-memory/MEMORY.md"),
        "PreserveLocalDeletion on topic.md MUST block incoming updated MEMORY.md (P1-08): {u_c4_j}"
    );
    assert!(
        !fs::read_to_string(linux.claude_home.join("memory/MEMORY.md"))
            .unwrap()
            .contains("Peer C v2"),
        "MEMORY.md must NOT advance to v2 while topic.md was locally deleted"
    );

    // P1-10 & P1-09: Swapped checkout at bound path re-fingerprinted and parked; corrupted pending object fails loudly!
    let mac_repo = mac.home.join("dev/swap-repo");
    create_git_repo(
        &mac_repo,
        "https://github.com/acme/swap-repo.git",
        "README.md",
        "swap\n",
    );
    let mac_swap_mem = mac
        .claude_home
        .join("projects")
        .join(claude_slug(&mac_repo))
        .join("memory");
    fs::create_dir_all(&mac_swap_mem).unwrap();
    fs::write(mac_swap_mem.join("notes.md"), "# Swap v1\n").unwrap();
    let linux_swap = linux.home.join("code/swap-repo");
    clone_repo_with_origin(
        &mac_repo,
        &linux_swap,
        "https://github.com/acme/swap-repo.git",
        false,
    );
    let arc_swap1 = xfer.join("swap1.cbrain");
    assert!(
        mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_swap1.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--workspace-root",
                mac.home.join("dev").to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "unpack",
                    arc_swap1.to_str().unwrap(),
                    "--identity",
                    linux_key.to_str().unwrap(),
                    "--trust",
                ],
            )
            .status
            .success()
    );

    // Tamper with a pending object before calibration -> MUST fail loudly (P1-09)!
    let pending_root = linux.home.join(".constant/brain/pending");
    let first_scope = fs::read_dir(&pending_root)
        .unwrap()
        .flatten()
        .find(|e| e.path().join("manifest.json").is_file())
        .unwrap()
        .path();
    let obj_file = fs::read_dir(first_scope.join("objects"))
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let orig_obj = fs::read(&obj_file).unwrap();
    fs::write(&obj_file, b"CORRUPTED_PENDING_BYTES").unwrap();
    let bad_cal = linux.run(
        &linux.home,
        &[
            "brain",
            "calibrate",
            "--scan",
            linux.home.join("code").to_str().unwrap(),
            "--approve",
        ],
    );
    assert!(
        !bad_cal.status.success(),
        "corrupted pending object MUST fail calibration loudly (P1-09)"
    );
    // Restore valid pending object and calibrate normally.
    fs::write(&obj_file, &orig_obj).unwrap();
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "calibrate",
                    "--scan",
                    linux.home.join("code").to_str().unwrap(),
                    "--approve",
                ],
            )
            .status
            .success()
    );
    let linux_swap_mem = linux
        .claude_home
        .join("projects")
        .join(claude_slug(&linux_swap))
        .join("memory");
    assert_eq!(
        fs::read_to_string(linux_swap_mem.join("notes.md")).unwrap(),
        "# Swap v1\n"
    );

    // Now SWAP the repo at `linux_swap` to an unrelated Git origin, then unpack v2 from Mac!
    git(
        &linux_swap,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/evil/unrelated-repo.git",
        ],
    );
    fs::write(mac_swap_mem.join("notes.md"), "# Swap v2 SHOULD PARK\n").unwrap();
    let arc_swap2 = xfer.join("swap2.cbrain");
    assert!(
        mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_swap2.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--workspace-root",
                mac.home.join("dev").to_str().unwrap(),
            ],
        )
        .status
        .success()
    );
    let u_swap2 = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            arc_swap2.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--trust",
            "--json",
        ],
    );
    assert!(u_swap2.status.success());
    assert_eq!(
        fs::read_to_string(linux_swap_mem.join("notes.md")).unwrap(),
        "# Swap v1\n",
        "swapped repo at previously bound checkout path MUST park safely instead of misrouting (P1-10)!"
    );

    // P1-15: Volume-only `--match-sha` purge of ch01 MUST NOT suppress ch02 of the SAME conversation!
    let s1 = xfer.join("vol-ch1.json");
    let s2 = xfer.join("vol-ch2.json");
    fs::write(
        &s1,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-vol-scope", "source_format": "claude", "cwd": mac.home.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Volume scope ch1 marker VOL_CH1"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ack ch1"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        &s2,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-vol-scope", "source_format": "claude", "cwd": mac.home.display().to_string()},
            "events": [
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Volume scope ch1 marker VOL_CH1"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ack ch1"}]},
                {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Volume scope ch2 marker VOL_CH2"}]},
                {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ack ch2"}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let r1 = mac.run(
        &mac.home,
        &["record", "--session", s1.to_str().unwrap(), "--json"],
    );
    let r1_j: serde_json::Value = serde_json::from_str(&out(&r1)).unwrap();
    let vol_handle = r1_j["handle"].as_str().unwrap().to_string();
    let ch1_sha = r1_j["source_sha256"].as_str().unwrap().to_string();
    let r2 = mac.run(
        &mac.home,
        &["record", "--session", s2.to_str().unwrap(), "--json"],
    );
    assert!(r2.status.success());

    // Purge ONLY ch1 by `--match-sha`!
    let p_vol = mac.run(&mac.home, &["purge", "--match-sha", &ch1_sha, "--json"]);
    assert!(
        p_vol.status.success(),
        "volume purge failed: {}",
        err(&p_vol)
    );
    // ch2 of the SAME conversation MUST STILL be recallable (P1-15)!
    let rec_ch2 = mac.run(&mac.home, &["recall", &vol_handle, "--json"]);
    assert!(
        rec_ch2.status.success(),
        "volume-scoped purge of ch1 MUST NOT suppress ch2 of the same conversation (P1-15): {}",
        err(&rec_ch2)
    );
    assert!(out(&rec_ch2).contains("VOL_CH2"));

    // P1-13 & P1-14: Compressed projection with new continuation turn IS captured, AND physical
    // duplicate copies sharing a native ID do NOT oscillate across repeated `record --sync`!
    let sync_home = Machine::new(&root, "sync-machine");
    let claude_proj = sync_home.claude_home.join("projects/dup-a");
    let claude_proj_b = sync_home.claude_home.join("projects/dup-b");
    fs::create_dir_all(&claude_proj).unwrap();
    fs::create_dir_all(&claude_proj_b).unwrap();
    fs::write(
        claude_proj.join("dup-sid-1.jsonl"),
        concat!(
            "{\"type\":\"user\",\"uuid\":\"u1\",\"sessionId\":\"dup-sid-1\",\"cwd\":\"/tmp\",\"message\":{\"role\":\"user\",\"content\":\"Copy A turn 1\"}}\n",
            "{\"type\":\"assistant\",\"uuid\":\"a1\",\"sessionId\":\"dup-sid-1\",\"cwd\":\"/tmp\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Copy A reply 1\"}]}}\n"
        ),
    )
    .unwrap();
    fs::write(
        claude_proj_b.join("dup-sid-1.jsonl"),
        concat!(
            "{\"type\":\"user\",\"uuid\":\"u1\",\"sessionId\":\"dup-sid-1\",\"cwd\":\"/tmp\",\"message\":{\"role\":\"user\",\"content\":\"Copy B divergent turn 1\"}}\n",
            "{\"type\":\"assistant\",\"uuid\":\"a1\",\"sessionId\":\"dup-sid-1\",\"cwd\":\"/tmp\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Copy B divergent reply 1\"}]}}\n"
        ),
    )
    .unwrap();
    let sync1 = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync1.status.success(), "sync1 failed: {}", err(&sync1));
    let s1_j: serde_json::Value = serde_json::from_str(&out(&sync1)).unwrap();
    assert_eq!(s1_j["counts"]["recorded"], 2);
    let sync2 = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync2.status.success(), "sync2 failed: {}", err(&sync2));
    let s2_j: serde_json::Value = serde_json::from_str(&out(&sync2)).unwrap();
    assert_eq!(
        s2_j["counts"]["recorded"], 0,
        "physical duplicates sharing a native ID MUST NOT oscillate on repeat sync (P1-14): {s2_j}"
    );
    assert_eq!(s2_j["counts"]["unchanged"], 2);

    // P1-13: Compressed/triaged projection (shorter than parent!) with 1 new user turn IS captured by `record --sync`!
    let long_parent = xfer.join("long-parent.json");
    let mut long_events = Vec::new();
    for idx in 1..=8 {
        long_events.push(serde_json::json!({
            "kind":"message","role":"user","blocks":[{"kind":"text","text":format!("Parent user turn {idx}")}]
        }));
        long_events.push(serde_json::json!({
            "kind":"message","role":"assistant","blocks":[{"kind":"text","text":format!("Parent assistant turn {idx}")}]
        }));
    }
    fs::write(
        &long_parent,
        serde_json::json!({
            "ir_version": "transession/v1",
            "metadata": {"session_id": "conv-triage-parent", "source_format": "codex", "cwd": sync_home.home.display().to_string()},
            "events": long_events
        })
        .to_string(),
    )
    .unwrap();
    let carry_triage = sync_home.run(
        &sync_home.home,
        &[
            "carry",
            "--session",
            long_parent.to_str().unwrap(),
            "--to",
            "claude",
            "--render",
            "triage",
            "--json",
        ],
    );
    assert!(
        carry_triage.status.success(),
        "triage carry failed: {}",
        err(&carry_triage)
    );
    let ct_j: serde_json::Value = serde_json::from_str(&out(&carry_triage)).unwrap();
    let proj_path = PathBuf::from(ct_j["path"].as_str().unwrap());
    let proj_sid = ct_j["id"].as_str().unwrap().to_string();
    // Untouched triaged projection is skipped on sync...
    let sync_untouched = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync_untouched.status.success());
    let su_j: serde_json::Value = serde_json::from_str(&out(&sync_untouched)).unwrap();
    assert!(
        su_j["counts"]["skipped_projection"].as_u64().unwrap() >= 1,
        "untouched triaged projection should be skipped: {su_j}"
    );
    // ...now append ONE genuine new continuation turn (still FAR shorter than 16-message parent!) -> MUST BE CAPTURED!
    let mut proj_raw = fs::read_to_string(&proj_path).unwrap();
    proj_raw.push_str(&format!(
        "{{\"type\":\"user\",\"uuid\":\"u-new\",\"sessionId\":\"{proj_sid}\",\"cwd\":\"/tmp\",\"message\":{{\"role\":\"user\",\"content\":\"Genuine brand-new continuation after triage CONT_P1_13\"}}}}\n"
    ));
    fs::write(&proj_path, proj_raw).unwrap();
    let sync_cont = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync_cont.status.success());
    let sc_j: serde_json::Value = serde_json::from_str(&out(&sync_cont)).unwrap();
    assert_eq!(
        sc_j["counts"]["recorded"], 1,
        "compressed/triaged projection with a new continuation turn MUST be captured (P1-13): {sc_j}"
    );

    // P1-20: Codex 0.177.3 memory store selection matches explicit config AND v1 precedence!
    let dummy_manifest_v2 = constant::brain::archive::BrainManifest {
        schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
        pack_id: "p".to_string(),
        origin_id: "o".to_string(),
        created_at: "2026-12-16T00:00:00Z".to_string(),
        mode: constant::brain::archive::PackMode::Full,
        base_receipt_sha256: None,
        sanitizer_version: constant::brain::archive::SANITIZER_VERSION.to_string(),
        vault_generation: "g".to_string(),
        repos: Vec::new(),
        members: vec![constant::brain::archive::ArchiveMember {
            artifact_id: "core/codex/memories_v2/memory_summary.md".to_string(),
            kind: constant::brain::archive::MemberKind::CodexMemoryV2,
            tier: constant::brain::archive::ArchiveTier::Core,
            scope: constant::brain::archive::ScopeKind::Global,
            scope_id: "global".to_string(),
            logical_path: "memory_summary.md".to_string(),
            revision_sha256: "0".repeat(64),
            base_revision_sha256: None,
            plaintext_bytes: 5,
            disposition: constant::brain::archive::MemberDisposition::Included,
            meta: BTreeMap::new(),
        }],
        skill_links: Vec::new(),
        omissions: Vec::new(),
        reauth_checklist: Vec::new(),
        capture_receipt: constant::brain::archive::CaptureReceiptSummary::default(),
    };
    let cx_test = root.join("codex-store-test");
    fs::create_dir_all(cx_test.join("memories")).unwrap();
    fs::create_dir_all(cx_test.join("memories_v2")).unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(&cx_test, &dummy_manifest_v2),
        "memories",
        "coexisting memories/ and memories_v2/ MUST prefer v1 unless explicitly configured (P1-20)"
    );
    fs::write(
        cx_test.join("config.toml"),
        "[memories]\nversion = \"v2\"\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(&cx_test, &dummy_manifest_v2),
        "memories_v2",
        "explicit memories.version = 'v2' MUST select memories_v2 (P1-20)"
    );
    fs::write(
        cx_test.join("config.toml"),
        "[memories]\nversion = \"v1\"\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(&cx_test, &dummy_manifest_v2),
        "memories",
        "explicit memories.version = 'v1' MUST select memories (P1-20)"
    );

    // P1-11: Ordinary Claude UTF-16 slug collision (`repo_a` vs `repo-a` share the exact same
    // slug!) MUST NOT cross-contaminate repositories during pack or unpack!
    let slug_mac = Machine::new(&root, "slug-mac");
    let r_under = slug_mac.home.join("dev/repo_a");
    let r_dash = slug_mac.home.join("dev/repo-a");
    create_git_repo(
        &r_under,
        "https://github.com/acme/repo_a.git",
        "a.txt",
        "a\n",
    );
    create_git_repo(
        &r_dash,
        "https://github.com/acme/repo-a.git",
        "b.txt",
        "b\n",
    );
    assert_eq!(
        claude_slug(&r_under),
        claude_slug(&r_dash),
        "repo_a and repo-a must share an identical Claude UTF-16 slug"
    );
    let colliding_mem = slug_mac
        .claude_home
        .join("projects")
        .join(claude_slug(&r_under))
        .join("memory");
    fs::create_dir_all(&colliding_mem).unwrap();
    fs::write(colliding_mem.join("shared.md"), "# Ambiguous slug memory\n").unwrap();
    let slug_arc = xfer.join("slug-collision.cbrain");
    let p_slug = slug_mac.run(
        &slug_mac.home,
        &[
            "brain",
            "pack",
            "--out",
            slug_arc.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--workspace-root",
            slug_mac.home.join("dev").to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        p_slug.status.success(),
        "slug pack failed: {}",
        err(&p_slug)
    );
    let u_slug = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            slug_arc.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(u_slug.status.success());
    let u_slug_j: serde_json::Value = serde_json::from_str(&out(&u_slug)).unwrap();
    assert!(
        u_slug_j["core_parked_pending_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap_or("").starts_with("unbound:")),
        "colliding Claude UTF-16 slug MUST remain unbound instead of mis-attributing to one repo (P1-11): {u_slug_j}"
    );

    let _ = fs::remove_dir_all(&root);
}
