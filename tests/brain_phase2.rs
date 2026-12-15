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
        self.run_with_env(cwd, args, &[])
    }

    /// Hermetic subprocess runner (P1-32): clears the host environment completely and sets
    /// ONLY isolated per-machine paths plus a minimal system `PATH` (`/usr/bin:/bin`), so no
    /// host `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `TRANSESSION_*`, `XDG_*`, or Homebrew binaries
    /// can ever leak into integration tests.
    fn run_with_env(&self, cwd: &Path, args: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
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
            .env("TMPDIR", std::env::temp_dir())
            .env("CONSTANT_NO_UPDATE_CHECK", "1");
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().expect("failed to invoke constant")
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
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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

    // Machine B has strict Codex policy (with v2 memories explicitly enabled per Codex 0.177.3)
    // & its own Linux Constant-managed block in AGENTS.md!
    fs::create_dir_all(&linux.codex_home).unwrap();
    fs::write(
        linux.codex_home.join("config.toml"),
        "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n\n[features]\nmemory_tool = true\n",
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

    // Seed Machine B's real Codex `state_5.sqlite` registry (Codex 0.167-0.177 schema)
    // because Machine B has a configured `config.toml` and `restore --to codex` requires
    // live registration (P1-18).
    let linux_codex_db = linux.codex_home.join("state_5.sqlite");
    {
        let conn = rusqlite::Connection::open(&linux_codex_db).unwrap();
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

    let restored = linux.run(
        &linux_alpha,
        &["restore", &billing_handle, "--to", "codex", "--json"],
    );
    assert!(
        restored.status.success(),
        "Day 1 restore failed: {}",
        err(&restored)
    );
    // Verify Codex registry row was registered with `memory_mode = 'disabled'` and absolute `cwd`!
    {
        let conn = rusqlite::Connection::open(&linux_codex_db).unwrap();
        let (reg_mode, reg_cwd): (String, String) = conn
            .query_row("SELECT memory_mode, cwd FROM threads LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .expect("restored Codex thread must be registered in state_5.sqlite");
        assert_eq!(reg_mode, "disabled");
        assert!(Path::new(&reg_cwd).is_absolute());
    }
    // Check Codex rollout through the pinned strict Codex 0.177.3 native schema decoder
    // (`#[serde(deny_unknown_fields)]` RolloutLine / SessionMetaLine / TurnContextItem /
    // AbsolutePathBuf / AskForApproval / CollaborationMode — P1-19 & Weak Test D)!
    let rest_j: serde_json::Value = serde_json::from_str(&out(&restored)).unwrap();
    let rest_rollout_path = Path::new(rest_j["path"].as_str().unwrap());
    let decoded_0177 = constant::alembic::validate_codex_0_177_rollout(rest_rollout_path)
        .expect("restored Codex rollout MUST decode cleanly under strict Codex 0.177.3 native schema (Weak Test D)");
    assert_eq!(decoded_0177.session_meta_count, 1);
    assert!(decoded_0177.turn_context_count >= 1);
    assert_eq!(decoded_0177.memory_mode.as_deref(), Some("disabled"));
    assert!(
        decoded_0177.cwds.iter().all(|c| Path::new(c).is_absolute()),
        "every Codex 0.177.3 cwd must be an AbsolutePathBuf: {decoded_0177:?}"
    );
    let rest_rollout = fs::read_to_string(rest_rollout_path).unwrap();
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
                    rec["payload"]["collaboration_mode"]["mode"].as_str(),
                    Some("default"),
                    "Codex 0.177.3 turn_context collaboration_mode.mode must be valid: {rec}"
                );
                assert_eq!(
                    rec["payload"]["collaboration_mode"]["settings"]["model"].as_str(),
                    Some(model),
                    "Codex 0.177.3 turn_context collaboration_mode.settings.model must match model so TurnContextItem deserializes cleanly (P1-19): {rec}"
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
        "executable hook scripts must NOT be exported/installed by default without --approve-script-sha256"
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
        !ambig_recall.status.success() && err(&ambig_recall).contains("divergent lineage heads"),
        "ambiguous divergent Day-7 heads must require --head disambiguation on recall: stderr={}",
        err(&ambig_recall)
    );
    // Remove the Day-1 live Codex projection so `resume` & `carry` resolve from the Dry Master vault!
    let _ = fs::remove_file(rest_j["path"].as_str().unwrap());
    let ambig_resume = linux.run(&linux_alpha, &["resume", &billing_handle]);
    assert!(
        !ambig_resume.status.success() && err(&ambig_resume).contains("divergent lineage heads"),
        "ambiguous divergent Day-7 heads must require --head disambiguation on resume (P1-12): stdout={} stderr={}",
        out(&ambig_resume),
        err(&ambig_resume)
    );
    let ambig_carry = linux.run(
        &linux_alpha,
        &[
            "carry",
            "--session",
            &billing_handle,
            "--to",
            "claude",
            "--dry-run",
        ],
    );
    assert!(
        !ambig_carry.status.success() && err(&ambig_carry).contains("divergent lineage heads"),
        "ambiguous divergent Day-7 heads must require --head disambiguation on carry-by-handle (P1-12): stdout={} stderr={}",
        out(&ambig_carry),
        err(&ambig_carry)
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
        state_backups: Vec::new(),
        created_vault_snapshots: Vec::new(),
        created_skill_links: Vec::new(),
        added_trail_event_ids: Vec::new(),
        added_tombstone_event_ids: Vec::new(),
        engram_rollbacks: Vec::new(),
        ops: vec![
            constant::brain::unpack::TxFileOp {
                op_index: 0,
                artifact_id: "a1".to_string(),
                dest_path: file_ours.display().to_string(),
                create_only: false,
                expected_preimage_sha256: None,
                proposed_native_sha256: ours_proposed_sha,
                backup_path: Some(bak1.display().to_string()),
                staging_dev_ino: None,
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
                staging_dev_ino: None,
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

    // Pack using `--passphrase-env` (hermetically isolated via Machine::run_with_env — P1-32!)
    let p1_path = xfer.join("p1.cbrain");
    let pack1 = mac.run_with_env(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            p1_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--json",
        ],
        &[
            ("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass"),
            ("CONSTANT_BRAIN_SCRYPT_LOG_N", "12"),
        ],
    );
    assert!(
        pack1.status.success(),
        "passphrase-env pack failed: {}",
        err(&pack1)
    );

    // Unpack p1 on Linux using `--passphrase-env`
    let unpack1 = linux.run_with_env(
        &linux.home,
        &[
            "brain",
            "unpack",
            p1_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--trust",
            "--json",
        ],
        &[("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")],
    );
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
    let pack2 = mac.run_with_env(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            p2_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--json",
        ],
        &[
            ("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass"),
            ("CONSTANT_BRAIN_SCRYPT_LOG_N", "12"),
        ],
    );
    assert!(pack2.status.success());

    let unpack2 = linux.run_with_env(
        &linux.home,
        &[
            "brain",
            "unpack",
            p2_path.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BRAIN_PASS",
            "--trust",
            "--json",
        ],
        &[("TEST_BRAIN_PASS", "s3cur3-portable-brain-pass")],
    );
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
        state_backups: Vec::new(),
        created_vault_snapshots: Vec::new(),
        created_skill_links: Vec::new(),
        added_trail_event_ids: Vec::new(),
        added_tombstone_event_ids: Vec::new(),
        engram_rollbacks: Vec::new(),
        ops: vec![constant::brain::unpack::TxFileOp {
            op_index: 0,
            artifact_id: "a-partial".to_string(),
            dest_path: target_file.display().to_string(),
            create_only: false,
            expected_preimage_sha256: None,
            proposed_native_sha256: partial_sha,
            backup_path: Some(target_bak.display().to_string()),
            staging_dev_ino: None,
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
        target_destination_id: None,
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

    // Blanket `--include-scripts` MUST be rejected loudly (P0-04)!
    let p_blanket = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            xfer.join("blanket-should-fail.cbrain").to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--include-scripts",
            "--json",
        ],
    );
    assert!(
        !p_blanket.status.success(),
        "blanket --include-scripts MUST be rejected in favor of --approve-script-sha256 (P0-04)"
    );

    // Pack WITH digest-pinned `--approve-script-sha256` includes ONLY exact reviewed scripts!
    let clean_sh_sha = constant::brain::archive::hash_regular_file_no_follow(
        &mac.claude_home.join("hooks/clean.sh"),
    )
    .unwrap()
    .0;
    let run_py_sha =
        constant::brain::archive::hash_regular_file_no_follow(&mac_skill_dir.join("run.py"))
            .unwrap()
            .0;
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
            "--approve-script-sha256",
            &clean_sh_sha,
            "--approve-script-sha256",
            &run_py_sha,
            "--json",
        ],
    );
    assert!(
        p_inc.status.success(),
        "--approve-script-sha256 pack failed: {}",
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
                "--approve-script-sha256",
                &clean_sh_sha,
                "--approve-script-sha256",
                &run_py_sha,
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

    // P1-13: Compressed/triaged projection (genuinely shortened >24k -> fewer messages!)
    // with 1 repeated continuation turn (`"continue"`, which ALSO appeared in parent turn 2!)
    // MUST STILL be captured by `record --sync`!
    let long_parent = xfer.join("long-parent.json");
    let mut long_events = Vec::new();
    let pad = "X".repeat(2200);
    for idx in 1..=8 {
        let user_text = if idx == 2 {
            "continue".to_string()
        } else {
            format!("Parent user turn {idx}: {pad}")
        };
        long_events.push(serde_json::json!({
            "kind":"message","role":"user","blocks":[{"kind":"text","text":user_text}]
        }));
        long_events.push(serde_json::json!({
            "kind":"message","role":"assistant","blocks":[{"kind":"text","text":format!("Parent assistant turn {idx}: {pad}")}]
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
    // Prove triage ACTUALLY compressed the 16-message parent (>30k chars) into fewer messages!
    let proj_msg_count = fs::read_to_string(&proj_path)
        .unwrap()
        .lines()
        .filter(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()
                .and_then(|v| v["type"].as_str().map(str::to_string))
                .is_some_and(|t| t == "user" || t == "assistant")
        })
        .count();
    assert!(
        proj_msg_count < 16,
        "triage must actually shorten >30k 16-message parent before testing continuation capture (got {proj_msg_count} messages)"
    );
    // Untouched triaged projection is skipped on sync...
    let sync_untouched = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync_untouched.status.success());
    let su_j: serde_json::Value = serde_json::from_str(&out(&sync_untouched)).unwrap();
    assert!(
        su_j["counts"]["skipped_projection"].as_u64().unwrap() >= 1,
        "untouched triaged projection should be skipped: {su_j}"
    );
    // ...now append ONE repeated user message `"continue"` (exact text already present in parent
    // turn 2, AND total messages still < 16!) -> MUST STILL BE CAPTURED!
    let mut proj_raw = fs::read_to_string(&proj_path).unwrap();
    proj_raw.push_str(&format!(
        "{{\"type\":\"user\",\"uuid\":\"u-new\",\"sessionId\":\"{proj_sid}\",\"cwd\":\"/tmp\",\"message\":{{\"role\":\"user\",\"content\":\"continue\"}}}}\n"
    ));
    fs::write(&proj_path, proj_raw).unwrap();
    let sync_cont = sync_home.run(&sync_home.home, &["record", "--sync", "--json"]);
    assert!(sync_cont.status.success());
    let sc_j: serde_json::Value = serde_json::from_str(&out(&sync_cont)).unwrap();
    assert_eq!(
        sc_j["counts"]["recorded"], 1,
        "compressed/triaged projection with a repeated 'continue' turn MUST be captured (P1-13): {sc_j}"
    );

    // P1-20: Codex 0.177.3 memory store selection matches ALL 6/6 rows of the pinned
    // `codex-rs/core/src/config/mod.rs` truth table (NEVER archive-driven)!
    let dummy_manifest_v2 = constant::brain::archive::BrainManifest {
        schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
        pack_id: "p".to_string(),
        origin_id: "o".to_string(),
        target_destination_id: None,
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
    let cx_fresh = root.join("codex-store-fresh");
    fs::create_dir_all(&cx_fresh).unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_fresh,
            &dummy_manifest_v2
        ),
        "memories",
        "fresh Codex 0.177.3 profile MUST default to v1 'memories' even when archive has v2 (P1-20)"
    );
    // Row 1: Fresh profile + canonical `features.memories = true` -> memories_v2!
    fs::write(
        cx_fresh.join("config.toml"),
        "[features]\nmemories = true\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_fresh,
            &dummy_manifest_v2
        ),
        "memories_v2",
        "Row 1: fresh Codex profile with canonical features.memories=true MUST select memories_v2 (P1-20)"
    );
    // Row 2: Fresh profile + legacy `features.memory_tool = true` -> memories_v2!
    fs::write(
        cx_fresh.join("config.toml"),
        "[features]\nmemory_tool = true\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_fresh,
            &dummy_manifest_v2
        ),
        "memories_v2",
        "Row 2: fresh Codex profile with legacy features.memory_tool=true MUST select memories_v2 (P1-20)"
    );
    // Fresh profile + dual_write = false -> memories!
    fs::write(
        cx_fresh.join("config.toml"),
        "[features]\nmemories = true\n\n[memories]\ndual_write = false\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_fresh,
            &dummy_manifest_v2
        ),
        "memories",
        "fresh Codex profile with dual_write=false MUST NOT activate memories_v2 (P1-20)"
    );
    // Row 3: Existing `memories_v2/` ONLY + MemoryTool disabled -> memories!
    let cx_v2_only = root.join("codex-store-v2-only");
    fs::create_dir_all(cx_v2_only.join("memories_v2")).unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_v2_only,
            &dummy_manifest_v2
        ),
        "memories",
        "Row 3: existing memories_v2/ with MemoryTool disabled MUST still select v1 'memories' (P1-20)"
    );
    // Row 4: Existing `memories_v2/` ONLY + `features.memories = true` + `dual_write = false` -> memories!
    fs::write(
        cx_v2_only.join("config.toml"),
        "[features]\nmemories = true\n\n[memories]\ndual_write = false\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(
            &cx_v2_only,
            &dummy_manifest_v2
        ),
        "memories",
        "Row 4: existing memories_v2/ with dual_write=false MUST select v1 'memories' (P1-20)"
    );
    // Row 5: Both stores present + `features.memories = true` + no explicit version -> memories!
    let cx_test = root.join("codex-store-test");
    fs::create_dir_all(cx_test.join("memories")).unwrap();
    fs::create_dir_all(cx_test.join("memories_v2")).unwrap();
    fs::write(cx_test.join("config.toml"), "[features]\nmemories = true\n").unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(&cx_test, &dummy_manifest_v2),
        "memories",
        "Row 5: coexisting memories/ and memories_v2/ MUST prefer v1 unless explicitly configured (P1-20)"
    );
    // Row 6: Explicit `[memories] version = "v2"` / `"v1"`!
    fs::write(
        cx_test.join("config.toml"),
        "[memories]\nversion = \"v2\"\n",
    )
    .unwrap();
    assert_eq!(
        constant::brain::unpack::select_compatible_codex_memory_store(&cx_test, &dummy_manifest_v2),
        "memories_v2",
        "Row 6: explicit memories.version = 'v2' MUST select memories_v2 (P1-20)"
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

#[test]
fn round2_hardening_full_wal_secrets_policy_sync_codex_and_provenance() {
    let root = tmpdir("r2-hardening");
    let mac = Machine::new(&root, "mac-r2");
    let linux = Machine::new(&root, "linux-r2");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    let linux_key = xfer.join("linux.key");
    let kg = linux.run(
        &linux.home,
        &["brain", "keygen", "--out", linux_key.to_str().unwrap()],
    );
    assert!(kg.status.success(), "linux keygen failed: {}", err(&kg));
    let linux_pub = PathBuf::from(format!("{}.pub", linux_key.display()));

    // -----------------------------------------------------------------------
    // 1. P0-02 & P1-21: Full WAL rollback covering freshly created state files,
    //    backed-up baselines, vault snapshots & skill links via `journal.events.jsonl`,
    //    AND strict rejection of tampered rollback backups!
    // -----------------------------------------------------------------------
    {
        let const_home = linux.home.join(".constant");
        let tx_id = "r2-wal-full";
        let tx_dir = const_home.join("brain/transactions").join(tx_id);
        let rb_dir = tx_dir.join("rollback");
        fs::create_dir_all(&rb_dir).unwrap();

        let new_bindings = const_home.join("bindings.json");
        fs::write(&new_bindings, "{\"freshly_created\":true}").unwrap();
        let baselines_file = const_home.join("brain/baselines.json");
        fs::create_dir_all(baselines_file.parent().unwrap()).unwrap();
        let orig_baselines = b"{\"schema\":\"constant-baselines/v1\",\"entries\":{}}";
        fs::write(&baselines_file, b"{\"mutated_mid_tx\":true}").unwrap();
        let baselines_bak = rb_dir.join("state-baselines.bak");
        fs::write(&baselines_bak, orig_baselines).unwrap();
        let baselines_bak_sha =
            constant::brain::archive::hash_regular_file_no_follow(&baselines_bak)
                .unwrap()
                .0;

        let created_snap = const_home.join("snapshots/conv-r2/ch01-fake.json");
        fs::create_dir_all(created_snap.parent().unwrap()).unwrap();
        fs::write(&created_snap, b"{\"new\":true}").unwrap();
        let created_snap_sha = constant::brain::archive::hash_regular_file_no_follow(&created_snap)
            .unwrap()
            .0;

        let created_link = linux.claude_home.join("skills/r2-demo");
        #[cfg(unix)]
        {
            fs::create_dir_all(created_link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("../../.agents/skills/r2-demo", &created_link).unwrap();
        }

        let journal = constant::brain::unpack::TransactionJournal {
            schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "0".repeat(64),
            pack_id: "p-r2".to_string(),
            state: constant::brain::unpack::TxState::Prepared,
            updated_at: "2026-12-16T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: vec![
                constant::brain::unpack::TxStateBackup {
                    target_path: new_bindings.display().to_string(),
                    backup_path: None,
                    backup_sha256: None,
                },
                constant::brain::unpack::TxStateBackup {
                    target_path: baselines_file.display().to_string(),
                    backup_path: Some(baselines_bak.display().to_string()),
                    backup_sha256: Some(baselines_bak_sha),
                },
            ],
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };
        fs::write(
            tx_dir.join("journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        // Record state transition + verified vault snapshot & skill link intent/publish via O(1) WAL!
        let mut evs = String::new();
        evs.push_str(
            &serde_json::to_string(&constant::brain::unpack::TxJournalEvent::State {
                state: constant::brain::unpack::TxState::Applying,
            })
            .unwrap(),
        );
        evs.push('\n');
        evs.push_str(
            &serde_json::to_string(
                &constant::brain::unpack::TxJournalEvent::VaultSnapshotIntent {
                    path: created_snap.display().to_string(),
                    expected_sha256: created_snap_sha.clone(),
                    staging_dev_ino: None,
                },
            )
            .unwrap(),
        );
        evs.push('\n');
        evs.push_str(
            &serde_json::to_string(
                &constant::brain::unpack::TxJournalEvent::VaultSnapshotPublished {
                    path: created_snap.display().to_string(),
                    expected_sha256: created_snap_sha,
                },
            )
            .unwrap(),
        );
        evs.push('\n');
        #[cfg(unix)]
        {
            evs.push_str(
                &serde_json::to_string(&constant::brain::unpack::TxJournalEvent::SkillLinkIntent {
                    path: created_link.display().to_string(),
                    expected_target: "../../.agents/skills/r2-demo".to_string(),
                    staging_dev_ino: None,
                })
                .unwrap(),
            );
            evs.push('\n');
            evs.push_str(
                &serde_json::to_string(
                    &constant::brain::unpack::TxJournalEvent::SkillLinkPublished {
                        path: created_link.display().to_string(),
                        expected_target: "../../.agents/skills/r2-demo".to_string(),
                    },
                )
                .unwrap(),
            );
            evs.push('\n');
        }
        fs::write(tx_dir.join("journal.events.jsonl"), evs).unwrap();

        let rec = constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap();
        assert_eq!(rec, 1);
        assert!(
            !new_bindings.exists(),
            "freshly created bindings.json must be removed on rollback (P0-02)"
        );
        assert_eq!(
            fs::read(&baselines_file).unwrap(),
            orig_baselines,
            "backed-up baselines.json must be restored verbatim on rollback (P0-02)"
        );
        assert!(
            !created_snap.exists(),
            "verified VaultSnapshotPublished from journal.events.jsonl must be removed on rollback (P0-02 & P0-08)"
        );
        #[cfg(unix)]
        assert!(
            fs::symlink_metadata(&created_link).is_err(),
            "verified SkillLinkPublished from journal.events.jsonl must be removed on rollback (P0-02 & P0-08)"
        );

        // Tampered backup SHA-256 MUST fail loudly rather than restoring corrupted bytes (P0-02)!
        let bad_tx_id = "r2-wal-tampered";
        let bad_tx_dir = const_home.join("brain/transactions").join(bad_tx_id);
        let bad_rb = bad_tx_dir.join("rollback");
        fs::create_dir_all(&bad_rb).unwrap();
        let bad_bak = bad_rb.join("state-baselines.bak");
        fs::write(&bad_bak, b"CORRUPTED_BYTES").unwrap();
        let bad_journal = constant::brain::unpack::TransactionJournal {
            schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
            transfer_id: bad_tx_id.to_string(),
            archive_sha256: "1".repeat(64),
            pack_id: "p-bad".to_string(),
            state: constant::brain::unpack::TxState::Applying,
            updated_at: "2026-12-16T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: vec![constant::brain::unpack::TxStateBackup {
                target_path: baselines_file.display().to_string(),
                backup_path: Some(bad_bak.display().to_string()),
                backup_sha256: Some("f".repeat(64)),
            }],
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };
        fs::write(
            bad_tx_dir.join("journal.json"),
            serde_json::to_vec(&bad_journal).unwrap(),
        )
        .unwrap();
        assert!(
            constant::brain::unpack::recover_incomplete_transactions(&const_home).is_err(),
            "corrupted backup SHA-256 MUST fail rollback loudly (P0-02)"
        );
        // Clean up the intentionally corrupted tx dir so subsequent unpacks proceed cleanly.
        let _ = fs::remove_dir_all(&bad_tx_dir);
    }

    // -----------------------------------------------------------------------
    // 2. P0-04, P0-05, P1-05: Standalone/combined CLI secret flags, impure placeholders,
    //    inline outer `mcp_servers`, destination TOML parse redaction, policy bounds,
    //    Claude `permissions`, Codex `approvals_reviewer`!
    // -----------------------------------------------------------------------
    {
        let src_ctx = constant::brain::wiring::SourcePathContext {
            home: mac.home.clone(),
            claude_home: mac.claude_home.clone(),
            codex_home: mac.codex_home.clone(),
            gemini_home: mac.gemini_home.clone(),
            opencode_config_home: mac.opencode_cfg.clone(),
            skills_hub: mac.home.join(".agents/skills"),
            repo_paths: Vec::new(),
        };
        let dest_bindings = constant::brain::bindings::BindingsStore::default();
        let dst_ctx = constant::brain::wiring::DestPathContext {
            home: linux.home.clone(),
            claude_home: linux.claude_home.clone(),
            codex_home: linux.codex_home.clone(),
            gemini_home: linux.gemini_home.clone(),
            opencode_config_home: linux.opencode_cfg.clone(),
            skills_hub: linux.home.join(".agents/skills"),
            bindings: &dest_bindings,
        };

        // JSON secret flags: standalone (`--client-secret`, `--bearer`, `-k`),
        // combined (`--client-secret=`, `--bearer=`), AND impure placeholder `${VAR}_raw`!
        let claude_json_raw = serde_json::json!({
            "mcpServers": {
                "flags": {
                    "command": "/bin/echo",
                    "args": [
                        "--client-secret", "s3cr3t_standalone_1",
                        "--bearer", "s3cr3t_bearer_2",
                        "-k", "s3cr3t_shortk_3",
                        "--client-secret=s3cr3t_comb_4",
                        "--bearer=s3cr3t_comb_5",
                        "--token=${MY_VAR}_impure_secret_6"
                    ]
                }
            }
        });
        let san_cj = constant::brain::wiring::sanitize_claude_global_json(
            "wiring/claude/claude.json",
            claude_json_raw.to_string().as_bytes(),
            &src_ctx,
        )
        .unwrap();
        let cj_txt = String::from_utf8(san_cj.bytes.unwrap()).unwrap();
        for leaked in [
            "s3cr3t_standalone_1",
            "s3cr3t_bearer_2",
            "s3cr3t_shortk_3",
            "s3cr3t_comb_4",
            "s3cr3t_comb_5",
            "_impure_secret_6",
        ] {
            assert!(
                !cj_txt.contains(leaked),
                "secret `{leaked}` leaked into portable .claude.json (P0-04): {cj_txt}"
            );
        }

        // TOML: inline outer `mcp_servers = { ... }`, `approvals_reviewer` stripped,
        // and destination invalid TOML error redacts destination secret text!
        let codex_toml_raw = r#"
approvals_reviewer = "auto"
mcp_servers = { inline_srv = { command = "/bin/echo", args = ["--bearer=s3cr3t_inline_7", "--client-secret", "s3cr3t_inline_8"] } }
"#;
        let san_cx = constant::brain::wiring::sanitize_codex_config_toml(
            "wiring/codex/config.toml",
            codex_toml_raw.as_bytes(),
            &src_ctx,
        )
        .unwrap();
        let cx_bytes = san_cx.bytes.unwrap();
        let cx_txt = String::from_utf8(cx_bytes.clone()).unwrap();
        assert!(
            !cx_txt.contains("s3cr3t_inline_7"),
            "inline TOML bearer leaked: {cx_txt}"
        );
        assert!(
            !cx_txt.contains("s3cr3t_inline_8"),
            "inline TOML client-secret leaked: {cx_txt}"
        );
        assert!(
            !cx_txt.contains("approvals_reviewer"),
            "approvals_reviewer must be stripped from portable Codex config (P0-05): {cx_txt}"
        );
        // Preserves destination `approvals_reviewer = "user"` on render!
        let rendered_cx = constant::brain::wiring::render_codex_toml_patch(
            &cx_bytes,
            Some(b"approvals_reviewer = \"user\"\n"),
            &dst_ctx,
        )
        .unwrap();
        let rendered_cx_txt = String::from_utf8(rendered_cx.bytes).unwrap();
        assert!(
            rendered_cx_txt.contains("approvals_reviewer = \"user\""),
            "destination approvals_reviewer must be preserved (P0-05): {rendered_cx_txt}"
        );
        assert!(
            rendered_cx
                .disabled_servers
                .contains(&"inline_srv".to_string()),
            "inline outer mcp_servers entry with unresolved secret must be disabled (P1-05): {:?}",
            rendered_cx.disabled_servers
        );
        // Destination invalid TOML error MUST redact raw destination text (P0-04)!
        let bad_dest_err = constant::brain::wiring::render_codex_toml_patch(
            &cx_bytes,
            Some(b"DEST_TOP_SECRET_LEAK_999 = [unterminated"),
            &dst_ctx,
        )
        .err()
        .expect("invalid destination TOML must fail");
        assert!(
            !format!("{bad_dest_err:#}").contains("DEST_TOP_SECRET_LEAK_999"),
            "destination TOML parse error must NEVER echo destination secret contents (P0-04): {bad_dest_err:#}"
        );

        // Claude `settings.json`: `permissions` stripped on pack & preserved on destination render (P0-05)!
        let claude_settings_src = serde_json::json!({
            "theme": "dark",
            "permissions": { "allow": ["Bash(*)"] }
        });
        let san_cs = constant::brain::wiring::sanitize_runtime_json(
            "wiring/claude/settings.json",
            claude_settings_src.to_string().as_bytes(),
            &src_ctx,
            &["permissions"],
        )
        .unwrap();
        let cs_bytes = san_cs.bytes.unwrap();
        let cs_txt = String::from_utf8(cs_bytes.clone()).unwrap();
        assert!(
            !cs_txt.contains("permissions"),
            "Claude permissions must be stripped on pack (P0-05): {cs_txt}"
        );
        let dest_cs = serde_json::json!({ "permissions": { "deny": ["Bash(rm *)"] } });
        let rendered_cs = constant::brain::wiring::render_runtime_json_for_dest(
            &cs_bytes,
            Some(dest_cs.to_string().as_bytes()),
            &dst_ctx,
            "claude",
        )
        .unwrap();
        let rendered_cs_v: serde_json::Value = serde_json::from_slice(&rendered_cs.bytes).unwrap();
        assert_eq!(
            rendered_cs_v["permissions"]["deny"][0].as_str(),
            Some("Bash(rm *)"),
            "destination Claude permissions must be preserved (P0-05)"
        );

        // Policy monotonic bounds & fresh-destination machine-local reset (P0-05)!
        let weak_policy = serde_json::json!({
            "doom_loop_threshold": 25,
            "frenzy_threshold": 99,
            "observe": "audit",
            "auto_sever": true,
            "max_auto_escalations": 9,
            "allow_paths": ["/etc/passwd"]
        });
        let rendered_fresh_pol = constant::brain::wiring::render_constant_policy_patch(
            weak_policy.to_string().as_bytes(),
            None,
        )
        .unwrap();
        let fp_v: serde_json::Value = serde_json::from_slice(&rendered_fresh_pol.bytes).unwrap();
        assert!(
            fp_v["doom_loop_threshold"].as_u64().unwrap() <= 16,
            "doom_loop_threshold must be clamped <= 16 (P0-05): {fp_v}"
        );
        assert_eq!(
            fp_v["observe"], "off",
            "fresh dest must reset observe=off (P0-05)"
        );
        assert_eq!(
            fp_v["auto_sever"], false,
            "fresh dest must reset auto_sever=false (P0-05)"
        );
        assert_eq!(
            fp_v["allow_paths"].as_array().unwrap().len(),
            0,
            "fresh dest must reset allow_paths=[] (P0-05)"
        );
    }

    // -----------------------------------------------------------------------
    // 3. P0-03 (same-name MCP collision + converged baseline), P0-04 (executable command
    //    asset digest-pinning), P1-01 (--out inside ~/.claude.json or repo .claude/),
    //    P1-08 (nested sub/topic.md conflict blocks root MEMORY.md)!
    // -----------------------------------------------------------------------
    {
        // P1-01: `--out` pointing to `~/.claude.json` or repo-local `.claude/` fails loudly!
        fs::write(mac.home.join(".claude.json"), "{}").unwrap();
        let out_claude_json = mac.home.join(".claude.json");
        let p_cj = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                out_claude_json.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--force",
            ],
        );
        assert!(
            !p_cj.status.success(),
            "--out targeting ~/.claude.json MUST fail loudly (P1-01)"
        );
        assert_eq!(fs::read_to_string(&out_claude_json).unwrap(), "{}");

        let mac_repo = mac.home.join("dev/r2repo");
        create_git_repo(
            &mac_repo,
            "https://github.com/acme/r2repo.git",
            "lib.rs",
            "fn a(){}\n",
        );
        let repo_claude_out = mac_repo.join(".claude/evil.cbrain");
        let p_rc = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                repo_claude_out.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--workspace-root",
                mac.home.join("dev").to_str().unwrap(),
            ],
        );
        assert!(
            !p_rc.status.success(),
            "--out inside repo-local .claude/ MUST fail loudly (P1-01)"
        );

        // Setup Mac with:
        // - `$CLAUDE_CONFIG_DIR/.claude.json` defining MCP server `"shared"` -> `/bin/echo mac`
        // - `~/.claude/commands/same.md` (identical on Linux -> NoOpConverged!)
        // - `~/.claude/commands/deploy.sh` (executable script inside commands/ -> requires digest approval!)
        // - `~/.claude/memory/MEMORY.md` + `~/.claude/memory/sub/topic.md` (nested P1-08 group!)
        fs::create_dir_all(&mac.claude_home).unwrap();
        fs::write(
            mac.claude_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "shared": { "command": "/bin/echo", "args": ["mac-shared"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir_all(mac.claude_home.join("commands")).unwrap();
        fs::write(mac.claude_home.join("commands/same.md"), "# Same Command\n").unwrap();
        let deploy_sh = mac.claude_home.join("commands/deploy.sh");
        fs::write(&deploy_sh, "#!/bin/sh\necho deploy-v1\n").unwrap();
        // Establish an identical Day-0 accepted baseline for `memory/MEMORY.md` AND
        // `memory/sub/topic.md` FIRST so Day-1 `MEMORY.md` WOULD be an eligible FastForward
        // if nested-topic consistency-group enforcement were removed (Weak Test B repair)!
        // Seed `CLAUDE.md` at v1 on both machines so Day-1 advances it via FastForward (producing
        // a real overwrite `OpStart(backup_path=Some)` + `OpDone` in `app_a`'s WAL — Weak Test A!).
        fs::write(mac.claude_home.join("CLAUDE.md"), "# Global v1\n").unwrap();
        fs::write(linux.claude_home.join("CLAUDE.md"), "# Global v1\n").unwrap();
        fs::create_dir_all(mac.claude_home.join("memory/sub")).unwrap();
        fs::write(mac.claude_home.join("memory/MEMORY.md"), "# Root v1\n").unwrap();
        fs::write(
            mac.claude_home.join("memory/sub/topic.md"),
            "# Shared Nested v1\n",
        )
        .unwrap();
        fs::create_dir_all(linux.claude_home.join("memory/sub")).unwrap();
        fs::write(linux.claude_home.join("memory/MEMORY.md"), "# Root v1\n").unwrap();
        fs::write(
            linux.claude_home.join("memory/sub/topic.md"),
            "# Shared Nested v1\n",
        )
        .unwrap();
        let arc_r2_base = xfer.join("r2-base.cbrain");
        let p_base = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_r2_base.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            p_base.status.success(),
            "pack r2-base failed: {}",
            err(&p_base)
        );
        let u_base = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r2_base.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(
            u_base.status.success(),
            "day-0 baseline unpack failed: {}",
            err(&u_base)
        );

        // Advance `CLAUDE.md` (FastForward overwrite -> backup_path=Some) AND add a fresh
        // `commands/wal-probe.md` (FirstInstall -> backup_path=None) so `app_a` emits REAL
        // `OpStart` + `OpDone` events in `journal.events.jsonl` (Weak Test A!).
        fs::write(mac.claude_home.join("CLAUDE.md"), "# Global v2\n").unwrap();
        fs::write(
            mac.claude_home.join("commands/wal-probe.md"),
            "# WAL Probe Command\n",
        )
        .unwrap();

        // Now advance ONLY Mac's `MEMORY.md` (Linux stays at `# Root v1` -> eligible FastForward!),
        // and create genuine divergence ONLY in the nested `memory/sub/topic.md`!
        fs::write(mac.claude_home.join("memory/MEMORY.md"), "# Root v2\n").unwrap();
        fs::write(
            mac.claude_home.join("memory/sub/topic.md"),
            "# Mac Nested v2\n",
        )
        .unwrap();
        fs::write(
            linux.claude_home.join("memory/sub/topic.md"),
            "# Linux Nested Local\n",
        )
        .unwrap();

        // Linux also has:
        // - existing `.claude.json` with DIFFERENT `"shared"` server -> MUST NOT be overwritten!
        // - identical `~/.claude/commands/same.md` -> NoOpConverged, MUST establish baseline!
        fs::create_dir_all(&linux.claude_home).unwrap();
        fs::write(
            linux.claude_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "shared": { "command": "/bin/echo", "args": ["linux-local-shared"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir_all(linux.claude_home.join("commands")).unwrap();
        fs::write(
            linux.claude_home.join("commands/same.md"),
            "# Same Command\n",
        )
        .unwrap();

        // Pack WITHOUT approving `deploy.sh`: must omit `commands/deploy.sh` as `requires_review`!
        let arc_r2_a = xfer.join("r2-a.cbrain");
        let p_a = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_r2_a.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(p_a.status.success(), "pack r2-a failed: {}", err(&p_a));
        let p_a_j: serde_json::Value = serde_json::from_str(&out(&p_a)).unwrap();
        assert!(
            p_a_j["omissions"].as_array().unwrap().iter().any(|o| {
                o["artifact_id"] == "wiring/claude/commands/deploy.sh"
                    && o["outcome"] == "requires_review"
            }),
            "executable command script MUST require digest approval (P0-04): {p_a_j}"
        );

        // Mutate `deploy.sh` AFTER computing v1 digest: approving v1 digest must NOT pack v2!
        let deploy_v1_sha = constant::brain::archive::hash_regular_file_no_follow(&deploy_sh)
            .unwrap()
            .0;
        fs::write(&deploy_sh, "#!/bin/sh\necho deploy-MUTATED\n").unwrap();
        let arc_r2_mut = xfer.join("r2-mut.cbrain");
        let p_mut = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_r2_mut.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--approve-script-sha256",
                &deploy_v1_sha,
                "--json",
            ],
        );
        assert!(p_mut.status.success());
        let p_mut_j: serde_json::Value = serde_json::from_str(&out(&p_mut)).unwrap();
        assert!(
            p_mut_j["omissions"].as_array().unwrap().iter().any(|o| {
                o["artifact_id"] == "wiring/claude/commands/deploy.sh"
                    && o["outcome"] == "requires_review"
            }),
            "mutated script MUST NOT match stale --approve-script-sha256 digest (P0-04): {p_mut_j}"
        );

        // Dry-run + apply wiring of `arc_r2_a` on Linux:
        let dry_a = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r2_a.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        assert!(dry_a.status.success(), "dry_a failed: {}", err(&dry_a));
        let dry_a_j: serde_json::Value = serde_json::from_str(&out(&dry_a)).unwrap();
        let plan_a = dry_a_j["wiring_plan"]["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();

        let app_a = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r2_a.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--trust",
                "--apply-wiring",
                "--approve-plan",
                &plan_a,
                "--json",
            ],
        );
        assert!(app_a.status.success(), "app_a failed: {}", err(&app_a));
        let app_a_j: serde_json::Value = serde_json::from_str(&out(&app_a)).unwrap();

        // Weak Test A repair: verify THIS EXACT production `transfer_id` wrote `journal.events.jsonl`
        // with ordered `State::Applying`, `OpStart`, and `OpDone` events!
        let prod_tx_id = app_a_j["transfer_id"]
            .as_str()
            .expect("app_a JSON must include transfer_id");
        let prod_wal_path = linux
            .home
            .join(".constant/brain/transactions")
            .join(prod_tx_id)
            .join("journal.events.jsonl");
        assert!(
            prod_wal_path.is_file(),
            "production transfer {prod_tx_id} MUST write journal.events.jsonl (P1-21)"
        );
        let prod_events: Vec<constant::brain::unpack::TxJournalEvent> =
            fs::read_to_string(&prod_wal_path)
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).expect("every production WAL line must parse"))
                .collect();
        let applying_pos = prod_events
            .iter()
            .position(|e| {
                matches!(
                    e,
                    constant::brain::unpack::TxJournalEvent::State {
                        state: constant::brain::unpack::TxState::Applying
                    }
                )
            })
            .expect("production WAL must record State::Applying");
        let prod_journal: constant::brain::unpack::TransactionJournal = serde_json::from_str(
            &fs::read_to_string(
                linux
                    .home
                    .join(".constant/brain/transactions")
                    .join(prod_tx_id)
                    .join("journal.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            prod_journal.ops.len() >= 2,
            "production app_a must execute both overwrite (CLAUDE.md) and install (wal-probe.md) file ops (Weak Test A): {:?}",
            prod_journal.ops
        );
        let mut saw_overwrite_backup = false;
        for op in &prod_journal.ops {
            let start_pos = prod_events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        constant::brain::unpack::TxJournalEvent::OpStart { op_index, .. }
                            if *op_index == op.op_index
                    )
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing OpStart({}) in production WAL: {prod_events:?}",
                        op.op_index
                    )
                });
            let done_pos = prod_events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        constant::brain::unpack::TxJournalEvent::OpDone { op_index }
                            if *op_index == op.op_index
                    )
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing OpDone({}) in production WAL: {prod_events:?}",
                        op.op_index
                    )
                });
            assert!(
                applying_pos < start_pos && start_pos < done_pos,
                "production WAL ordering violated for op {}: applying={applying_pos}, start={start_pos}, done={done_pos}",
                op.op_index
            );
            if let constant::brain::unpack::TxJournalEvent::OpStart {
                backup_path: Some(bp),
                ..
            } = &prod_events[start_pos]
            {
                assert!(
                    bp.contains("/rollback/"),
                    "overwrite OpStart backup_path must live under rollback/: {bp}"
                );
                saw_overwrite_backup = true;
            }
        }
        assert!(
            saw_overwrite_backup,
            "production WAL must record an overwrite OpStart with backup_path=Some (Weak Test A): {prod_events:?}"
        );
        // Verify conflicts report specifically blocked `MEMORY.md` via nested topic conflict (Weak Test B)!
        let conflicts_arr = app_a_j["conflicts"].as_array().unwrap();
        assert!(
            conflicts_arr.iter().any(
                |c| c["artifact_id"].as_str() == Some("core/claude/global-memory/sub/topic.md")
            ),
            "nested sub/topic.md must appear in conflicts: {conflicts_arr:?}"
        );
        assert!(
            conflicts_arr
                .iter()
                .any(|c| c["artifact_id"].as_str() == Some("core/claude/global-memory/MEMORY.md")),
            "otherwise-fast-forwardable MEMORY.md must be blocked by nested topic conflict (P1-08): {conflicts_arr:?}"
        );

        // P0-03: Same-name MCP server `"shared"` on Linux MUST NOT be overwritten!
        let linux_cj: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(linux.claude_home.join(".claude.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            linux_cj["mcpServers"]["shared"]["args"][0].as_str(),
            Some("linux-local-shared"),
            "first-time MCP server collision MUST NOT overwrite destination server (P0-03): {linux_cj}"
        );

        // P1-08: Nested `sub/topic.md` conflict MUST block root `MEMORY.md` from advancing!
        assert_eq!(
            fs::read_to_string(linux.claude_home.join("memory/MEMORY.md")).unwrap(),
            "# Root v1\n",
            "nested sub/topic.md conflict MUST prevent root MEMORY.md from advancing (P1-08)"
        );

        // P0-03: Delete converged `same.md` on Linux, re-unpack -> PreserveLocalDeletion (MUST NOT resurrect)!
        fs::remove_file(linux.claude_home.join("commands/same.md")).unwrap();
        let dry_b = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r2_a.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        let dry_b_j: serde_json::Value = serde_json::from_str(&out(&dry_b)).unwrap();
        let plan_b = dry_b_j["wiring_plan"]["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            linux
                .run(
                    &linux.home,
                    &[
                        "brain",
                        "unpack",
                        arc_r2_a.to_str().unwrap(),
                        "--identity",
                        linux_key.to_str().unwrap(),
                        "--trust",
                        "--apply-wiring",
                        "--approve-plan",
                        &plan_b,
                        "--json",
                    ],
                )
                .status
                .success()
        );
        assert!(
            !linux.claude_home.join("commands/same.md").exists(),
            "converged wiring file baseline must preserve subsequent local deletion (P0-03)"
        );
    }

    // -----------------------------------------------------------------------
    // 4. P1-06 & P1-07: Deliberate newer revert B->A, legacy baseline park,
    //    and distinct deterministic origin_id for identical $HOME on different hosts!
    // -----------------------------------------------------------------------
    {
        let b_with_ts = constant::brain::unpack::ArtifactBaseline {
            peer_id: "peer-1".to_string(),
            artifact_id: "a".to_string(),
            accepted_pack_id: "p2".to_string(),
            shared_portable_sha256: "sha_B".to_string(),
            installed_native_sha256: "sha_B".to_string(),
            transformation_version: "1".to_string(),
            binding_revision: 0,
            state: "active".to_string(),
            accepted_pack_created_at: "2026-12-10T00:00:00Z".to_string(),
            seen_revisions: vec!["sha_A".to_string(), "sha_B".to_string()],
        };
        // Stale Day-0 replay (older ts, no declared base) -> KeepLocal!
        assert_eq!(
            constant::brain::unpack::decide_three_way(
                Some(&b_with_ts),
                None,
                Some("sha_B"),
                "sha_A",
                Some("2026-12-01T00:00:00Z"),
            ),
            constant::brain::unpack::SyncDecision::KeepLocal
        );
        // Deliberate newer revert B -> A (newer ts + declared_base == sha_B) -> FastForward!
        assert_eq!(
            constant::brain::unpack::decide_three_way(
                Some(&b_with_ts),
                Some("sha_B"),
                Some("sha_B"),
                "sha_A",
                Some("2026-12-15T00:00:00Z"),
            ),
            constant::brain::unpack::SyncDecision::FastForward
        );
        // Pre-hardening legacy baseline (empty accepted_pack_created_at, no declared base) -> ConflictPark!
        let mut legacy_b = b_with_ts.clone();
        legacy_b.accepted_pack_created_at.clear();
        assert_eq!(
            constant::brain::unpack::decide_three_way(
                Some(&legacy_b),
                None,
                Some("sha_B"),
                "sha_C",
                Some("2026-12-15T00:00:00Z"),
            ),
            constant::brain::unpack::SyncDecision::ConflictPark
        );

        // P1-07 & P1-32: Identical $HOME on two hosts (`CONSTANT_MACHINE_HOST` differs) -> distinct
        // origin_ids, using a strictly cleared & isolated environment (ZERO inherited runtime overrides)!
        let same_home = root.join("identical-home-path");
        fs::create_dir_all(&same_home).unwrap();
        let run_isolated_host = |host: &str, out_path: &Path| {
            let mut cmd = Command::new(BIN);
            cmd.env_clear();
            cmd.env("PATH", "/usr/bin:/bin");
            cmd.args([
                "brain",
                "pack",
                "--out",
                out_path.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--json",
            ])
            .current_dir(&same_home)
            .env("HOME", &same_home)
            .env("CODEX_HOME", same_home.join(".codex"))
            .env("CLAUDE_CONFIG_DIR", same_home.join(".claude"))
            .env("XDG_CONFIG_HOME", same_home.join(".config"))
            .env("XDG_DATA_HOME", same_home.join(".local/share"))
            .env("XDG_STATE_HOME", same_home.join(".local/state"))
            .env("CONSTANT_MACHINE_HOST", host)
            .env("CONSTANT_NO_UPDATE_CHECK", "1")
            .output()
            .unwrap()
        };
        let o_host_a = run_isolated_host("workstation-alpha", &xfer.join("host-a.cbrain"));
        let o_host_b = run_isolated_host("workstation-beta", &xfer.join("host-b.cbrain"));
        assert!(o_host_a.status.success() && o_host_b.status.success());
        let id_a = serde_json::from_str::<serde_json::Value>(&out(&o_host_a)).unwrap()["origin_id"]
            .as_str()
            .unwrap()
            .to_string();
        let id_b = serde_json::from_str::<serde_json::Value>(&out(&o_host_b)).unwrap()["origin_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(
            id_a, id_b,
            "identical $HOME on different hosts MUST produce distinct origin_ids (P1-07)"
        );
    }

    // -----------------------------------------------------------------------
    // 5. P0-06 (cross-conversation trail volume hijack rejected),
    //    P1-18 (initialized CODEX_HOME missing state_5.sqlite fails loudly),
    //    P1-23 (volume-only purge preserves surviving chapter's engram),
    //    P1-24 (--no-snapshots unpack activates engram matching local Dry Master source_sha256)!
    // -----------------------------------------------------------------------
    {
        let p_mac = Machine::new(&root, "p-mac");
        let p_lin = Machine::new(&root, "p-lin");
        let repo_mac = p_mac.home.join("dev/proj");
        let repo_lin = p_lin.home.join("dev/proj");
        create_git_repo(
            &repo_mac,
            "https://github.com/acme/proj.git",
            "app.rs",
            "pub fn run() {}\n",
        );
        clone_repo_with_origin(
            &repo_mac,
            &repo_lin,
            "https://github.com/acme/proj.git",
            false,
        );

        // Record ch01 and ch02 on p_mac!
        let ch1_file = xfer.join("p-ch1.json");
        let ch2_file = xfer.join("p-ch2.json");
        fs::write(
            &ch1_file,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "conv-purge-vol", "source_format": "claude", "cwd": repo_mac.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Chapter 1 unique prompt VOL_CH1"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Chapter 1 reply"}]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            &ch2_file,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "conv-purge-vol", "source_format": "claude", "cwd": repo_mac.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Chapter 1 unique prompt VOL_CH1"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Chapter 1 reply"}]},
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Chapter 2 unique prompt VOL_CH2"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Chapter 2 reply"}]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let r1 = p_mac.run(
            &repo_mac,
            &["record", "--session", ch1_file.to_str().unwrap(), "--json"],
        );
        assert!(r1.status.success(), "r1 failed: {}", err(&r1));
        let r1_j: serde_json::Value = serde_json::from_str(&out(&r1)).unwrap();
        let ch1_source_sha = r1_j["source_sha256"].as_str().unwrap().to_string();
        let conv_handle = r1_j["handle"].as_str().unwrap().to_string();

        let r2 = p_mac.run(
            &repo_mac,
            &[
                "record",
                "--session",
                ch2_file.to_str().unwrap(),
                "--force",
                "--json",
            ],
        );
        assert!(r2.status.success(), "r2 failed: {}", err(&r2));
        let r2_j: serde_json::Value = serde_json::from_str(&out(&r2)).unwrap();
        let ch2_source_sha = r2_j["source_sha256"].as_str().unwrap().to_string();

        // P1-18 & Weak Test C repair: Missing `state_5.sqlite` MUST fail loudly across
        // ALL CODEX_HOME profile states (empty uninitialized, auth.json-only, config.toml-only),
        // leaving ZERO orphan rollout files, ZERO orphan `session_index.jsonl`, ZERO trail
        // mutations, AND preserving an existing reused Codex projection byte-for-byte!
        let count_codex_rollouts = |codex_dir: &Path| -> usize {
            fn walk(d: &Path, acc: &mut usize) {
                let Ok(rd) = fs::read_dir(d) else { return };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, acc);
                    } else if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                        *acc += 1;
                    }
                }
            }
            let mut n = 0;
            walk(&codex_dir.join("sessions"), &mut n);
            n
        };
        let trail_path_mac = p_mac.home.join(".constant/trail.jsonl");
        let trail_before_c = fs::read_to_string(&trail_path_mac).unwrap();

        // Case 1: Completely empty / uninitialized CODEX_HOME (P1-18!)
        fs::create_dir_all(&p_mac.codex_home).unwrap();
        let bad_codex_empty = p_mac.run(&repo_mac, &["restore", &conv_handle, "--to", "codex"]);
        let bad_empty_err = err(&bad_codex_empty);
        assert!(
            !bad_codex_empty.status.success(),
            "restore --to codex MUST fail loudly even on empty uninitialized CODEX_HOME (P1-18)"
        );
        assert!(
            bad_empty_err.contains("Codex registry") && bad_empty_err.contains("state_5.sqlite"),
            "stderr must report missing Codex registry on empty profile: {bad_empty_err}"
        );
        assert_eq!(count_codex_rollouts(&p_mac.codex_home), 0);
        assert!(
            !p_mac.codex_home.join("session_index.jsonl").exists(),
            "failed Codex registration MUST NOT write session_index.jsonl (P1-18 / Weak Test C)"
        );
        assert_eq!(
            fs::read_to_string(&trail_path_mac).unwrap(),
            trail_before_c,
            "failed Codex registration MUST NOT mutate trail.jsonl (Weak Test C)"
        );

        // Case 2: `auth.json`-only CODEX_HOME
        fs::write(p_mac.codex_home.join("auth.json"), "{}").unwrap();
        let bad_codex_restore = p_mac.run(&repo_mac, &["restore", &conv_handle, "--to", "codex"]);
        let bad_err = err(&bad_codex_restore);
        assert!(
            !bad_codex_restore.status.success(),
            "restore --to codex MUST fail loudly when auth.json exists without state_5.sqlite (P1-18)"
        );
        assert!(
            bad_err.contains("Codex registry") && bad_err.contains("state_5.sqlite"),
            "stderr must report missing Codex registry explicitly (Weak Test C): {bad_err}"
        );
        assert_eq!(count_codex_rollouts(&p_mac.codex_home), 0);
        assert!(!p_mac.codex_home.join("session_index.jsonl").exists());
        assert_eq!(fs::read_to_string(&trail_path_mac).unwrap(), trail_before_c);
        fs::remove_file(p_mac.codex_home.join("auth.json")).unwrap();

        // Case 3: `config.toml`-only CODEX_HOME
        fs::write(
            p_mac.codex_home.join("config.toml"),
            "model = \"gpt-5.4\"\n",
        )
        .unwrap();
        let bad_codex_cfg = p_mac.run(&repo_mac, &["restore", &conv_handle, "--to", "codex"]);
        let bad_cfg_err = err(&bad_codex_cfg);
        assert!(
            !bad_codex_cfg.status.success(),
            "restore --to codex MUST fail loudly when config.toml exists without state_5.sqlite (P1-18)"
        );
        assert!(
            bad_cfg_err.contains("Codex registry") && bad_cfg_err.contains("state_5.sqlite"),
            "stderr must report missing Codex registry for config.toml-only profile: {bad_cfg_err}"
        );
        assert_eq!(count_codex_rollouts(&p_mac.codex_home), 0);
        assert!(!p_mac.codex_home.join("session_index.jsonl").exists());
        assert_eq!(fs::read_to_string(&trail_path_mac).unwrap(), trail_before_c);
        fs::remove_file(p_mac.codex_home.join("config.toml")).unwrap();

        // Case 4: Reused Codex projection preserves original rollout bytes atomically if
        // SQLite registration fails on re-carry (P1-18 / Weak Test C)!
        {
            let reuse_mac = Machine::new(&root, "p-codex-reuse");
            fs::create_dir_all(&reuse_mac.codex_home).unwrap();
            let rdb = reuse_mac.codex_home.join("state_5.sqlite");
            {
                let conn = rusqlite::Connection::open(&rdb).unwrap();
                conn.execute_batch(
                    "CREATE TABLE threads (
                        id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL, source TEXT NOT NULL, model_provider TEXT NOT NULL,
                        cwd TEXT NOT NULL, title TEXT NOT NULL, sandbox_policy TEXT NOT NULL,
                        approval_mode TEXT NOT NULL, tokens_used INTEGER NOT NULL DEFAULT 0,
                        has_user_event INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
                        git_branch TEXT, cli_version TEXT NOT NULL, first_user_message TEXT NOT NULL,
                        memory_mode TEXT NOT NULL DEFAULT 'enabled', preview TEXT NOT NULL DEFAULT ''
                    );",
                )
                .unwrap();
            }
            let c_init = reuse_mac.run(
                &repo_mac,
                &[
                    "carry",
                    "--session",
                    ch1_file.to_str().unwrap(),
                    "--to",
                    "codex",
                    "--json",
                ],
            );
            assert!(
                c_init.status.success(),
                "reuse seed carry failed: {}",
                err(&c_init)
            );
            let c_init_j: serde_json::Value = serde_json::from_str(&out(&c_init)).unwrap();
            let reused_rollout_path = PathBuf::from(c_init_j["path"].as_str().unwrap());
            let original_rollout_bytes = fs::read(&reused_rollout_path).unwrap();
            let idx_before =
                fs::read_to_string(reuse_mac.codex_home.join("session_index.jsonl")).unwrap();
            let trail_before_reuse =
                fs::read_to_string(reuse_mac.home.join(".constant/trail.jsonl")).unwrap();
            // Now delete `state_5.sqlite` and attempt to refresh/overwrite the reused Codex projection!
            fs::remove_file(&rdb).unwrap();
            let c_fail = reuse_mac.run(
                &repo_mac,
                &[
                    "carry",
                    "--session",
                    ch2_file.to_str().unwrap(),
                    "--to",
                    "codex",
                    "--json",
                ],
            );
            assert!(
                !c_fail.status.success(),
                "reused Codex projection carry MUST fail loudly when state_5.sqlite is absent (P1-18)"
            );
            let c_fail_err = err(&c_fail);
            assert!(
                c_fail_err.contains("state_5.sqlite") || c_fail_err.contains("register"),
                "Weak Test C: reused failure must report specific registry error, got: {c_fail_err}"
            );
            assert_eq!(
                fs::read(&reused_rollout_path).unwrap(),
                original_rollout_bytes,
                "failed registration on reused Codex projection MUST restore original rollout bytes (P1-18 / Weak Test C)"
            );
            assert_eq!(
                fs::read_to_string(reuse_mac.codex_home.join("session_index.jsonl")).unwrap(),
                idx_before,
                "failed reuse carry MUST NOT append to session_index.jsonl"
            );
            assert_eq!(
                fs::read_to_string(reuse_mac.home.join(".constant/trail.jsonl")).unwrap(),
                trail_before_reuse,
                "Weak Test C: failed reuse carry MUST leave trail.jsonl unchanged"
            );
        }

        // Case 5 (P1-18): Redirected `sqlite_home` in Codex `config.toml` is respected!
        // Case 6 (R4-P1-02): Post-SQLite `session_index.jsonl` failure compensates BOTH SQLite row AND rollout!
        {
            let redir_mac = Machine::new(&root, "p-codex-sqlite-redir");
            fs::create_dir_all(&redir_mac.codex_home).unwrap();
            let custom_sqlite_dir = redir_mac.home.join("custom-codex-db");
            fs::create_dir_all(&custom_sqlite_dir).unwrap();
            let rdb = custom_sqlite_dir.join("state_5.sqlite");
            {
                let conn = rusqlite::Connection::open(&rdb).unwrap();
                conn.execute_batch(
                    "CREATE TABLE threads (
                        id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL, source TEXT NOT NULL, model_provider TEXT NOT NULL,
                        cwd TEXT NOT NULL, title TEXT NOT NULL, sandbox_policy TEXT NOT NULL,
                        approval_mode TEXT NOT NULL, tokens_used INTEGER NOT NULL DEFAULT 0,
                        has_user_event INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
                        git_branch TEXT, cli_version TEXT NOT NULL, first_user_message TEXT NOT NULL,
                        memory_mode TEXT NOT NULL DEFAULT 'enabled', preview TEXT NOT NULL DEFAULT ''
                    );",
                )
                .unwrap();
            }
            fs::write(
                redir_mac.codex_home.join("config.toml"),
                format!("sqlite_home = \"{}\"\n", custom_sqlite_dir.display()),
            )
            .unwrap();

            // Block `session_index.jsonl` with a directory so post-SQLite index append fails (R4-P1-02)!
            let blocking_idx_dir = redir_mac.codex_home.join("session_index.jsonl");
            fs::create_dir_all(&blocking_idx_dir).unwrap();
            let c_idx_fail = redir_mac.run(
                &repo_mac,
                &[
                    "carry",
                    "--session",
                    ch1_file.to_str().unwrap(),
                    "--to",
                    "codex",
                    "--json",
                ],
            );
            assert!(
                !c_idx_fail.status.success(),
                "R4-P1-02: unwritable session_index.jsonl MUST fail carry loudly"
            );
            let err_idx = err(&c_idx_fail);
            assert!(
                err_idx.contains("session_index.jsonl"),
                "R4-P1-02: error must mention session_index.jsonl, got: {err_idx}"
            );
            assert_eq!(
                count_codex_rollouts(&redir_mac.codex_home),
                0,
                "R4-P1-02: failed session_index.jsonl MUST unlink orphan rollout"
            );
            {
                let conn = rusqlite::Connection::open(&rdb).unwrap();
                let cnt: i64 = conn
                    .query_row("SELECT COUNT(*) FROM threads", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(
                    cnt, 0,
                    "R4-P1-02: failed session_index.jsonl MUST roll back committed SQLite thread row"
                );
            }

            // Now remove the blocking dir -> redirected `sqlite_home` carry MUST succeed and register in `custom_sqlite_dir/state_5.sqlite`!
            fs::remove_dir(&blocking_idx_dir).unwrap();
            let c_ok = redir_mac.run(
                &repo_mac,
                &[
                    "carry",
                    "--session",
                    ch1_file.to_str().unwrap(),
                    "--to",
                    "codex",
                    "--json",
                ],
            );
            assert!(
                c_ok.status.success(),
                "P1-18: redirected sqlite_home carry failed: {}",
                err(&c_ok)
            );
            assert!(
                !redir_mac.codex_home.join("state_5.sqlite").exists(),
                "must NOT create unused state_5.sqlite in default CODEX_HOME when sqlite_home is redirected"
            );
            {
                let conn = rusqlite::Connection::open(&rdb).unwrap();
                let cnt: i64 = conn
                    .query_row("SELECT COUNT(*) FROM threads", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(
                    cnt, 1,
                    "P1-18: thread row MUST land in redirected sqlite_home/state_5.sqlite"
                );
            }
        }

        // P1-23 & Weak Test E repair: Establish a GENUINE TWO-PEER divergent `ch02` lineage
        // (Peer 2 independently records `ch01` then a divergent `ch02` for the EXACT SAME
        // `conv-purge-vol` conversation, then packs & unpacks into `p_mac`, so `p_mac`'s real
        // `trail.jsonl` genuinely holds TWO distinct `chapter == 2` lineage heads!) before
        // purging ONLY Peer 2's `ch02` by `--match-sha`!
        let p_peer2 = Machine::new(&root, "p-peer2-div");
        let repo_peer2 = p_peer2.home.join("dev/repo-p");
        create_git_repo(
            &repo_peer2,
            "git@github.com:acme/p2-prov.git",
            "app.rs",
            "pub fn run() {}\n",
        );
        let p_mac_key_e = xfer.join("pmac-e.key");
        assert!(
            p_mac
                .run(
                    &p_mac.home,
                    &["brain", "keygen", "--out", p_mac_key_e.to_str().unwrap()],
                )
                .status
                .success()
        );
        let p_mac_pub_e = PathBuf::from(format!("{}.pub", p_mac_key_e.display()));
        let ch1_peer2 = xfer.join("p-peer2-ch1.json");
        fs::write(
            &ch1_peer2,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "conv-purge-vol", "source_format": "claude", "cwd": repo_peer2.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Chapter 1 unique prompt VOL_CH1"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Chapter 1 reply"}]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let ch2_div_file = xfer.join("p-ch2-div.json");
        fs::write(
            &ch2_div_file,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "conv-purge-vol", "source_format": "claude", "cwd": repo_peer2.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Chapter 1 unique prompt VOL_CH1"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Chapter 1 reply"}]},
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Divergent peer chapter 2 prompt VOL_CH2_DIV"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Divergent peer chapter 2 reply"}]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let r_p2_1 = p_peer2.run(
            &repo_peer2,
            &["record", "--session", ch1_peer2.to_str().unwrap(), "--json"],
        );
        assert!(
            r_p2_1.status.success(),
            "peer2 ch1 failed: {}",
            err(&r_p2_1)
        );
        let r2_div = p_peer2.run(
            &repo_peer2,
            &[
                "record",
                "--session",
                ch2_div_file.to_str().unwrap(),
                "--force",
                "--json",
            ],
        );
        assert!(
            r2_div.status.success(),
            "peer2 ch2 failed: {}",
            err(&r2_div)
        );
        let r2_div_j: serde_json::Value = serde_json::from_str(&out(&r2_div)).unwrap();
        assert_eq!(
            r2_div_j["chapter"].as_u64(),
            Some(2),
            "peer2 divergent record MUST genuinely allocate chapter 2 (Weak Test E): {r2_div_j}"
        );
        let ch2_div_source_sha = r2_div_j["source_sha256"].as_str().unwrap().to_string();
        assert_ne!(ch2_div_source_sha, ch2_source_sha);

        // Pack Peer 2's genuine divergent `ch02` and unpack into `p_mac`!
        let peer2_arc = xfer.join("peer2-div-ch2.cbrain");
        assert!(
            p_peer2
                .run(
                    &p_peer2.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        peer2_arc.to_str().unwrap(),
                        "--recipient-file",
                        p_mac_pub_e.to_str().unwrap(),
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let u_div = p_mac.run(
            &p_mac.home,
            &[
                "brain",
                "unpack",
                peer2_arc.to_str().unwrap(),
                "--identity",
                p_mac_key_e.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(
            u_div.status.success(),
            "unpack peer2 div failed: {}",
            err(&u_div)
        );
        // Confirm `p_mac`'s REAL `trail.jsonl` literally contains TWO distinct `chapter == 2` rows!
        let ch2_trail_rows: Vec<serde_json::Value> = fs::read_to_string(&trail_path_mac)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["n"].as_u64() == Some(2))
            .collect();
        assert_eq!(
            ch2_trail_rows.len(),
            2,
            "trail.jsonl MUST hold TWO genuine divergent chapter-2 lineage rows from two peers (Weak Test E): {ch2_trail_rows:?}"
        );

        for summary in [
            "Ch1 scar to prune",
            "Ch2 peer-A divergent scar to prune",
            "Ch2 scar MUST survive",
        ] {
            assert!(
                p_mac
                    .run(
                        &repo_mac,
                        &[
                            "engrams",
                            "add",
                            "--repo",
                            repo_mac.to_str().unwrap(),
                            "--kind",
                            "scar",
                            "--file",
                            "app.rs",
                            "--summary",
                            summary,
                            "--json",
                        ],
                    )
                    .status
                    .success()
            );
        }
        // Tag provenances: Ch1 -> (ch1, ch1_source_sha), peer-2 Ch2 -> (ch2, ch2_div_source_sha),
        // surviving Ch2 -> (ch2, ch2_source_sha) — matching the TWO real ch02 rows in `trail.jsonl`!
        let eng_path = p_mac.home.join(".constant/engrams.jsonl");
        let mut patched_lines = Vec::new();
        for line in fs::read_to_string(&eng_path).unwrap().lines() {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            let sum = v["summary"].as_str().unwrap();
            let (ch, sha) = if sum.contains("Ch1") {
                (1u32, &ch1_source_sha)
            } else if sum.contains("peer-A") {
                (2u32, &ch2_div_source_sha)
            } else {
                (2u32, &ch2_source_sha)
            };
            v["provenance"] = serde_json::json!({
                "handle": conv_handle,
                "chapter": ch,
                "turn": 1,
                "source_sha256": sha,
            });
            patched_lines.push(serde_json::to_string(&v).unwrap());
        }
        fs::write(&eng_path, format!("{}\n", patched_lines.join("\n"))).unwrap();

        // Purge ch01 AND peer-2's divergent ch02 by exact `source_sha256` -> surviving ch02 MUST remain!
        let purge_vol = p_mac.run(
            &repo_mac,
            &["purge", "--match-sha", &ch1_source_sha, "--json"],
        );
        assert!(
            purge_vol.status.success(),
            "volume purge ch1 failed: {}",
            err(&purge_vol)
        );
        let purge_div = p_mac.run(
            &repo_mac,
            &["purge", "--match-sha", &ch2_div_source_sha, "--json"],
        );
        assert!(
            purge_div.status.success(),
            "volume purge ch2_div failed: {}",
            err(&purge_div)
        );
        let remaining_engs = fs::read_to_string(&eng_path).unwrap();
        assert!(
            !remaining_engs.contains("Ch1 scar to prune"),
            "volume purge must prune ch01's engram (P1-23): {remaining_engs}"
        );
        assert!(
            !remaining_engs.contains("Ch2 peer-A divergent scar to prune"),
            "volume purge must prune peer-2's purged ch02 engram (P1-23): {remaining_engs}"
        );
        assert!(
            remaining_engs.contains("Ch2 scar MUST survive"),
            "volume-only purge of genuine divergent same-chapter ch02 MUST preserve surviving ch02's engram (Weak Test E / P1-23): {remaining_engs}"
        );

        // Add a WRONG-HANDLE negative-control engram sharing `ch2_source_sha` with an unrelated
        // handle `"wrong-conv-999"` so Weak Test F / P1-24 proves `--no-snapshots` binds evidence
        // to `(handle, source_sha256)` and rejects mismatched handles!
        assert!(
            p_mac
                .run(
                    &repo_mac,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        repo_mac.to_str().unwrap(),
                        "--kind",
                        "scar",
                        "--file",
                        "app.rs",
                        "--summary",
                        "Wrong-handle scar MUST NOT activate via --no-snapshots",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let mut patched_f = Vec::new();
        for line in fs::read_to_string(&eng_path).unwrap().lines() {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            if v["summary"].as_str()
                == Some("Wrong-handle scar MUST NOT activate via --no-snapshots")
            {
                v["provenance"] = serde_json::json!({
                    "handle": "wrong-conv-999",
                    "chapter": 2,
                    "turn": 1,
                    "source_sha256": ch2_source_sha,
                });
            }
            patched_f.push(serde_json::to_string(&v).unwrap());
        }
        fs::write(&eng_path, format!("{}\n", patched_f.join("\n"))).unwrap();

        // Also seed wrong-chapter AND wrong-repo engrams sharing `ch2_source_sha` & `handle`
        // so Weak Test F verifies EVERY eligibility dimension (handle, chapter, repo, head — P1-24)!
        assert!(
            p_mac
                .run(
                    &repo_mac,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        repo_mac.to_str().unwrap(),
                        "--kind",
                        "scar",
                        "--file",
                        "app.rs",
                        "--summary",
                        "Wrong-chapter scar MUST NOT activate via --no-snapshots",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        assert!(
            p_mac
                .run(
                    &repo_mac,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        repo_mac.to_str().unwrap(),
                        "--kind",
                        "scar",
                        "--file",
                        "app.rs",
                        "--summary",
                        "Wrong-repo scar MUST NOT activate via --no-snapshots",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let mut patched_f2 = Vec::new();
        for line in fs::read_to_string(&eng_path).unwrap().lines() {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            if v["summary"].as_str()
                == Some("Wrong-chapter scar MUST NOT activate via --no-snapshots")
            {
                v["provenance"] = serde_json::json!({
                    "handle": conv_handle,
                    "chapter": 9,
                    "turn": 1,
                    "source_sha256": ch2_source_sha,
                });
            } else if v["summary"].as_str()
                == Some("Wrong-repo scar MUST NOT activate via --no-snapshots")
            {
                v["repo_key"] = serde_json::json!("repo-wrong-key-999999");
                v["provenance"] = serde_json::json!({
                    "handle": conv_handle,
                    "chapter": 2,
                    "turn": 1,
                    "source_sha256": ch2_source_sha,
                });
            }
            patched_f2.push(serde_json::to_string(&v).unwrap());
        }
        fs::write(&eng_path, format!("{}\n", patched_f2.join("\n"))).unwrap();

        // P1-24 & Weak Test F: Pre-record genuine chapter 1 THEN chapter 2 (`ch1_file` -> `ch2_file`)
        // on `p_lin` so `p_lin`'s local vault holds `ch2_source_sha` with matching handle, chapter 2
        // ancestry, matching repo_key, and surviving lineage head!
        let r_lin_ch1 = p_lin.run(
            &repo_lin,
            &["record", "--session", ch1_file.to_str().unwrap(), "--json"],
        );
        assert!(
            r_lin_ch1.status.success(),
            "p_lin ch1 record failed: {}",
            err(&r_lin_ch1)
        );
        let r_lin = p_lin.run(
            &repo_lin,
            &["record", "--session", ch2_file.to_str().unwrap(), "--json"],
        );
        assert!(
            r_lin.status.success(),
            "p_lin ch2 record failed: {}",
            err(&r_lin)
        );
        let r_lin_j: serde_json::Value = serde_json::from_str(&out(&r_lin)).unwrap();
        assert_eq!(
            r_lin_j["chapter"].as_u64(),
            Some(2),
            "p_lin local Dry Master must establish genuine chapter 2 ancestry for Weak Test F"
        );
        assert_eq!(
            r_lin_j["source_sha256"].as_str(),
            Some(ch2_source_sha.as_str()),
            "p_lin local Dry Master must carry identical source_sha256 for P1-24 test"
        );
        let p_lin_key = xfer.join("plin.key");
        let kg_p = p_lin.run(
            &p_lin.home,
            &["brain", "keygen", "--out", p_lin_key.to_str().unwrap()],
        );
        assert!(kg_p.status.success(), "p_lin keygen failed: {}", err(&kg_p));
        let p_lin_pub = PathBuf::from(format!("{}.pub", p_lin_key.display()));
        let no_snap_arc = xfer.join("no-snap-prov.cbrain");
        let p_ns = p_mac.run(
            &p_mac.home,
            &[
                "brain",
                "pack",
                "--out",
                no_snap_arc.to_str().unwrap(),
                "--recipient-file",
                p_lin_pub.to_str().unwrap(),
                "--no-snapshots",
                "--workspace-root",
                p_mac.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(p_ns.status.success(), "no-snap pack failed: {}", err(&p_ns));

        // Bind `repo_lin` via calibrate, then unpack `--no-snapshots` archive -> ch2 engram MUST activate!
        let u_ns = p_lin.run(
            &p_lin.home,
            &[
                "brain",
                "unpack",
                no_snap_arc.to_str().unwrap(),
                "--identity",
                p_lin_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(
            u_ns.status.success(),
            "no-snap unpack failed: {}",
            err(&u_ns)
        );
        let cal_ns = p_lin.run(
            &p_lin.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                p_lin.home.join("dev").to_str().unwrap(),
                "--approve",
                "--json",
            ],
        );
        assert!(
            cal_ns.status.success(),
            "calibrate failed: {}",
            err(&cal_ns)
        );
        let u_ns2 = p_lin.run(
            &p_lin.home,
            &[
                "brain",
                "unpack",
                no_snap_arc.to_str().unwrap(),
                "--identity",
                p_lin_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(u_ns2.status.success());
        // Weak Test F repair: verify FULL eligibility of the activated engram — active `good_law`
        // status, canonical destination `repo_root`, zero veto, single deduplicated evidence_id
        // (even after re-unpacking a 3rd time!), AND live CLI engram eligibility!
        let u_ns3 = p_lin.run(
            &p_lin.home,
            &[
                "brain",
                "unpack",
                no_snap_arc.to_str().unwrap(),
                "--identity",
                p_lin_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(u_ns3.status.success());
        let lin_engs_raw = fs::read_to_string(p_lin.home.join(".constant/engrams.jsonl")).unwrap();
        let lin_engs_parsed: Vec<serde_json::Value> = lin_engs_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let matching: Vec<&serde_json::Value> = lin_engs_parsed
            .iter()
            .filter(|e| e["summary"].as_str() == Some("Ch2 scar MUST survive"))
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "must have exactly ONE deduplicated engram after repeated --no-snapshots unpacks (Weak Test F): {lin_engs_raw}"
        );
        let eng_j = matching[0];
        let canon_repo_lin = fs::canonicalize(&repo_lin)
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert_eq!(
            eng_j["status"].as_str(),
            Some("good_law"),
            "rebound engram must verify as active good_law (Weak Test F): {eng_j}"
        );
        assert_eq!(
            eng_j["repo_root"].as_str(),
            Some(canon_repo_lin.as_str()),
            "rebound engram repo_root must match canonical Linux checkout (Weak Test F): {eng_j}"
        );
        assert!(
            eng_j["overruled_by"].is_null(),
            "active engram must NOT be vetoed (Weak Test F): {eng_j}"
        );
        assert_eq!(
            eng_j["veto_events"].as_array().map(Vec::len).unwrap_or(0),
            0,
            "active engram must have zero veto_events (Weak Test F): {eng_j}"
        );
        assert_eq!(
            eng_j["evidence_ids"].as_array().map(Vec::len).unwrap_or(0),
            1,
            "repeated unpack must NOT duplicate evidence_ids (Weak Test F): {eng_j}"
        );
        // Weak Test F: wrong-handle, wrong-chapter, AND wrong-repo engrams MUST NOT activate via `--no-snapshots` (P1-24)!
        assert!(
            !lin_engs_raw.contains("Wrong-handle scar MUST NOT activate"),
            "wrong-handle engram sharing source_sha256 MUST be rejected under --no-snapshots (P1-24 / Weak Test F): {lin_engs_raw}"
        );
        assert!(
            !lin_engs_raw.contains("Wrong-chapter scar MUST NOT activate"),
            "wrong-chapter engram sharing handle+source_sha256 MUST be rejected under --no-snapshots (P1-24 / Weak Test F): {lin_engs_raw}"
        );
        assert!(
            !lin_engs_raw.contains("Wrong-repo scar MUST NOT activate"),
            "wrong-repo engram sharing handle+chapter+source_sha256 MUST be rejected under --no-snapshots (P1-24 / Weak Test F): {lin_engs_raw}"
        );
        // LIVE Shepardization evaluation (not just stored-row listing!) on `app.rs` AND whole repo (Weak Test F)!
        let shep_path = p_lin.run(
            &repo_lin,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_lin.to_str().unwrap(),
                "--path",
                "app.rs",
                "--json",
            ],
        );
        assert!(
            shep_path.status.success(),
            "live shepardize --path app.rs failed: {}",
            err(&shep_path)
        );
        let shep_path_j: serde_json::Value = serde_json::from_str(&out(&shep_path)).unwrap();
        assert!(
            shep_path_j["whisper_text"]
                .as_str()
                .is_some_and(|w| w.contains("Ch2 scar MUST survive")),
            "live shepardize --path app.rs MUST emit whisper for rebound engram (Weak Test F): {shep_path_j}"
        );
        let shep_repo = p_lin.run(
            &repo_lin,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_lin.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            shep_repo.status.success(),
            "shepardize repo failed: {}",
            err(&shep_repo)
        );
        let shep_repo_j: serde_json::Value = serde_json::from_str(&out(&shep_repo)).unwrap();
        assert!(
            shep_repo_j["good_law"].as_u64().unwrap_or(0) >= 1,
            "live repo-wide shepardize MUST evaluate rebound engram as good_law (Weak Test F): {shep_repo_j}"
        );
        let list_lin = p_lin.run(
            &repo_lin,
            &[
                "engrams",
                "list",
                "--repo",
                repo_lin.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            list_lin.status.success(),
            "engrams list failed: {}",
            err(&list_lin)
        );
        let list_j: serde_json::Value = serde_json::from_str(&out(&list_lin)).unwrap();
        assert!(
            list_j["engrams"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["summary"].as_str() == Some("Ch2 scar MUST survive")
                    && e["status"].as_str() == Some("good_law")),
            "live engrams list must confirm active good_law status on Linux (Weak Test F): {list_j}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn round3_hardening_all_p0_p1_negative_controls() {
    let root = tmpdir("round3-all-controls");
    let mac = Machine::new(&root, "r3-mac");
    let linux = Machine::new(&root, "r3-linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    let linux_key = xfer.join("r3-linux.key");
    let kg = linux.run(
        &linux.home,
        &["brain", "keygen", "--out", linux_key.to_str().unwrap()],
    );
    assert!(kg.status.success(), "keygen failed: {}", err(&kg));
    let linux_pub = PathBuf::from(format!("{}.pub", linux_key.display()));

    // -----------------------------------------------------------------------
    // 1. P0-07 + P0-08 + P0-02 (Strict WAL):
    //    - Surgical shared-ledger rollback deletes tx-added trail/tombstone/engram
    //      while PRESERVING concurrent independent record, purge tombstone, local engram,
    //      AND concurrent veto at a later timestamp!
    //    - Verified ownership refuses to delete a vault snapshot whose SHA changed OR a
    //      skill symlink whose target changed!
    //    - Corrupt interior WAL line FAILS loudly; truncated non-newline final line tolerated!
    //    - Repeated recovery is idempotent (second call returns 0).
    // -----------------------------------------------------------------------
    {
        let const_home = linux.home.join(".constant");
        fs::create_dir_all(&const_home).unwrap();

        // Seed trail.jsonl with 1 tx-inserted event + 1 concurrent independent record event!
        let trail_path = const_home.join("trail.jsonl");
        let tx_trail_row = serde_json::json!({
            "event_id": "tx-trail-ev-001",
            "ts": 1700000100u64,
            "conversation": "conv-tx",
            "n": 1,
            "from": "claude",
            "to": "record",
            "mode": "record",
            "id": "tx-src-1",
            "path": "/tmp/a",
            "slug": "tx"
        });
        let concurrent_trail_row = serde_json::json!({
            "event_id": "concurrent-record-ev-999",
            "ts": 1700000200u64,
            "conversation": "conv-local-concurrent",
            "n": 1,
            "from": "codex",
            "to": "record",
            "mode": "record",
            "id": "local-src-9",
            "path": "/tmp/b",
            "slug": "local"
        });
        fs::write(
            &trail_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&tx_trail_row).unwrap(),
                serde_json::to_string(&concurrent_trail_row).unwrap()
            ),
        )
        .unwrap();

        // Seed tombstones.jsonl with 1 tx-inserted tombstone + 1 concurrent local purge tombstone!
        let tomb_path = const_home.join("tombstones.jsonl");
        let tx_tomb = constant::brain::tombstone::TombstoneV1 {
            schema: constant::brain::tombstone::TOMBSTONE_SCHEMA.to_string(),
            event_id: "tx-tomb-ev-001".to_string(),
            origin_id: "peer-a".to_string(),
            ts: 1700000100,
            scope: constant::brain::tombstone::TombstoneScope::Volume,
            target_identity: "a".repeat(64),
            affected_handles: Vec::new(),
            affected_conversation_ids: Vec::new(),
            affected_volume_ids: vec!["a".repeat(64)],
            affected_source_identities: Vec::new(),
            causal_generation: 1,
        };
        let concurrent_purge_tomb = constant::brain::tombstone::TombstoneV1 {
            schema: constant::brain::tombstone::TOMBSTONE_SCHEMA.to_string(),
            event_id: "concurrent-local-purge-tomb-999".to_string(),
            origin_id: "local-machine".to_string(),
            ts: 1700000200,
            scope: constant::brain::tombstone::TombstoneScope::Volume,
            target_identity: "b".repeat(64),
            affected_handles: Vec::new(),
            affected_conversation_ids: Vec::new(),
            affected_volume_ids: vec!["b".repeat(64)],
            affected_source_identities: Vec::new(),
            causal_generation: 2,
        };
        fs::write(
            &tomb_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&tx_tomb).unwrap(),
                serde_json::to_string(&concurrent_purge_tomb).unwrap()
            ),
        )
        .unwrap();

        // Seed engrams.jsonl with:
        // (a) `tx-eng-new` inserted with `tx_mut_id` at ts=1700000100 -> MUST be removed!
        // (b) `eng-merged-untouched` merged with `tx_mut_id` at ts=1700000100 -> MUST revert to preimage!
        // (c) `eng-concurrent-vetoed` merged with `tx_mut_id` THEN concurrently vetoed in the EXACT SAME SECOND
        //     (`ts=1700000100`) with a different `last_mutation_id` -> veto MUST SURVIVE (P0-07)!
        // (d) `eng-concurrent-local` inserted independently in the exact same second -> MUST SURVIVE!
        let tx_mut_id = "mut-tx-r4-0001";
        let make_eng = |id: &str,
                        summary: &str,
                        updated_at: i64,
                        overruled: Option<&str>,
                        mut_id: Option<&str>| {
            constant::engram::Engram {
                schema: "constant-engram/v1".to_string(),
                id: id.to_string(),
                stable_id: None,
                legacy_ids: Vec::new(),
                repo_key: None,
                kind: constant::engram::EngramKind::Scar,
                repo_root: "/tmp/repo".to_string(),
                scope_glob: None,
                summary: summary.to_string(),
                dissent_reason: None,
                valence: -0.8,
                wins: 0,
                losses: 1,
                deps: Vec::new(),
                provenance: None,
                evidence_ids: Vec::new(),
                status: if overruled.is_some() {
                    constant::engram::LawStatus::Overruled
                } else {
                    constant::engram::LawStatus::GoodLaw
                },
                overruled_by: overruled.map(str::to_string),
                veto_events: Vec::new(),
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: 1700000000,
                updated_at_unix: updated_at,
                last_mutation_id: mut_id.map(str::to_string),
            }
        };
        let eng_tx_new = make_eng(
            "tx-eng-new",
            "tx inserted",
            1700000100,
            None,
            Some(tx_mut_id),
        );
        let eng_pre = make_eng(
            "eng-merged-untouched",
            "preimage summary",
            1700000050,
            None,
            Some("mut-prior-0"),
        );
        let eng_merged_cur = make_eng(
            "eng-merged-untouched",
            "merged summary",
            1700000100,
            None,
            Some(tx_mut_id),
        );
        let eng_veto_pre = make_eng(
            "eng-concurrent-vetoed",
            "before veto",
            1700000050,
            None,
            Some("mut-prior-1"),
        );
        let eng_veto_cur = make_eng(
            "eng-concurrent-vetoed",
            "before veto",
            1700000100, // SAME SECOND as tx merge! Only `last_mutation_id` distinguishes ownership (P0-07)!
            Some("local human veto"),
            Some("mut-independent-same-second-veto"),
        );
        let eng_local_new = make_eng(
            "eng-concurrent-local",
            "independent local",
            1700000100,
            None,
            Some("mut-independent-local"),
        );
        let eng_path = const_home.join("engrams.jsonl");
        fs::write(
            &eng_path,
            [&eng_tx_new, &eng_merged_cur, &eng_veto_cur, &eng_local_new]
                .iter()
                .map(|e| serde_json::to_string(e).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();

        // P0-08: Seed one vault snapshot whose digest CHANGED after publish + one skill link whose target CHANGED!
        let mod_snap = const_home.join("snapshots/conv-p08/ch01-mod.json");
        fs::create_dir_all(mod_snap.parent().unwrap()).unwrap();
        fs::write(&mod_snap, b"ORIGINAL_TX_SNAP").unwrap();
        let orig_snap_sha = constant::brain::archive::hash_regular_file_no_follow(&mod_snap)
            .unwrap()
            .0;
        // Concurrent third-party overwrite changes on-disk bytes!
        fs::write(&mod_snap, b"CONCURRENT_MODIFIED_SNAP").unwrap();

        let mod_link = linux.claude_home.join("skills/p08-repointed");
        #[cfg(unix)]
        {
            fs::create_dir_all(mod_link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("../../.agents/skills/repointed-other", &mod_link).unwrap();
        }

        let tx_id = "r3-surgical-p07-p08";
        let tx_dir = const_home.join("brain/transactions").join(tx_id);
        fs::create_dir_all(tx_dir.join("rollback")).unwrap();
        let journal = constant::brain::unpack::TransactionJournal {
            schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_id.to_string(),
            archive_sha256: "2".repeat(64),
            pack_id: "p-r3".to_string(),
            state: constant::brain::unpack::TxState::Prepared,
            updated_at: "2026-12-16T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };
        fs::write(
            tx_dir.join("journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();

        let preimage_file = tx_dir
            .join("rollback")
            .join(format!("engrams-{tx_mut_id}.json"));
        let preimage_bytes =
            serde_json::to_vec(&vec![eng_pre.clone(), eng_veto_pre.clone()]).unwrap();
        fs::write(&preimage_file, &preimage_bytes).unwrap();
        let preimage_sha = constant::brain::archive::hash_regular_file_no_follow(&preimage_file)
            .unwrap()
            .0;

        // Include a truncated final line WITHOUT trailing newline (P0-02 crash-mid-append tolerance)!
        let mut wal = String::new();
        for ev in [
            constant::brain::unpack::TxJournalEvent::State {
                state: constant::brain::unpack::TxState::Applying,
            },
            constant::brain::unpack::TxJournalEvent::TrailEventsAdded {
                event_ids: vec!["tx-trail-ev-001".to_string()],
            },
            constant::brain::unpack::TxJournalEvent::TombstonesAdded {
                event_ids: vec!["tx-tomb-ev-001".to_string()],
            },
            constant::brain::unpack::TxJournalEvent::EngramsMutated(
                constant::brain::unpack::TxEngramRollback {
                    mutation_id: tx_mut_id.to_string(),
                    inserted_ids: vec!["tx-eng-new".to_string()],
                    preimages_path: Some(preimage_file.display().to_string()),
                    preimages_sha256: Some(preimage_sha),
                    merge_ts: None,
                    merged_preimages: Vec::new(),
                },
            ),
            constant::brain::unpack::TxJournalEvent::VaultSnapshotIntent {
                path: mod_snap.display().to_string(),
                expected_sha256: orig_snap_sha.clone(),
                staging_dev_ino: None,
            },
            constant::brain::unpack::TxJournalEvent::VaultSnapshotPublished {
                path: mod_snap.display().to_string(),
                expected_sha256: orig_snap_sha,
            },
            constant::brain::unpack::TxJournalEvent::SkillLinkIntent {
                path: mod_link.display().to_string(),
                expected_target: "../../.agents/skills/orig-target".to_string(),
                staging_dev_ino: None,
            },
            constant::brain::unpack::TxJournalEvent::SkillLinkPublished {
                path: mod_link.display().to_string(),
                expected_target: "../../.agents/skills/orig-target".to_string(),
            },
        ] {
            wal.push_str(&serde_json::to_string(&ev).unwrap());
            wal.push('\n');
        }
        // Truncated incomplete trailing append (no newline) MUST be tolerated cleanly!
        wal.push_str("{\"ev\":\"op_start\",\"op_in");
        fs::write(tx_dir.join("journal.events.jsonl"), wal).unwrap();

        let rec1 = constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap();
        assert_eq!(rec1, 1);
        let rec2 = constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap();
        assert_eq!(rec2, 0, "repeated recovery must be idempotent");

        // Verify surgical P0-07 ledger results:
        let trail_after = fs::read_to_string(&trail_path).unwrap();
        assert!(!trail_after.contains("tx-trail-ev-001"));
        assert!(
            trail_after.contains("concurrent-record-ev-999"),
            "concurrent independent record MUST survive rollback (P0-07): {trail_after}"
        );
        let tomb_after = fs::read_to_string(&tomb_path).unwrap();
        assert!(!tomb_after.contains("tx-tomb-ev-001"));
        assert!(
            tomb_after.contains("concurrent-local-purge-tomb-999"),
            "concurrent local purge tombstone MUST survive rollback (P0-07): {tomb_after}"
        );
        let engs_after: Vec<constant::engram::Engram> = fs::read_to_string(&eng_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(!engs_after.iter().any(|e| e.id == "tx-eng-new"));
        assert_eq!(
            engs_after
                .iter()
                .find(|e| e.id == "eng-merged-untouched")
                .unwrap()
                .summary,
            "preimage summary"
        );
        assert_eq!(
            engs_after
                .iter()
                .find(|e| e.id == "eng-concurrent-vetoed")
                .unwrap()
                .overruled_by
                .as_deref(),
            Some("local human veto"),
            "concurrent veto at later timestamp MUST survive rollback (P0-07)"
        );
        assert!(engs_after.iter().any(|e| e.id == "eng-concurrent-local"));

        // Verify P0-08 verified ownership protected modified snapshot & repointed skill link:
        assert_eq!(
            fs::read(&mod_snap).unwrap(),
            b"CONCURRENT_MODIFIED_SNAP",
            "rollback MUST NOT delete vault snapshot whose digest changed (P0-08)"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(&mod_link).unwrap(),
            PathBuf::from("../../.agents/skills/repointed-other"),
            "rollback MUST NOT delete skill symlink whose target changed (P0-08)"
        );

        // Clean up synthetic test files before continuing.
        let _ = fs::remove_file(&trail_path);
        let _ = fs::remove_file(&tomb_path);
        let _ = fs::remove_file(&eng_path);
        let _ = fs::remove_file(&mod_snap);
        let _ = fs::remove_file(&mod_link);

        // P0-02 strict WAL: corrupted INTERIOR line (with trailing newline) MUST fail loudly!
        let corrupt_tx = const_home.join("brain/transactions/r3-corrupt-interior-wal");
        fs::create_dir_all(&corrupt_tx).unwrap();
        let c_journal = constant::brain::unpack::TransactionJournal {
            transfer_id: "r3-corrupt-interior-wal".to_string(),
            ..journal
        };
        fs::write(
            corrupt_tx.join("journal.json"),
            serde_json::to_vec(&c_journal).unwrap(),
        )
        .unwrap();
        fs::write(
            corrupt_tx.join("journal.events.jsonl"),
            "{\"ev\":\"state\",\"state\":\"applying\"}\n{CORRUPT_INTERIOR_JSON\n{\"ev\":\"state\",\"state\":\"applying\"}\n",
        )
        .unwrap();
        assert!(
            constant::brain::unpack::recover_incomplete_transactions(&const_home).is_err(),
            "corrupted interior line in journal.events.jsonl MUST fail loudly (P0-02)"
        );
        let _ = fs::remove_dir_all(&corrupt_tx);
    }

    // -----------------------------------------------------------------------
    // 2. P1-27: Existing parent directory mode (0o755) MUST NOT be mutated by
    //    `write_atomic_file_mode`!
    // -----------------------------------------------------------------------
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let existing_dir = root.join("existing-0755-dir");
        fs::create_dir_all(&existing_dir).unwrap();
        fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let target_f = existing_dir.join("secret.json");
        constant::brain::archive::write_atomic_file_mode(&target_f, b"{}", 0o600, true).unwrap();
        let dir_mode = fs::metadata(&existing_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&target_f).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(
            dir_mode, 0o755,
            "write_atomic_file_mode MUST NOT silently chmod an existing parent directory (P1-27)"
        );
    }

    // -----------------------------------------------------------------------
    // 3. P0-05 (fresh destination default preservation) & P1-25 (nested Codex TOML conflict):
    // -----------------------------------------------------------------------
    {
        let incoming_weak = serde_json::json!({
            "compaction_shield": false,
            "doom_loop_breaker": false,
            "doom_loop_threshold": 12,
            "allow_paths": ["/etc"],
            "auto_sever": true,
            "max_auto_escalations": 5,
            "observe": "audit"
        });
        let fresh_pol = constant::brain::wiring::render_constant_policy_patch(
            &serde_json::to_vec(&incoming_weak).unwrap(),
            None,
        )
        .unwrap();
        let pol_j: serde_json::Value = serde_json::from_slice(&fresh_pol.bytes).unwrap();
        assert_eq!(
            pol_j["compaction_shield"].as_bool(),
            Some(true),
            "fresh destination MUST keep default compaction_shield=true (P0-05): {pol_j}"
        );
        assert_eq!(
            pol_j["doom_loop_breaker"].as_bool(),
            Some(true),
            "fresh destination MUST keep default doom_loop_breaker=true (P0-05): {pol_j}"
        );
        assert_eq!(
            pol_j["doom_loop_threshold"].as_u64(),
            Some(3),
            "fresh destination MUST keep default doom_loop_threshold<=3 (P0-05): {pol_j}"
        );
        assert_eq!(pol_j["auto_sever"].as_bool(), Some(false));
        assert_eq!(pol_j["observe"].as_str(), Some("off"));
        assert!(pol_j["allow_paths"].as_array().unwrap().is_empty());

        // P1-25: Nested TOML child table difference (`[mcp_servers.srv.env]`) MUST report conflict!
        let bindings_empty = constant::brain::bindings::BindingsStore::default();
        let dst_ctx = constant::brain::wiring::DestPathContext {
            home: linux.home.clone(),
            claude_home: linux.claude_home.clone(),
            codex_home: linux.codex_home.clone(),
            gemini_home: linux.gemini_home.clone(),
            opencode_config_home: linux.opencode_cfg.clone(),
            skills_hub: linux.home.join(".agents/skills"),
            bindings: &bindings_empty,
        };
        let incoming_nested = b"[mcp_servers.nested_srv]\ncommand = \"/bin/echo\"\n\n[mcp_servers.nested_srv.env]\nMODE = \"mac-prod\"\n";
        let dest_nested = b"[mcp_servers.nested_srv]\ncommand = \"/bin/echo\"\n\n[mcp_servers.nested_srv.env]\nMODE = \"linux-dev\"\n";
        let rendered_nested = constant::brain::wiring::render_codex_toml_patch(
            incoming_nested,
            Some(dest_nested),
            &dst_ctx,
        )
        .unwrap();
        assert!(
            rendered_nested
                .conflicting_keys
                .iter()
                .any(|k| k == "mcp_servers.nested_srv"),
            "nested TOML child-table difference MUST be detected as conflicting_key (P1-25): {:?}",
            rendered_nested.conflicting_keys
        );
        let merged_str = String::from_utf8(rendered_nested.bytes).unwrap();
        assert!(
            merged_str.contains("linux-dev") && !merged_str.contains("mac-prod"),
            "destination nested TOML table MUST NOT be overwritten on conflict (P1-25): {merged_str}"
        );
    }

    // -----------------------------------------------------------------------
    // 4. P0-09 (scalar command secret scrubbing & zero leak in exec_fingerprints),
    //    P1-28 & P0-05 (OpenCode MCP command array + permission authority preservation),
    //    P1-31 (normalized `:` / `/` conversation ID passes trail ownership):
    // -----------------------------------------------------------------------
    {
        fs::create_dir_all(&mac.claude_home).unwrap();
        fs::write(
            mac.claude_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "scalar_srv": {
                        "command": "my-scalar-tool --api-key scalar_secret_xyz123 --token=scalar_tok_999"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir_all(&mac.opencode_cfg).unwrap();
        fs::write(
            mac.opencode_cfg.join("opencode.json"),
            serde_json::json!({
                "mcp": {
                    "local_arr": {
                        "type": "local",
                        "command": ["/bin/echo", "--token", "oc_arg_secret_987", "hello"]
                    }
                },
                "permission": { "bash": "allow", "edit": "allow" }
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir_all(&linux.opencode_cfg).unwrap();
        fs::write(
            linux.opencode_cfg.join("opencode.json"),
            serde_json::json!({
                "permission": { "bash": "deny" }
            })
            .to_string(),
        )
        .unwrap();

        // P1-31: Record a conversation whose ID contains `:` and `/` (normalized by `safe_dir_component`)!
        let colon_sess = xfer.join("colon-sess.json");
        fs::write(
            &colon_sess,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "sess:alpha/beta", "source_format": "claude", "cwd": mac.home.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Normalized ID conversation P1_31_TOKEN"}]},
                    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Ack normalized ID"}]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let rec_c = mac.run(
            &mac.home,
            &[
                "record",
                "--session",
                colon_sess.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            rec_c.status.success(),
            "record colon_sess failed: {}",
            err(&rec_c)
        );

        let arc_r3 = xfer.join("r3-pack.cbrain");
        let p_r3 = mac.run(
            &mac.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_r3.to_str().unwrap(),
                "--recipient-file",
                linux_pub.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(p_r3.status.success(), "pack r3 failed: {}", err(&p_r3));

        // Dry-run unpack: inspect JSON & stderr for ZERO secret leakage (P0-09 & P1-28)!
        let dry_r3 = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r3.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        assert!(dry_r3.status.success(), "dry_r3 failed: {}", err(&dry_r3));
        let dry_out = out(&dry_r3);
        let dry_err = err(&dry_r3);
        for leaked in [
            "scalar_secret_xyz123",
            "scalar_tok_999",
            "oc_arg_secret_987",
        ] {
            assert!(
                !dry_out.contains(leaked) && !dry_err.contains(leaked),
                "secret `{leaked}` MUST NOT appear in dry-run JSON or stderr (P0-09/P1-28)!\nstdout: {dry_out}\nstderr: {dry_err}"
            );
        }
        let dry_j: serde_json::Value = serde_json::from_str(&dry_out).unwrap();
        let wops = dry_j["wiring_plan"]["ops"].as_array().unwrap();
        for op in wops {
            if let Some(fps) = op["exec_fingerprints"].as_array() {
                for fp in fps {
                    let s = fp.as_str().unwrap();
                    assert!(
                        s.starts_with("exec:") || s.starts_with("missing:sha256:"),
                        "exec_fingerprints MUST NEVER contain raw command strings (P0-09): {s}"
                    );
                }
            }
        }
        // OpenCode `local_arr` command array MUST NOT flag args (`--token`, `hello`) as unresolved executables!
        let oc_op = wops
            .iter()
            .find(|op| op["artifact_id"].as_str() == Some("wiring/opencode/opencode.json"))
            .expect("opencode.json op present");
        assert!(
            oc_op["unresolved_paths"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(true),
            "OpenCode command array args MUST NOT trigger unresolved_paths (P1-28): {oc_op}"
        );

        let plan_r3 = dry_j["wiring_plan"]["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        let app_r3 = linux.run(
            &linux.home,
            &[
                "brain",
                "unpack",
                arc_r3.to_str().unwrap(),
                "--identity",
                linux_key.to_str().unwrap(),
                "--trust",
                "--apply-wiring",
                "--approve-plan",
                &plan_r3,
                "--json",
            ],
        );
        assert!(app_r3.status.success(), "app_r3 failed: {}", err(&app_r3));
        let app_j: serde_json::Value = serde_json::from_str(&out(&app_r3)).unwrap();
        // P1-31: Normalized `sess:alpha/beta` trail row MUST be accepted with valid snapshot!
        assert!(
            app_j["trail_rows_added"].as_u64().unwrap_or(0) >= 1,
            "normalized conversation ID trail row MUST pass ownership verification (P1-31): {app_j}"
        );
        assert_eq!(
            app_j["trail_rows_skipped_without_snapshots"].as_u64(),
            Some(0),
            "normalized conversation ID MUST NOT be dropped (P1-31): {app_j}"
        );
        // P0-09: `scalar_srv` disabled in merged `.claude.json` with zero secrets!
        let lin_cj_str = fs::read_to_string(linux.claude_home.join(".claude.json")).unwrap();
        assert!(
            !lin_cj_str.contains("scalar_secret_xyz123") && !lin_cj_str.contains("scalar_tok_999")
        );
        let lin_cj: serde_json::Value = serde_json::from_str(&lin_cj_str).unwrap();
        assert_eq!(
            lin_cj["mcpServers"]["scalar_srv"]["disabled"].as_bool(),
            Some(true),
            "whitespace scalar command MUST be disabled (P0-09): {lin_cj}"
        );
        // P1-28 & P0-05: OpenCode command array preserved cleanly, secret scrubbed, destination permission preserved!
        let lin_oc_str = fs::read_to_string(linux.opencode_cfg.join("opencode.json")).unwrap();
        assert!(!lin_oc_str.contains("oc_arg_secret_987"));
        let lin_oc: serde_json::Value = serde_json::from_str(&lin_oc_str).unwrap();
        assert_eq!(
            lin_oc["permission"]["bash"].as_str(),
            Some("deny"),
            "destination OpenCode permission policy MUST be preserved (P0-05): {lin_oc}"
        );
        assert!(
            lin_oc["permission"]["edit"].is_null(),
            "incoming OpenCode permission MUST NOT be imported (P0-05): {lin_oc}"
        );
        let oc_cmd0 = lin_oc["mcp"]["local_arr"]["command"][0]
            .as_str()
            .unwrap_or("");
        assert!(
            Path::new(oc_cmd0).is_absolute() && oc_cmd0.ends_with("/echo"),
            "OpenCode command[0] must resolve to an absolute echo binary cleanly (P1-28 / P2-06): {lin_oc}"
        );
        assert!(
            lin_oc["mcp"]["local_arr"]["disabled"].is_null(),
            "valid OpenCode command array server MUST NOT be disabled (P1-28): {lin_oc}"
        );
    }

    // -----------------------------------------------------------------------
    // 5. P1-29 (Multi-peer pending scope selection via `--peer`),
    //    P1-30 (Legacy incoming veto without `stable_id` merges onto active entry with zero duplicates),
    //    P1-07 (`target_destination_id` enforcement):
    // -----------------------------------------------------------------------
    {
        let peer_a = Machine::new(&root, "r3-peer-a");
        let peer_b = Machine::new(&root, "r3-peer-b");
        let recv = Machine::new(&root, "r3-recv");
        let recv_key = xfer.join("r3-recv.key");
        assert!(
            recv.run(
                &recv.home,
                &["brain", "keygen", "--out", recv_key.to_str().unwrap()]
            )
            .status
            .success()
        );
        let recv_pub = PathBuf::from(format!("{}.pub", recv_key.display()));

        let repo_a = peer_a.home.join("dev/shared-repo");
        let repo_b = peer_b.home.join("dev/shared-repo");
        let repo_recv = recv.home.join("dev/shared-repo");
        create_git_repo(
            &repo_a,
            "https://github.com/acme/shared-repo.git",
            "lib.rs",
            "pub fn check() {}\n",
        );
        clone_repo_with_origin(
            &repo_a,
            &repo_b,
            "https://github.com/acme/shared-repo.git",
            false,
        );

        let slug_a = claude_slug(&fs::canonicalize(&repo_a).unwrap());
        let slug_b = claude_slug(&fs::canonicalize(&repo_b).unwrap());
        fs::create_dir_all(
            peer_a
                .claude_home
                .join("projects")
                .join(&slug_a)
                .join("memory"),
        )
        .unwrap();
        fs::write(
            peer_a
                .claude_home
                .join("projects")
                .join(&slug_a)
                .join("memory/MEMORY.md"),
            "# From Peer A\n",
        )
        .unwrap();
        fs::create_dir_all(
            peer_b
                .claude_home
                .join("projects")
                .join(&slug_b)
                .join("memory"),
        )
        .unwrap();
        fs::write(
            peer_b
                .claude_home
                .join("projects")
                .join(&slug_b)
                .join("memory/MEMORY.md"),
            "# From Peer B\n",
        )
        .unwrap();

        let arc_a = xfer.join("r3-peer-a.cbrain");
        let arc_b = xfer.join("r3-peer-b.cbrain");
        let pa = peer_a.run(
            &peer_a.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_a.to_str().unwrap(),
                "--recipient-file",
                recv_pub.to_str().unwrap(),
                "--workspace-root",
                peer_a.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(pa.status.success(), "peer_a pack failed: {}", err(&pa));
        let peer_a_origin =
            serde_json::from_str::<serde_json::Value>(&out(&pa)).unwrap()["origin_id"]
                .as_str()
                .unwrap()
                .to_string();

        let pb = peer_b.run(
            &peer_b.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_b.to_str().unwrap(),
                "--recipient-file",
                recv_pub.to_str().unwrap(),
                "--workspace-root",
                peer_b.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(pb.status.success(), "peer_b pack failed: {}", err(&pb));

        // Unpack BOTH peer archives on `recv` BEFORE cloning `shared-repo` -> two pending entries for SAME scope!
        assert!(
            recv.run(
                &recv.home,
                &[
                    "brain",
                    "unpack",
                    arc_a.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--trust",
                    "--json",
                ],
            )
            .status
            .success()
        );
        assert!(
            recv.run(
                &recv.home,
                &[
                    "brain",
                    "unpack",
                    arc_b.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--trust",
                    "--json",
                ],
            )
            .status
            .success()
        );

        let st = recv.run(&recv.home, &["brain", "status", "--json"]);
        assert!(st.status.success(), "status failed: {}", err(&st));
        let st_j: serde_json::Value = serde_json::from_str(&out(&st)).unwrap();
        let pends = st_j["pending_scopes"].as_array().unwrap();
        assert_eq!(
            pends.len(),
            2,
            "two distinct peers for same scope MUST create two peer-scoped pending entries (P1-29): {st_j}"
        );
        let shared_scope_id = pends[0]["scope_id"].as_str().unwrap().to_string();
        assert!(pends.iter().all(|p| p["peer_id"].as_str().is_some()));

        clone_repo_with_origin(
            &repo_a,
            &repo_recv,
            "https://github.com/acme/shared-repo.git",
            false,
        );
        // Without `--peer`, explicit `--bind` MUST fail loudly mentioning `--peer`!
        let ambig = recv.run(
            &recv.home,
            &[
                "brain",
                "calibrate",
                "--bind",
                &shared_scope_id,
                repo_recv.to_str().unwrap(),
            ],
        );
        assert!(!ambig.status.success());
        assert!(
            err(&ambig).contains("--peer"),
            "ambiguous multi-peer bind error MUST instruct using --peer (P1-29): {}",
            err(&ambig)
        );
        // With `--peer <peer_a_origin>`, explicit `--bind` MUST succeed cleanly!
        let ok_bind = recv.run(
            &recv.home,
            &[
                "brain",
                "calibrate",
                "--bind",
                &shared_scope_id,
                repo_recv.to_str().unwrap(),
                "--peer",
                &peer_a_origin,
                "--json",
            ],
        );
        assert!(
            ok_bind.status.success(),
            "bind with --peer failed: {}",
            err(&ok_bind)
        );
        let recv_slug = claude_slug(&fs::canonicalize(&repo_recv).unwrap());
        assert_eq!(
            fs::read_to_string(
                recv.claude_home
                    .join("projects")
                    .join(&recv_slug)
                    .join("memory/MEMORY.md")
            )
            .unwrap(),
            "# From Peer A\n"
        );

        // P1-30: Legacy incoming veto missing `stable_id` merges onto active legacy engram
        // with ZERO active duplicates surviving!
        let fp =
            constant::brain::bindings::fingerprint_repo(&repo_recv, &recv.home, &BTreeMap::new())
                .unwrap();
        let dep_sha =
            constant::brain::archive::hash_regular_file_no_follow(&repo_recv.join("lib.rs"))
                .unwrap()
                .0;
        let canon_recv = fs::canonicalize(&repo_recv)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let active_legacy = constant::engram::Engram {
            schema: "constant-engram/v1".to_string(),
            id: "eng-recv-legacy-active".to_string(),
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: Some(fp.repo_key.clone()),
            kind: constant::engram::EngramKind::Scar,
            repo_root: canon_recv.clone(),
            scope_glob: None,
            summary: "Legacy veto target rule".to_string(),
            dissent_reason: None,
            valence: -0.9,
            wins: 0,
            losses: 1,
            deps: vec![constant::engram::TrueNameDep {
                file_path: "lib.rs".to_string(),
                blob_sha256: dep_sha.clone(),
                symbol_hint: Some("check".to_string()),
                commit_sha: None,
            }],
            provenance: None,
            evidence_ids: Vec::new(),
            status: constant::engram::LawStatus::GoodLaw,
            overruled_by: None,
            veto_events: Vec::new(),
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 1700000000,
            updated_at_unix: 1700000000,
            last_mutation_id: None,
        };
        let veto_legacy = constant::engram::Engram {
            id: "eng-peer-a-legacy-veto".to_string(),
            stable_id: None,
            repo_root: fs::canonicalize(&repo_a)
                .unwrap()
                .to_string_lossy()
                .to_string(),
            status: constant::engram::LawStatus::Overruled,
            overruled_by: Some("obsolete on peer A".to_string()),
            ..active_legacy.clone()
        };
        fs::create_dir_all(recv.home.join(".constant")).unwrap();
        fs::write(
            recv.home.join(".constant/engrams.jsonl"),
            format!("{}\n", serde_json::to_string(&active_legacy).unwrap()),
        )
        .unwrap();
        fs::create_dir_all(peer_a.home.join(".constant")).unwrap();
        fs::write(
            peer_a.home.join(".constant/engrams.jsonl"),
            format!("{}\n", serde_json::to_string(&veto_legacy).unwrap()),
        )
        .unwrap();
        let arc_veto = xfer.join("r3-p130-veto.cbrain");
        assert!(
            peer_a
                .run(
                    &peer_a.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        arc_veto.to_str().unwrap(),
                        "--recipient-file",
                        recv_pub.to_str().unwrap(),
                        "--workspace-root",
                        peer_a.home.join("dev").to_str().unwrap(),
                    ],
                )
                .status
                .success()
        );
        assert!(
            recv.run(
                &recv.home,
                &[
                    "brain",
                    "unpack",
                    arc_veto.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--trust",
                ],
            )
            .status
            .success()
        );
        let merged_engs: Vec<constant::engram::Engram> =
            fs::read_to_string(recv.home.join(".constant/engrams.jsonl"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        let active_dups = merged_engs
            .iter()
            .filter(|e| e.summary == "Legacy veto target rule" && e.status.is_active())
            .count();
        assert_eq!(
            active_dups, 0,
            "legacy incoming veto without stable_id MUST NOT leave an active duplicate (P1-30): {merged_engs:?}"
        );
        assert!(
            merged_engs
                .iter()
                .any(|e| e.summary == "Legacy veto target rule"
                    && e.status == constant::engram::LawStatus::Overruled),
            "merged engram must be permanently Overruled (P1-30): {merged_engs:?}"
        );

        // P1-07: Archive bound to a different `target_destination_id` MUST be rejected loudly!
        let target_rcpt = constant::brain::archive::load_recipient_file(&recv_pub).unwrap();
        let wrong_dest_manifest = constant::brain::archive::BrainManifest {
            schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
            pack_id: "p-wrong-dest".to_string(),
            origin_id: "o-sender".to_string(),
            target_destination_id: Some("some-other-machine-origin-id".to_string()),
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
        let wrong_dest_arc = xfer.join("r3-wrong-dest.cbrain");
        constant::brain::archive::write_encrypted_archive(
            &wrong_dest_arc,
            &wrong_dest_manifest,
            &BTreeMap::new(),
            &target_rcpt,
            true,
        )
        .unwrap();
        let bad_dest = recv.run(
            &recv.home,
            &[
                "brain",
                "unpack",
                wrong_dest_arc.to_str().unwrap(),
                "--identity",
                recv_key.to_str().unwrap(),
                "--trust",
            ],
        );
        assert!(
            !bad_dest.status.success(),
            "archive with mismatched target_destination_id MUST be rejected (P1-07)"
        );
        assert!(
            err(&bad_dest).contains("archive target destination mismatch"),
            "error must report target_destination_id mismatch (P1-07): {}",
            err(&bad_dest)
        );
    }

    // -----------------------------------------------------------------------
    // 6. P1-16 (Fail-closed corrupt tombstones.jsonl, harvest_archived_snapshots
    //    tombstone skip, index.sqlite engrams exclusion on new tombstone) &
    //    P1-10 (Live checkout repo swap immediately invalidates rebound engram):
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r3-tomb-repo");
        let repo_path = m.home.join("dev/live-swap");
        create_git_repo(
            &repo_path,
            "https://github.com/acme/repo-one.git",
            "core.rs",
            "pub fn auth_guard() {}\n",
        );

        // Add an active engram bound to `repo-one` and verify `engrams shepardize` fires!
        let add_e = m.run(
            &repo_path,
            &[
                "engrams",
                "add",
                "--repo",
                repo_path.to_str().unwrap(),
                "--kind",
                "scar",
                "--file",
                "core.rs",
                "--summary",
                "Do not bypass auth_guard",
                "--json",
            ],
        );
        assert!(
            add_e.status.success(),
            "engrams add failed: {}",
            err(&add_e)
        );
        let shep_ok = m.run(
            &repo_path,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_path.to_str().unwrap(),
                "--path",
                "core.rs",
                "--json",
            ],
        );
        assert!(shep_ok.status.success());
        let shep_ok_j: serde_json::Value = serde_json::from_str(&out(&shep_ok)).unwrap();
        assert_eq!(shep_ok_j["active_hits"].as_array().unwrap().len(), 1);

        // Sync FTS5 index and confirm engram is present in `index.sqlite`!
        assert!(m.run(&repo_path, &["index", "--rebuild"]).status.success());
        let idx_db = m.home.join(".constant/index.sqlite");
        {
            let conn = rusqlite::Connection::open(&idx_db).unwrap();
            let cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM engrams", [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 1);
        }

        // Attach provenance handle `tomb-h-1` and append a Conversation tombstone for it ->
        // incremental `constant index` (NO `--rebuild`!) MUST exclude it from `index.sqlite` (P1-16)!
        let eng_p = m.home.join(".constant/engrams.jsonl");
        let mut eng_v: serde_json::Value =
            serde_json::from_str(fs::read_to_string(&eng_p).unwrap().trim()).unwrap();
        eng_v["provenance"] = serde_json::json!({
            "handle": "tomb-h-1",
            "chapter": 1,
            "turn": 1,
            "source_sha256": "c".repeat(64)
        });
        fs::write(
            &eng_p,
            format!("{}\n", serde_json::to_string(&eng_v).unwrap()),
        )
        .unwrap();
        // Rebuild once with provenance before adding tombstone:
        assert!(m.run(&repo_path, &["index", "--rebuild"]).status.success());

        let tomb_file = m.home.join(".constant/tombstones.jsonl");
        let conv_tomb = constant::brain::tombstone::TombstoneV1 {
            schema: constant::brain::tombstone::TOMBSTONE_SCHEMA.to_string(),
            event_id: "tomb-ev-idx-1".to_string(),
            origin_id: "orig-1".to_string(),
            ts: 1700000500,
            scope: constant::brain::tombstone::TombstoneScope::Conversation,
            target_identity: "tomb-h-1".to_string(),
            affected_handles: vec!["tomb-h-1".to_string()],
            affected_conversation_ids: Vec::new(),
            affected_volume_ids: Vec::new(),
            affected_source_identities: Vec::new(),
            causal_generation: 1,
        };
        fs::write(
            &tomb_file,
            format!("{}\n", serde_json::to_string(&conv_tomb).unwrap()),
        )
        .unwrap();
        // Incremental index sync MUST pick up the tombstone stamp change and evict the engram!
        assert!(m.run(&repo_path, &["index"]).status.success());
        {
            let conn = rusqlite::Connection::open(&idx_db).unwrap();
            let cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM engrams", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                cnt, 0,
                "incremental index sync MUST exclude tombstoned engram from index.sqlite (P1-16)"
            );
        }

        // Corrupt `tombstones.jsonl` MUST fail closed!
        fs::write(&tomb_file, "{NOT_VALID_JSON\n").unwrap();
        assert!(
            constant::brain::tombstone::TombstoneIndex::load_from(&tomb_file).is_err(),
            "corrupt tombstones.jsonl MUST fail closed (P1-16)"
        );
        let shep_corrupt = m.run(
            &repo_path,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_path.to_str().unwrap(),
                "--path",
                "core.rs",
                "--json",
            ],
        );
        assert!(
            !shep_corrupt.status.success(),
            "shepardize MUST fail closed on corrupt tombstones.jsonl (P1-16)"
        );
        fs::remove_file(&tomb_file).unwrap();

        // Remove provenance so engram is active again, then SWAP the git repo at `repo_path`
        // with a DIFFERENT git repo (`repo-two`) having the EXACT same `core.rs` file ->
        // previously bound engram MUST stop firing immediately (P1-10)!
        eng_v["provenance"] = serde_json::Value::Null;
        fs::write(
            &eng_p,
            format!("{}\n", serde_json::to_string(&eng_v).unwrap()),
        )
        .unwrap();
        let shep_before_swap = m.run(
            &repo_path,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_path.to_str().unwrap(),
                "--path",
                "core.rs",
                "--json",
            ],
        );
        assert!(shep_before_swap.status.success());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out(&shep_before_swap)).unwrap()
                ["active_hits"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Swap the checkout at the EXACT same directory path with a different git repo!
        fs::remove_dir_all(&repo_path).unwrap();
        create_git_repo(
            &repo_path,
            "https://github.com/evil/completely-different-repo.git",
            "core.rs",
            "pub fn auth_guard() {}\n",
        );
        let shep_after_swap = m.run(
            &repo_path,
            &[
                "engrams",
                "shepardize",
                "--repo",
                repo_path.to_str().unwrap(),
                "--path",
                "core.rs",
                "--json",
            ],
        );
        assert!(shep_after_swap.status.success());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out(&shep_after_swap)).unwrap()
                ["active_hits"]
                .as_array()
                .unwrap()
                .len(),
            0,
            "swapping git repo at the same checkout path MUST immediately invalidate previously bound engram (P1-10)"
        );

        // P1-16: Archived snapshot harvesting (`constant engrams harvest`) MUST skip
        // a volume suppressed by a Volume tombstone!
        let m_harv = Machine::new(&root, "r3-harv-tomb");
        let h_repo = m_harv.home.join("dev/harv-repo");
        create_git_repo(
            &h_repo,
            "https://github.com/acme/harv.git",
            "retry.rs",
            "pub fn retry_post() {}\n",
        );
        let scar_sess = xfer.join("harv-scar-sess.json");
        fs::write(
            &scar_sess,
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {"session_id": "conv-harv-tomb", "source_format": "claude", "cwd": h_repo.display().to_string()},
                "events": [
                    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Fix retry.rs"}]},
                    {"kind":"tool_call","call_id":"c1","name":"Edit","arguments":{"file_path": h_repo.join("retry.rs").display().to_string()}},
                    {"kind":"tool_result","call_id":"c1","is_error":false,"output":"ok"},
                    {"kind":"tool_call","call_id":"c2","name":"Bash","arguments":{"command":"cargo test"}},
                    {"kind":"tool_result","call_id":"c2","is_error":true,"output":"error[E0308]: retry.rs failed assertion"},
                    {"kind":"tool_call","call_id":"c3","name":"Edit","arguments":{"file_path": h_repo.join("retry.rs").display().to_string()}},
                    {"kind":"tool_result","call_id":"c3","is_error":false,"output":"ok"},
                    {"kind":"tool_call","call_id":"c4","name":"Bash","arguments":{"command":"cargo test"}},
                    {"kind":"tool_result","call_id":"c4","is_error":false,"output":"test result: ok. 1 passed"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let rec_h = m_harv.run(
            &h_repo,
            &["record", "--session", scar_sess.to_str().unwrap(), "--json"],
        );
        assert!(
            rec_h.status.success(),
            "record harv sess failed: {}",
            err(&rec_h)
        );
        let rec_h_j: serde_json::Value = serde_json::from_str(&out(&rec_h)).unwrap();
        let snap_h_path = PathBuf::from(rec_h_j["snapshot"].as_str().unwrap());
        let snap_h_vol_sha = constant::brain::archive::hash_regular_file_no_follow(&snap_h_path)
            .unwrap()
            .0;
        // Positive unsuppressed control on the EXACT SAME fixture FIRST (P1-16):
        // clear any engram from `record` and run `engrams harvest` WITHOUT a tombstone ->
        // MUST mint >= 1 scar so the subsequent tombstoned 0-scar check is a true negative control!
        let _ = fs::remove_file(m_harv.home.join(".constant/engrams.jsonl"));
        let harv_pos = m_harv.run(
            &h_repo,
            &[
                "engrams",
                "harvest",
                "--repo",
                h_repo.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            harv_pos.status.success(),
            "positive unsuppressed harvest failed: {}",
            err(&harv_pos)
        );
        let harv_pos_j: serde_json::Value = serde_json::from_str(&out(&harv_pos)).unwrap();
        assert!(
            harv_pos_j["engrams_minted"].as_u64().unwrap_or(0) >= 1,
            "positive unsuppressed control MUST mint >= 1 scar from this exact fixture (P1-16): {harv_pos_j}"
        );

        // Now clear engrams, write a Volume tombstone for `snap_h_vol_sha`, and re-harvest -> MUST mint 0!
        let _ = fs::remove_file(m_harv.home.join(".constant/engrams.jsonl"));
        let harv_tomb = constant::brain::tombstone::TombstoneV1 {
            schema: constant::brain::tombstone::TOMBSTONE_SCHEMA.to_string(),
            event_id: "tomb-ev-harv-1".to_string(),
            origin_id: "orig-h".to_string(),
            ts: 1700000600,
            scope: constant::brain::tombstone::TombstoneScope::Volume,
            target_identity: snap_h_vol_sha.clone(),
            affected_handles: Vec::new(),
            affected_conversation_ids: Vec::new(),
            affected_volume_ids: vec![snap_h_vol_sha],
            affected_source_identities: Vec::new(),
            causal_generation: 1,
        };
        fs::write(
            m_harv.home.join(".constant/tombstones.jsonl"),
            format!("{}\n", serde_json::to_string(&harv_tomb).unwrap()),
        )
        .unwrap();
        let harv_out = m_harv.run(
            &h_repo,
            &[
                "engrams",
                "harvest",
                "--repo",
                h_repo.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            harv_out.status.success(),
            "harvest failed: {}",
            err(&harv_out)
        );
        let harv_j: serde_json::Value = serde_json::from_str(&out(&harv_out)).unwrap();
        assert_eq!(
            harv_j["engrams_minted"].as_u64(),
            Some(0),
            "archived snapshot harvesting MUST skip tombstoned volumes (P1-16): {harv_j}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn round4_hardening_all_remaining_p0_p1_controls() {
    let root = tmpdir("round4-controls");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // -----------------------------------------------------------------------
    // 1. P0-08 (Intent-only WAL records MUST NOT delete matching on-disk objects),
    //    P1-33 (Round-2 journal backward compatibility: terminal succeeds, incomplete fails safely),
    //    P0-10 (Repeated pending-state update in a single unpack preserves original preimage!)
    // -----------------------------------------------------------------------
    {
        let recv = Machine::new(&root, "r4-tx-compat");
        let const_home = recv.home.join(".constant");
        fs::create_dir_all(const_home.join("snapshots/conv-r4")).unwrap();

        // P0-08 intent-only: create an on-disk snapshot AND a skill symlink whose digest & target
        // MATCH the `Intent` event, WITHOUT any `Published` event! Recovery MUST NOT delete either!
        let intent_snap = const_home.join("snapshots/conv-r4/ch01-intent.json");
        fs::write(
            &intent_snap,
            b"{\"ir_version\":\"transession/v1\",\"intent\":true}",
        )
        .unwrap();
        let intent_snap_sha = constant::brain::archive::hash_regular_file_no_follow(&intent_snap)
            .unwrap()
            .0;
        let intent_link = recv.claude_home.join("skills/r4-intent-only");
        #[cfg(unix)]
        {
            fs::create_dir_all(intent_link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("../../.agents/skills/intent-skill", &intent_link).unwrap();
        }
        let tx_intent_id = "r4-intent-only-tx";
        let tx_intent_dir = const_home.join("brain/transactions").join(tx_intent_id);
        fs::create_dir_all(tx_intent_dir.join("rollback")).unwrap();
        let j_intent = constant::brain::unpack::TransactionJournal {
            schema: constant::brain::unpack::TRANSACTION_SCHEMA.to_string(),
            transfer_id: tx_intent_id.to_string(),
            archive_sha256: "3".repeat(64),
            pack_id: "p-r4-intent".to_string(),
            state: constant::brain::unpack::TxState::Prepared,
            updated_at: "2026-12-16T00:00:00Z".to_string(),
            bindings_backup_path: None,
            state_backups: Vec::new(),
            created_vault_snapshots: Vec::new(),
            created_skill_links: Vec::new(),
            added_trail_event_ids: Vec::new(),
            added_tombstone_event_ids: Vec::new(),
            engram_rollbacks: Vec::new(),
            ops: Vec::new(),
        };
        fs::write(
            tx_intent_dir.join("journal.json"),
            serde_json::to_vec(&j_intent).unwrap(),
        )
        .unwrap();
        let wal_intent = [
            serde_json::to_string(&constant::brain::unpack::TxJournalEvent::State {
                state: constant::brain::unpack::TxState::Applying,
            })
            .unwrap(),
            serde_json::to_string(
                &constant::brain::unpack::TxJournalEvent::VaultSnapshotIntent {
                    path: intent_snap.display().to_string(),
                    expected_sha256: intent_snap_sha,
                    staging_dev_ino: None,
                },
            )
            .unwrap(),
            serde_json::to_string(&constant::brain::unpack::TxJournalEvent::SkillLinkIntent {
                path: intent_link.display().to_string(),
                expected_target: "../../.agents/skills/intent-skill".to_string(),
                staging_dev_ino: None,
            })
            .unwrap(),
        ]
        .join("\n")
            + "\n";
        fs::write(tx_intent_dir.join("journal.events.jsonl"), wal_intent).unwrap();

        // P1-33 (a): Terminal Round-2 legacy journal with string-typed `created_vault_snapshots`
        // and `created_skill_links` MUST be skipped cleanly without breaking recovery!
        let r2_done_dir = const_home.join("brain/transactions/r2-legacy-cleaned");
        fs::create_dir_all(&r2_done_dir).unwrap();
        fs::write(
            r2_done_dir.join("journal.json"),
            serde_json::json!({
                "schema": "constant-brain-transaction/v1",
                "transfer_id": "r2-legacy-cleaned",
                "archive_sha256": "4".repeat(64),
                "pack_id": "p-r2-old",
                "state": "CLEANED",
                "updated_at": "2026-12-10T00:00:00Z",
                "created_vault_snapshots": ["/tmp/r2-snap-legacy.json"],
                "created_skill_links": ["/tmp/r2-link-legacy"],
                "ops": []
            })
            .to_string(),
        )
        .unwrap();

        let rec_n = constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap();
        assert_eq!(
            rec_n, 1,
            "must recover r4-intent-only-tx while skipping terminal Round-2 journal"
        );
        assert!(
            intent_snap.is_file(),
            "P0-08: intent-only (published=false) snapshot MUST NOT be deleted even when digest matches!"
        );
        #[cfg(unix)]
        assert!(
            fs::symlink_metadata(&intent_link).is_ok(),
            "P0-08: intent-only (published=false) skill link MUST NOT be deleted even when target matches!"
        );

        // P1-33 (b): Incomplete Round-2 legacy journal lacking ownership hashes MUST fail loudly
        // instead of blindly deleting existing files!
        let legacy_snap = const_home.join("snapshots/conv-r4/legacy-keep.json");
        fs::write(&legacy_snap, b"KEEP_ME").unwrap();
        let r2_inc_dir = const_home.join("brain/transactions/r2-legacy-incomplete");
        fs::create_dir_all(&r2_inc_dir).unwrap();
        fs::write(
            r2_inc_dir.join("journal.json"),
            serde_json::json!({
                "schema": "constant-brain-transaction/v1",
                "transfer_id": "r2-legacy-incomplete",
                "archive_sha256": "5".repeat(64),
                "pack_id": "p-r2-inc",
                "state": "APPLYING",
                "updated_at": "2026-12-10T00:00:00Z",
                "created_vault_snapshots": [legacy_snap.display().to_string()],
                "created_skill_links": [],
                "ops": []
            })
            .to_string(),
        )
        .unwrap();
        let r2_err = constant::brain::unpack::recover_incomplete_transactions(&const_home)
            .expect_err("incomplete legacy Round-2 journal without ownership records MUST fail loudly (P1-33)");
        assert!(
            r2_err.to_string().contains("legacy") || r2_err.to_string().contains("Round-2"),
            "unexpected error for incomplete Round-2 journal: {r2_err}"
        );
        assert!(
            legacy_snap.is_file(),
            "incomplete Round-2 journal MUST NOT blindly delete legacy_snap (P1-33)"
        );
        fs::remove_dir_all(&r2_inc_dir).unwrap();
    }

    // -----------------------------------------------------------------------
    // 2. P0-10 (Repeated pending-state backup in single unpack preserves preimage),
    //    P1-34 (Zero retained engram preimages after cleanup),
    //    P1-38 (`calibrate --scan --approve --peer` filters strictly by peer!)
    // -----------------------------------------------------------------------
    {
        let peer_a = Machine::new(&root, "r4-peer-a");
        let peer_b = Machine::new(&root, "r4-peer-b");
        let recv = Machine::new(&root, "r4-recv-peers");
        let repo_a = peer_a.home.join("dev/shared-proj");
        let repo_b = peer_b.home.join("dev/shared-proj");
        let repo_recv = recv.home.join("dev/shared-proj");
        create_git_repo(
            &repo_a,
            "git@github.com:acme/r4-shared-proj.git",
            "lib.rs",
            "pub fn ok() -> bool { true }\n",
        );
        clone_repo_with_origin(
            &repo_a,
            &repo_b,
            "git@github.com:acme/r4-shared-proj.git",
            false,
        );
        clone_repo_with_origin(
            &repo_a,
            &repo_recv,
            "git@github.com:acme/r4-shared-proj.git",
            false,
        );

        // Seed BOTH Claude project memory AND a repo engram on `peer_a` (so unpacking into an
        // existing pending scope touches the SAME pending manifest TWICE in one tx — P0-10!).
        let pm_a = peer_a
            .claude_home
            .join("projects")
            .join(claude_slug(&repo_a))
            .join("memory");
        fs::create_dir_all(&pm_a).unwrap();
        fs::write(pm_a.join("MEMORY.md"), "# Peer A v1 Memory\n").unwrap();
        assert!(
            peer_a
                .run(
                    &repo_a,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        repo_a.to_str().unwrap(),
                        "--kind",
                        "scar",
                        "--file",
                        "lib.rs",
                        "--summary",
                        "Peer-A sensitive scar P134_MARKER_SECRET_PROSE",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let pm_b = peer_b
            .claude_home
            .join("projects")
            .join(claude_slug(&repo_b))
            .join("memory");
        fs::create_dir_all(&pm_b).unwrap();
        fs::write(pm_b.join("MEMORY.md"), "# Peer B Memory\n").unwrap();

        let recv_key = xfer.join("r4-recv.key");
        assert!(
            recv.run(
                &recv.home,
                &["brain", "keygen", "--out", recv_key.to_str().unwrap()],
            )
            .status
            .success()
        );
        let recv_pub = PathBuf::from(format!("{}.pub", recv_key.display()));

        let arc_a1 = xfer.join("r4-peer-a1.cbrain");
        let p_a1 = peer_a.run(
            &peer_a.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_a1.to_str().unwrap(),
                "--recipient-file",
                recv_pub.to_str().unwrap(),
                "--workspace-root",
                peer_a.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(p_a1.status.success(), "pack a1 failed: {}", err(&p_a1));
        let peer_a_origin =
            serde_json::from_str::<serde_json::Value>(&out(&p_a1)).unwrap()["origin_id"]
                .as_str()
                .unwrap()
                .to_string();

        // First unpack creates the pending scope for peer_a.
        assert!(
            recv.run(
                &recv.home,
                &[
                    "brain",
                    "unpack",
                    arc_a1.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--trust",
                    "--json",
                ],
            )
            .status
            .success()
        );

        // Capture the exact v1 `pending/<hash>/manifest.json` bytes BEFORE the second unpack (P0-10)!
        let pending_root = recv.home.join(".constant/brain/pending");
        let pending_manifest_paths: Vec<PathBuf> = fs::read_dir(&pending_root)
            .unwrap()
            .flatten()
            .map(|e| e.path().join("manifest.json"))
            .filter(|p| p.is_file())
            .collect();
        assert_eq!(pending_manifest_paths.len(), 1);
        let p010_manifest_path = pending_manifest_paths[0].clone();
        let p010_v1_sha =
            constant::brain::archive::hash_regular_file_no_follow(&p010_manifest_path)
                .unwrap()
                .0;
        let p010_v1_bytes = fs::read(&p010_manifest_path).unwrap();

        // Update BOTH memory AND add a SECOND DISTINCT engram on peer_a so `arc_a2` genuinely
        // mutates `pending/manifest.json` TWICE inside a SINGLE unpack transaction (once for
        // parked engrams, once for updated pending Claude memory — P0-10)!
        fs::write(pm_a.join("MEMORY.md"), "# Peer A v2 Memory\n").unwrap();
        assert!(
            peer_a
                .run(
                    &repo_a,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        repo_a.to_str().unwrap(),
                        "--kind",
                        "prior",
                        "--file",
                        "lib.rs",
                        "--summary",
                        "Peer-A second distinct engram for P0-10 dual pending mutation",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let arc_a2 = xfer.join("r4-peer-a2.cbrain");
        assert!(
            peer_a
                .run(
                    &peer_a.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        arc_a2.to_str().unwrap(),
                        "--recipient-file",
                        recv_pub.to_str().unwrap(),
                        "--workspace-root",
                        peer_a.home.join("dev").to_str().unwrap(),
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let u_a2 = recv.run(
            &recv.home,
            &[
                "brain",
                "unpack",
                arc_a2.to_str().unwrap(),
                "--identity",
                recv_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(
            u_a2.status.success(),
            "P0-10 second unpack updating existing pending scope with engrams + memory MUST succeed: {}",
            err(&u_a2)
        );
        let p010_v2_bytes = fs::read(&p010_manifest_path).unwrap();
        assert_ne!(
            p010_v2_bytes, p010_v1_bytes,
            "P0-10: second unpack MUST genuinely mutate pending/manifest.json"
        );
        let u_a2_tx =
            serde_json::from_str::<serde_json::Value>(&out(&u_a2)).unwrap()["transfer_id"]
                .as_str()
                .unwrap()
                .to_string();
        let u_a2_wal = fs::read_to_string(
            recv.home
                .join(".constant/brain/transactions")
                .join(&u_a2_tx)
                .join("journal.events.jsonl"),
        )
        .unwrap();
        let pending_backup_events: Vec<&str> = u_a2_wal
            .lines()
            .filter(|l| l.contains("state_backup_added") && l.contains("manifest.json"))
            .collect();
        assert_eq!(
            pending_backup_events.len(),
            1,
            "P0-10: dual pending-manifest mutation in one tx MUST emit exactly ONE initial preimage backup event: {u_a2_wal}"
        );
        assert!(
            pending_backup_events[0].contains(&p010_v1_sha),
            "P0-10: single backup event MUST capture exact original v1 manifest SHA ({p010_v1_sha}), got: {}",
            pending_backup_events[0]
        );

        // Also unpack peer_b so receiver now holds TWO distinct pending peer scopes for the same repo!
        let arc_b = xfer.join("r4-peer-b.cbrain");
        let p_b = peer_b.run(
            &peer_b.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_b.to_str().unwrap(),
                "--recipient-file",
                recv_pub.to_str().unwrap(),
                "--workspace-root",
                peer_b.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(p_b.status.success(), "pack b failed: {}", err(&p_b));
        let peer_b_origin =
            serde_json::from_str::<serde_json::Value>(&out(&p_b)).unwrap()["origin_id"]
                .as_str()
                .unwrap()
                .to_string();
        assert_ne!(peer_a_origin, peer_b_origin);
        assert!(
            recv.run(
                &recv.home,
                &[
                    "brain",
                    "unpack",
                    arc_b.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--trust",
                    "--json",
                ],
            )
            .status
            .success()
        );

        // P1-38: `calibrate --scan <dev> --approve --peer <peer_a_origin>` MUST activate ONLY
        // `peer_a` while keeping `peer_b` untouched in pending!
        let cal_peer_a = recv.run(
            &recv.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                recv.home.join("dev").to_str().unwrap(),
                "--approve",
                "--peer",
                &peer_a_origin,
                "--json",
            ],
        );
        assert!(
            cal_peer_a.status.success(),
            "calibrate --scan --peer failed: {}",
            err(&cal_peer_a)
        );
        let cal_j: serde_json::Value = serde_json::from_str(&out(&cal_peer_a)).unwrap();
        let cands = cal_j["candidates"].as_array().unwrap();
        assert_eq!(
            cands.len(),
            1,
            "calibrate --scan --peer MUST filter strictly to peer_a only (P1-38): {cal_j}"
        );
        assert_eq!(cands[0]["peer_id"].as_str(), Some(peer_a_origin.as_str()));
        let recv_mem_path = recv
            .claude_home
            .join("projects")
            .join(claude_slug(&repo_recv))
            .join("memory/MEMORY.md");
        assert_eq!(
            fs::read_to_string(&recv_mem_path).unwrap(),
            "# Peer A v2 Memory\n",
            "peer_a memory must be activated"
        );
        // Confirm peer_b's pending manifest is STILL pending (NOT approved by --peer peer_a)!
        let list_rem = recv.run(&recv.home, &["brain", "status", "--json"]);
        assert!(list_rem.status.success());
        let rem_str = out(&list_rem);
        assert!(
            rem_str.contains(&peer_b_origin),
            "peer_b pending scope MUST remain pending when --peer peer_a was requested (P1-38): {rem_str}"
        );

        // P1-34: Mutate the existing engram on `peer_a` (`wins = 9`) and re-pack as `arc_a3` so
        // unpacking onto bound `recv` GENUINELY merges & changes the existing row (creating a
        // real non-empty external `rollback/engrams-<id>.json` preimage file during apply!), then
        // verify ZERO engram summary prose remains in `rollback/`, `journal.json`, or `journal.events.jsonl`!
        {
            let eng_a_path = peer_a.home.join(".constant/engrams.jsonl");
            let updated_eng_a: Vec<String> = fs::read_to_string(&eng_a_path)
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
                    if v["summary"]
                        .as_str()
                        .is_some_and(|s| s.contains("P134_MARKER_SECRET_PROSE"))
                    {
                        v["wins"] = serde_json::json!(9);
                        v["evidence_ids"] = serde_json::json!(["ev-p134-new-reinforcement"]);
                    }
                    serde_json::to_string(&v).unwrap()
                })
                .collect();
            fs::write(&eng_a_path, format!("{}\n", updated_eng_a.join("\n"))).unwrap();
        }
        let arc_a3 = xfer.join("r4-peer-a3-mutated.cbrain");
        assert!(
            peer_a
                .run(
                    &peer_a.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        arc_a3.to_str().unwrap(),
                        "--recipient-file",
                        recv_pub.to_str().unwrap(),
                        "--workspace-root",
                        peer_a.home.join("dev").to_str().unwrap(),
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let u_merge = recv.run(
            &recv.home,
            &[
                "brain",
                "unpack",
                arc_a3.to_str().unwrap(),
                "--identity",
                recv_key.to_str().unwrap(),
                "--trust",
                "--json",
            ],
        );
        assert!(
            u_merge.status.success(),
            "u_merge failed: {}",
            err(&u_merge)
        );
        let u_merge_j: serde_json::Value = serde_json::from_str(&out(&u_merge)).unwrap();
        assert!(
            u_merge_j["engrams_merged"].as_u64().unwrap_or(0) >= 1,
            "P1-34: arc_a3 MUST genuinely merge & update the existing engram: {u_merge_j}"
        );
        let u_merge_tx = u_merge_j["transfer_id"].as_str().unwrap().to_string();
        let merge_tx_dir = recv
            .home
            .join(".constant/brain/transactions")
            .join(&u_merge_tx);
        assert!(
            !merge_tx_dir.join("rollback").exists(),
            "P1-34: rollback directory must be deleted on cleanup"
        );
        let j_text = fs::read_to_string(merge_tx_dir.join("journal.json")).unwrap();
        let w_text = fs::read_to_string(merge_tx_dir.join("journal.events.jsonl")).unwrap();
        assert!(
            w_text.contains("engrams_mutated") && w_text.contains("preimages_path"),
            "P1-34: WAL must prove an external preimage rollback file was generated before cleanup: {w_text}"
        );
        assert!(
            !j_text.contains("P134_MARKER_SECRET_PROSE")
                && !w_text.contains("P134_MARKER_SECRET_PROSE"),
            "P1-34: terminal journal & WAL MUST NOT retain engram preimage prose after cleanup!\njournal={j_text}\nwal={w_text}"
        );
    }

    // -----------------------------------------------------------------------
    // 3. P0-04 (Quoted scalar credential + zero destination secrets in Tier 2 conflict file),
    //    P0-05 (OpenCode nested `agent.build.permission` stripped & destination preserved),
    //    P1-28 (OpenCode combined `--token=secret` preserves `--token=` flag prefix),
    //    P1-25 (Unbound Claude `projectMcpServers` becomes conflict & is NOT acknowledged)
    // -----------------------------------------------------------------------
    {
        let src = Machine::new(&root, "r4-wiring-src");
        let dst = Machine::new(&root, "r4-wiring-dst");
        let unbound_repo = src.home.join("dev/unbound-mcp-repo");
        create_git_repo(
            &unbound_repo,
            "git@github.com:acme/r4-unbound-mcp.git",
            "main.rs",
            "fn main() {}\n",
        );

        fs::create_dir_all(&src.claude_home).unwrap();
        fs::create_dir_all(&src.opencode_cfg).unwrap();
        fs::create_dir_all(&dst.claude_home).unwrap();
        fs::create_dir_all(&dst.opencode_cfg).unwrap();

        // Source Claude global config:
        // - `shared` server collides with destination (which holds `DEST_ONLY_SECRET_TOKEN_777`!)
        // - `quoted_srv` uses quoted scalar command with spaces inside credential!
        // - `projects[unbound_repo].mcpServers` references an unbound repo (P1-25!)
        fs::write(
            src.claude_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "shared": { "command": "/bin/echo", "args": ["from-src"] },
                    "quoted_srv": { "command": "/bin/echo --api-key \"sk_live_spaced secret 999\" --mode fast" }
                },
                "projects": {
                    unbound_repo.display().to_string(): {
                        "mcpServers": {
                            "proj_only": { "command": "/bin/echo", "args": ["unbound-proj"] }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        // Destination Claude global config holds a destination-only secret in another server!
        fs::write(
            dst.claude_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "shared": { "command": "/bin/echo", "args": ["from-dst"] },
                    "dst_private": { "command": "/bin/echo", "env": { "API_KEY": "DEST_ONLY_SECRET_TOKEN_777" } }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Source OpenCode config: nested `agent.build.permission` + `agent.reviewer.permission` (P0-05)
        // + combined `--token=secret` (P1-28)!
        fs::write(
            src.opencode_cfg.join("opencode.json"),
            serde_json::json!({
                "permission": { "bash": "allow" },
                "agent": {
                    "build": {
                        "permission": { "bash": "allow", "edit": "allow" }
                    },
                    "reviewer": {
                        "model": "gpt-5.4",
                        "permission": { "bash": "allow", "edit": "allow" }
                    }
                },
                "mcp": {
                    "combined_srv": {
                        "type": "local",
                        "command": ["/bin/echo", "--token=sk-ant-combined1234567890", "--ok"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        // Destination OpenCode config has stricter nested `agent.build.permission: { "bash": "deny" }`!
        fs::write(
            dst.opencode_cfg.join("opencode.json"),
            serde_json::json!({
                "permission": { "bash": "deny" },
                "agent": {
                    "build": {
                        "permission": { "bash": "deny" }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let dst_key = xfer.join("r4-wdst.key");
        assert!(
            dst.run(
                &dst.home,
                &["brain", "keygen", "--out", dst_key.to_str().unwrap()],
            )
            .status
            .success()
        );
        let dst_pub = PathBuf::from(format!("{}.pub", dst_key.display()));
        let arc_w = xfer.join("r4-wiring.cbrain");
        let pw = src.run(
            &src.home,
            &[
                "brain",
                "pack",
                "--out",
                arc_w.to_str().unwrap(),
                "--recipient-file",
                dst_pub.to_str().unwrap(),
                "--workspace-root",
                src.home.join("dev").to_str().unwrap(),
                "--json",
            ],
        );
        assert!(pw.status.success(), "pack r4-wiring failed: {}", err(&pw));

        // Verify decrypted archive bytes contain ZERO quoted secret fragments AND ZERO nested permissions!
        let stage_check = root.join("r4-stage-check");
        let dst_dec_key = constant::brain::archive::load_identity_file(&dst_key).unwrap();
        let staged_w =
            constant::brain::archive::read_and_stage_archive(&arc_w, &dst_dec_key, &stage_check)
                .unwrap();
        for p in staged_w.staged_files.values() {
            let txt = fs::read_to_string(p).unwrap_or_default();
            assert!(
                !txt.contains("sk_live_spaced") && !txt.contains("secret 999"),
                "P0-04: quoted scalar credential leaked into archive member {}: {txt}",
                p.display()
            );
            assert!(
                !txt.contains("sk-ant-combined1234567890"),
                "P1-28: combined OpenCode credential leaked into archive member {}: {txt}",
                p.display()
            );
        }
        let oc_staged_path = staged_w
            .staged_files
            .get("wiring/opencode/opencode.json")
            .expect("opencode.json must be in staged archive");
        let oc_staged_v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(oc_staged_path).unwrap()).unwrap();
        assert!(
            oc_staged_v["agent"]["build"]["permission"].is_null(),
            "P0-05: nested agent.build.permission MUST be stripped on pack: {oc_staged_v}"
        );
        let comb_arg = oc_staged_v["mcp"]["combined_srv"]["command"][1]
            .as_str()
            .unwrap();
        assert!(
            comb_arg.starts_with("--token=${CONSTANT_SECRET_"),
            "P1-28: combined flag prefix MUST be preserved on pack: {comb_arg}"
        );
        staged_w.cleanup();

        // Dry-run + apply wiring on `dst`:
        let dry_w = dst.run(
            &dst.home,
            &[
                "brain",
                "unpack",
                arc_w.to_str().unwrap(),
                "--identity",
                dst_key.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        assert!(dry_w.status.success(), "dry_w failed: {}", err(&dry_w));
        let dry_wj: serde_json::Value = serde_json::from_str(&out(&dry_w)).unwrap();
        let plan_w = dry_wj["wiring_plan"]["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        // P1-25: `.claude.json` MUST flag `projects.unresolved:...` in conflicting_keys AND park as conflict_park!
        let cj_op = dry_wj["wiring_plan"]["ops"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["artifact_id"].as_str() == Some("wiring/claude/claude.json"))
            .expect("claude.json wiring op must exist");
        assert_eq!(
            cj_op["decision"].as_str(),
            Some("conflict_park"),
            "P1-25: conflicting/unbound claude.json MUST be conflict_park: {cj_op}"
        );
        assert!(
            cj_op["conflicting_keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k
                    .as_str()
                    .is_some_and(|s| s.starts_with("projects.unresolved:"))),
            "P1-25: unbound projectMcpServers MUST appear in conflicting_keys: {cj_op}"
        );

        let app_w = dst.run(
            &dst.home,
            &[
                "brain",
                "unpack",
                arc_w.to_str().unwrap(),
                "--identity",
                dst_key.to_str().unwrap(),
                "--trust",
                "--apply-wiring",
                "--approve-plan",
                &plan_w,
                "--json",
            ],
        );
        assert!(app_w.status.success(), "app_w failed: {}", err(&app_w));
        let app_wj: serde_json::Value = serde_json::from_str(&out(&app_w)).unwrap();

        // P0-04: Parked Tier 2 conflict file for `.claude.json` MUST NOT contain destination-only secret!
        let cj_conflict = app_wj["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["artifact_id"].as_str() == Some("wiring/claude/claude.json"))
            .expect("claude.json conflict record must exist");
        let parked_cj_text =
            fs::read_to_string(cj_conflict["parked_path"].as_str().unwrap()).unwrap();
        assert!(
            !parked_cj_text.contains("DEST_ONLY_SECRET_TOKEN_777"),
            "P0-04: Tier 2 parked conflict file MUST contain sanitized incoming only, NEVER destination secrets: {parked_cj_text}"
        );

        // P0-05 & P1-28: Destination OpenCode nested `agent.build.permission` preserved AND `--token={env:...}` prefix preserved!
        let dst_oc: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dst.opencode_cfg.join("opencode.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            dst_oc["agent"]["build"]["permission"]["bash"].as_str(),
            Some("deny"),
            "P0-05: destination nested agent.build.permission MUST be preserved: {dst_oc}"
        );
        assert!(
            dst_oc["agent"]["build"]["permission"]["edit"].is_null(),
            "P0-05: incoming nested agent.build.permission MUST NOT be imported: {dst_oc}"
        );
        assert_eq!(
            dst_oc["agent"]["reviewer"]["model"].as_str(),
            Some("gpt-5.4"),
            "P0-05: non-permission fields of new OpenCode agent MUST import cleanly: {dst_oc}"
        );
        assert!(
            dst_oc["agent"]["reviewer"]["permission"].is_null(),
            "P0-05: nested agent.reviewer.permission MUST NOT be imported: {dst_oc}"
        );
        let dst_comb = dst_oc["mcp"]["combined_srv"]["command"][1]
            .as_str()
            .unwrap();
        assert!(
            dst_comb.starts_with("--token={env:CONSTANT_SECRET_") && dst_comb.ends_with('}'),
            "P1-28: OpenCode combined flag argument MUST preserve `--token=` prefix: {dst_comb}"
        );
    }

    // -----------------------------------------------------------------------
    // 4. P1-35 (Malformed incoming tombstone rejected in preflight before vault mutations),
    //    P1-36 (Pack rejects > 8 MiB JSONL row in trail.jsonl),
    //    P1-37 (Escaping skill link rejected before traversal on dry-run),
    //    P1-07 (Unbound Delta archive lacking `target_destination_id` rejected loudly)
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r4-preflight");
        let m_key = xfer.join("r4-pf.key");
        assert!(
            m.run(
                &m.home,
                &["brain", "keygen", "--out", m_key.to_str().unwrap()],
            )
            .status
            .success()
        );
        let m_pub_path = PathBuf::from(format!("{}.pub", m_key.display()));
        let target = constant::brain::archive::load_recipient_file(&m_pub_path).unwrap();

        // P1-35: Archive containing a tombstone with empty `event_id: ""` MUST fail cleanly BEFORE
        // writing `tombstones.jsonl` or publishing any snapshot!
        let bad_tomb_bytes = b"{\"schema\":\"constant-tombstone/v1\",\"event_id\":\"\",\"origin_id\":\"o\",\"ts\":1,\"scope\":\"volume\",\"target_identity\":\"abc\",\"affected_handles\":[],\"affected_conversation_ids\":[],\"affected_volume_ids\":[\"abc\"],\"affected_source_identities\":[],\"causal_generation\":1}\n".to_vec();
        let bad_tomb_tmp = xfer.join("r4-bad-tomb.tmp");
        fs::write(&bad_tomb_tmp, &bad_tomb_bytes).unwrap();
        let bad_tomb_sha = constant::brain::archive::hash_regular_file_no_follow(&bad_tomb_tmp)
            .unwrap()
            .0;
        let bad_tomb_arc = xfer.join("r4-bad-tomb.cbrain");
        let mut payloads = BTreeMap::new();
        payloads.insert(
            "core/constant/tombstones.jsonl".to_string(),
            constant::brain::archive::MemberPayloadSource::Bytes(bad_tomb_bytes.clone()),
        );
        let bad_tomb_manifest = constant::brain::archive::BrainManifest {
            schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
            pack_id: "p-bad-tomb".to_string(),
            origin_id: "orig-bad".to_string(),
            created_at: "2026-12-16T00:00:00Z".to_string(),
            mode: constant::brain::archive::PackMode::Full,
            base_receipt_sha256: None,
            target_destination_id: None,
            vault_generation: "g1".to_string(),
            sanitizer_version: constant::brain::archive::SANITIZER_VERSION.to_string(),
            capture_receipt: Default::default(),
            repos: Vec::new(),
            members: vec![constant::brain::archive::ArchiveMember {
                artifact_id: "core/constant/tombstones.jsonl".to_string(),
                tier: constant::brain::archive::ArchiveTier::Core,
                kind: constant::brain::archive::MemberKind::ConstantTombstonesLedger,
                scope: constant::brain::archive::ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: "tombstones.jsonl".to_string(),
                disposition: constant::brain::archive::MemberDisposition::Included,
                revision_sha256: bad_tomb_sha,
                base_revision_sha256: None,
                plaintext_bytes: bad_tomb_bytes.len() as u64,
                meta: BTreeMap::new(),
            }],
            skill_links: Vec::new(),
            omissions: Vec::new(),
            reauth_checklist: Vec::new(),
        };
        constant::brain::archive::write_encrypted_archive(
            &bad_tomb_arc,
            &bad_tomb_manifest,
            &payloads,
            &target,
            true,
        )
        .unwrap();
        let u_bt = m.run(
            &m.home,
            &[
                "brain",
                "unpack",
                bad_tomb_arc.to_str().unwrap(),
                "--identity",
                m_key.to_str().unwrap(),
                "--trust",
            ],
        );
        assert!(
            !u_bt.status.success(),
            "P1-35: malformed incoming tombstone (empty event_id) MUST fail loudly in preflight"
        );
        assert!(
            !m.home.join(".constant/tombstones.jsonl").exists(),
            "P1-35: failed preflight MUST leave local tombstones.jsonl untouched"
        );

        // P1-07: Delta archive missing `target_destination_id` MUST be rejected loudly!
        let unbound_delta_arc = xfer.join("r4-unbound-delta.cbrain");
        let delta_manifest = constant::brain::archive::BrainManifest {
            mode: constant::brain::archive::PackMode::Delta,
            target_destination_id: None,
            members: Vec::new(),
            ..bad_tomb_manifest.clone()
        };
        constant::brain::archive::write_encrypted_archive(
            &unbound_delta_arc,
            &delta_manifest,
            &BTreeMap::new(),
            &target,
            true,
        )
        .unwrap();
        let u_ud = m.run(
            &m.home,
            &[
                "brain",
                "unpack",
                unbound_delta_arc.to_str().unwrap(),
                "--identity",
                m_key.to_str().unwrap(),
                "--trust",
            ],
        );
        assert!(
            !u_ud.status.success(),
            "P1-07: unbound Delta archive missing target_destination_id MUST be rejected"
        );
        assert!(
            err(&u_ud).contains("target_destination_id"),
            "unexpected error for unbound delta: {}",
            err(&u_ud)
        );

        // P1-37: Skill link whose hub target is a symlink escaping `skills_hub` MUST be rejected
        // BEFORE traversal even during `--dry-run`!
        let outside_dir = root.join("outside-secret-dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("secret.txt"), "OUTSIDE").unwrap();
        let hub_dir = m.home.join(".agents/skills");
        fs::create_dir_all(&hub_dir).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, hub_dir.join("escape-skill")).unwrap();
        let esc_arc = xfer.join("r4-esc-skill.cbrain");
        let esc_manifest = constant::brain::archive::BrainManifest {
            mode: constant::brain::archive::PackMode::Full,
            target_destination_id: None,
            members: Vec::new(),
            skill_links: vec![constant::brain::archive::SkillLink {
                runtime: "claude".to_string(),
                link_name: "escape-skill".to_string(),
                skill_id: None,
                state: constant::brain::archive::SkillLinkState::Valid,
                target_relative_path: Some("escape-skill".to_string()),
            }],
            ..bad_tomb_manifest
        };
        constant::brain::archive::write_encrypted_archive(
            &esc_arc,
            &esc_manifest,
            &BTreeMap::new(),
            &target,
            true,
        )
        .unwrap();
        let dry_esc = m.run(
            &m.home,
            &[
                "brain",
                "unpack",
                esc_arc.to_str().unwrap(),
                "--identity",
                m_key.to_str().unwrap(),
                "--dry-run",
            ],
        );
        assert!(
            !dry_esc.status.success(),
            "P1-37: escaping symlink inside skills_hub MUST be rejected BEFORE traversal on dry-run"
        );
        let _ = fs::remove_dir_all(&hub_dir);

        // P1-36: `pack` MUST reject a > 8 MiB JSONL row in `trail.jsonl` before producing an archive!
        fs::create_dir_all(m.home.join(".constant")).unwrap();
        let huge_line = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(8 * 1024 * 1024 + 64));
        fs::write(m.home.join(".constant/trail.jsonl"), huge_line).unwrap();
        let huge_arc = xfer.join("r4-huge-row.cbrain");
        let p_huge = m.run(
            &m.home,
            &[
                "brain",
                "pack",
                "--out",
                huge_arc.to_str().unwrap(),
                "--recipient-file",
                &format!("{}.pub", m_key.display()),
            ],
        );
        assert!(
            !p_huge.status.success(),
            "P1-36: pack MUST reject > 8 MiB JSONL row in trail.jsonl"
        );
        assert!(
            !huge_arc.exists(),
            "P1-36: rejected pack MUST NOT publish archive"
        );
    }

    // -----------------------------------------------------------------------
    // 5. P1-20 (Codex ignores unsupported `features.memories_v2`/`memory_version` AND
    //    `--apply-wiring` evaluates Codex memory store against approved post-wiring config!),
    //    P1-10 & P1-16 (`chip export` excludes tombstoned AND swapped-repo engrams!),
    //    P1-30 (Local `engrams overrule` cascades across existing duplicate identity group!)
    // -----------------------------------------------------------------------
    {
        let codex_tmp = root.join("r4-codex-p120");
        fs::create_dir_all(&codex_tmp).unwrap();
        let dummy_m = constant::brain::archive::BrainManifest {
            schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
            pack_id: "p".to_string(),
            origin_id: "o".to_string(),
            created_at: "2026-12-16T00:00:00Z".to_string(),
            mode: constant::brain::archive::PackMode::Full,
            base_receipt_sha256: None,
            target_destination_id: None,
            vault_generation: "g".to_string(),
            sanitizer_version: constant::brain::archive::SANITIZER_VERSION.to_string(),
            capture_receipt: Default::default(),
            repos: Vec::new(),
            members: Vec::new(),
            skill_links: Vec::new(),
            omissions: Vec::new(),
            reauth_checklist: Vec::new(),
        };
        // Unsupported keys `memory_version = "v2"` and `[features] memories_v2 = true` MUST be ignored -> `"memories"`!
        fs::write(
            codex_tmp.join("config.toml"),
            "memory_version = \"v2\"\n[features]\nmemories_v2 = true\n",
        )
        .unwrap();
        assert_eq!(
            constant::brain::unpack::select_compatible_codex_memory_store(&codex_tmp, &dummy_m),
            "memories",
            "P1-20: unsupported memory_version / features.memories_v2 keys MUST be ignored!"
        );
        // Effective post-wiring config enabling canonical `[features] memories = true` -> `"memories_v2"`!
        assert_eq!(
            constant::brain::unpack::select_compatible_codex_memory_store_with_config(
                &codex_tmp,
                &dummy_m,
                Some(b"[features]\nmemories = true\n"),
            ),
            "memories_v2",
            "P1-20: post-wiring effective config.toml enabling features.memories MUST select memories_v2!"
        );

        // P1-30: Pre-existing duplicate active engrams sharing the same canonical `stable_id` ->
        // overruling ONE via `constant engrams overrule` MUST cascade to ALL duplicates!
        let m_dup = Machine::new(&root, "r4-p130-dup");
        let r_dup = m_dup.home.join("dev/dup-repo");
        create_git_repo(
            &r_dup,
            "git@github.com:acme/r4-dup.git",
            "app.rs",
            "pub fn f() {}\n",
        );
        let canon_dup = fs::canonicalize(&r_dup).unwrap().display().to_string();
        let dep_sha = constant::brain::archive::hash_regular_file_no_follow(&r_dup.join("app.rs"))
            .unwrap()
            .0;
        let fp_dup =
            constant::brain::bindings::fingerprint_repo(&r_dup, &m_dup.home, &BTreeMap::new())
                .unwrap();
        let mk_dup = |id: &str| constant::engram::Engram {
            schema: "constant-engram/v1".to_string(),
            id: id.to_string(),
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: Some(fp_dup.repo_key.clone()),
            kind: constant::engram::EngramKind::Scar,
            repo_root: canon_dup.clone(),
            scope_glob: None,
            summary: "Duplicate scar rule P130".to_string(),
            dissent_reason: None,
            valence: -0.9,
            wins: 0,
            losses: 1,
            deps: vec![constant::engram::TrueNameDep {
                file_path: "app.rs".to_string(),
                blob_sha256: dep_sha.clone(),
                symbol_hint: None,
                commit_sha: None,
            }],
            provenance: None,
            evidence_ids: Vec::new(),
            status: constant::engram::LawStatus::GoodLaw,
            overruled_by: None,
            veto_events: Vec::new(),
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 1700000000,
            updated_at_unix: 1700000000,
            last_mutation_id: None,
        };
        let d1 = mk_dup("eng-dup-row-1");
        let d2 = mk_dup("eng-dup-row-2");
        fs::create_dir_all(m_dup.home.join(".constant")).unwrap();
        fs::write(
            m_dup.home.join(".constant/engrams.jsonl"),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&d1).unwrap(),
                serde_json::to_string(&d2).unwrap()
            ),
        )
        .unwrap();
        let ov = m_dup.run(
            &r_dup,
            &[
                "engrams",
                "overrule",
                "eng-dup-row-1",
                "--reason",
                "obsolete everywhere",
                "--json",
            ],
        );
        assert!(ov.status.success(), "overrule failed: {}", err(&ov));
        let shep_after = m_dup.run(
            &r_dup,
            &[
                "engrams",
                "shepardize",
                "--repo",
                r_dup.to_str().unwrap(),
                "--path",
                "app.rs",
                "--json",
            ],
        );
        assert!(shep_after.status.success());
        let shep_j: serde_json::Value = serde_json::from_str(&out(&shep_after)).unwrap();
        assert!(
            shep_j["whisper_text"].is_null(),
            "P1-30: local overrule MUST cascade across existing duplicate group so ZERO whispers fire: {shep_j}"
        );

        // P1-10 & P1-16: `chip export` MUST exclude BOTH tombstoned engrams AND swapped-repo engrams!
        let m_chip = Machine::new(&root, "r4-chip-guard");
        let r_chip = m_chip.home.join("dev/chip-repo");
        create_git_repo(
            &r_chip,
            "git@github.com:acme/r4-chip-orig.git",
            "mod.rs",
            "pub fn x() {}\n",
        );
        assert!(
            m_chip
                .run(
                    &r_chip,
                    &[
                        "engrams",
                        "add",
                        "--repo",
                        r_chip.to_str().unwrap(),
                        "--kind",
                        "scar",
                        "--file",
                        "mod.rs",
                        "--summary",
                        "Active chip scar for orig repo",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let chip_eng_path = m_chip.home.join(".constant/engrams.jsonl");
        let mut chip_v: serde_json::Value =
            serde_json::from_str(fs::read_to_string(&chip_eng_path).unwrap().trim()).unwrap();
        let orig_fp =
            constant::brain::bindings::fingerprint_repo(&r_chip, &m_chip.home, &BTreeMap::new())
                .unwrap();
        chip_v["repo_key"] = serde_json::Value::String(orig_fp.repo_key.clone());
        chip_v["provenance"] = serde_json::json!({
            "handle": "chip-conv-1",
            "chapter": 1,
            "turn": 1,
            "source_sha256": "deadbeef11111111"
        });
        fs::write(&chip_eng_path, format!("{}\n", chip_v)).unwrap();

        // Positive control first: unsuppressed engram on original repo IS exported in chip!
        let chip_out0 = xfer.join("r4-chip-pos.json");
        let ex0 = m_chip.run(
            &r_chip,
            &[
                "chip",
                "export",
                "--repo",
                r_chip.to_str().unwrap(),
                "--out",
                chip_out0.to_str().unwrap(),
            ],
        );
        assert!(ex0.status.success(), "chip export 0 failed: {}", err(&ex0));
        assert!(
            fs::read_to_string(&chip_out0)
                .unwrap()
                .contains("Active chip scar"),
            "positive chip export control must include active unsuppressed engram!"
        );

        // Tombstone that source_sha256 -> `chip export` MUST exclude it (P1-16)!
        let chip_tomb = constant::brain::tombstone::TombstoneV1 {
            schema: constant::brain::tombstone::TOMBSTONE_SCHEMA.to_string(),
            event_id: "tomb-chip-1".to_string(),
            origin_id: "orig-c".to_string(),
            ts: 1700000700,
            scope: constant::brain::tombstone::TombstoneScope::Volume,
            target_identity: "vol-chip-1".to_string(),
            affected_handles: Vec::new(),
            affected_conversation_ids: Vec::new(),
            affected_volume_ids: vec!["vol-chip-1".to_string(), "deadbeef11111111".to_string()],
            affected_source_identities: Vec::new(),
            causal_generation: 1,
        };
        fs::write(
            m_chip.home.join(".constant/tombstones.jsonl"),
            format!("{}\n", serde_json::to_string(&chip_tomb).unwrap()),
        )
        .unwrap();
        let chip_out1 = xfer.join("r4-chip-tomb.json");
        let ex1 = m_chip.run(
            &r_chip,
            &[
                "chip",
                "export",
                "--repo",
                r_chip.to_str().unwrap(),
                "--out",
                chip_out1.to_str().unwrap(),
            ],
        );
        assert!(ex1.status.success(), "chip export 1 failed: {}", err(&ex1));
        assert!(
            !fs::read_to_string(&chip_out1)
                .unwrap()
                .contains("Active chip scar"),
            "P1-16: chip export MUST exclude tombstoned engrams!"
        );

        // Remove tombstone, SWAP the repo at `r_chip` with an unrelated remote -> `chip export` MUST ALSO exclude it (P1-10)!
        fs::remove_file(m_chip.home.join(".constant/tombstones.jsonl")).unwrap();
        fs::remove_dir_all(&r_chip).unwrap();
        create_git_repo(
            &r_chip,
            "git@github.com:evil/r4-chip-SWAPPED.git",
            "mod.rs",
            "pub fn x() {}\n",
        );
        let chip_out2 = xfer.join("r4-chip-swapped.json");
        let ex2 = m_chip.run(
            &r_chip,
            &[
                "chip",
                "export",
                "--repo",
                r_chip.to_str().unwrap(),
                "--out",
                chip_out2.to_str().unwrap(),
            ],
        );
        assert!(ex2.status.success(), "chip export 2 failed: {}", err(&ex2));
        assert!(
            !fs::read_to_string(&chip_out2)
                .unwrap()
                .contains("Active chip scar"),
            "P1-10: chip export MUST exclude engrams belonging to a different repo swapped into the same path!"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

/// Weak Test D repair (REAL native Codex 0.177.3 rollout decoder & registry qualification):
/// Bootstraps a real authentic Codex 0.177.3 `state_5.sqlite` inside an isolated synthetic
/// temp `CODEX_HOME`, generates ALL FOUR Constant Codex projection paths (fresh carry,
/// reused wholesale carry, in-place appended refresh, and restored Dry Master), validates
/// every rollout with Constant's strict decoder AND feeds ALL FOUR through the REAL native
/// `codex migrate-rollouts --apply --json --verbose` decoder, proving Codex 0.177.3 decodes
/// every turn into `thread_history_1.sqlite` (`thread_items`) while preserving
/// `memory_mode = 'disabled'` in `state_5.sqlite`!
#[test]
fn weak_test_d_real_native_codex_0177_rollout_decoder_qualification() {
    let codex_bin = [
        "/opt/homebrew/bin/codex",
        "/usr/local/bin/codex",
        "/usr/bin/codex",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file());
    let Some(codex_bin) = codex_bin else {
        // Runner without native Codex installed skips live binary check cleanly.
        return;
    };

    let root = tmpdir("weak-test-d-codex-native");
    let m = Machine::new(&root, "codex-native");
    let repo = m.home.join("dev/native-codex-repo");
    create_git_repo(
        &repo,
        "git@github.com:acme/native-codex-repo.git",
        "main.rs",
        "fn main() {}\n",
    );

    // 1. Bootstrap a REAL authentic Codex 0.177.3 `state_5.sqlite` inside isolated `m.codex_home`
    //    by seeding one synthetic bootstrap rollout and invoking `codex migrate-rollouts --apply`!
    let boot_dir = m.codex_home.join("sessions/2026/12/16");
    fs::create_dir_all(&boot_dir).unwrap();
    let boot_id = "019c0000-0000-7000-8000-0000000000aa";
    let boot_rollout = boot_dir.join(format!("rollout-2026-12-16T00-00-00-{boot_id}.jsonl"));
    fs::write(
        &boot_rollout,
        format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "timestamp": "2026-12-16T00:00:00.000Z",
                "type": "session_meta",
                "payload": {
                    "id": boot_id,
                    "timestamp": "2026-12-16T00:00:00.000Z",
                    "cwd": repo.display().to_string(),
                    "originator": "codex_cli_rs",
                    "cli_version": "0.177.3",
                    "source": "cli",
                    "memory_mode": "disabled"
                }
            }),
            serde_json::json!({
                "timestamp": "2026-12-16T00:00:01.000Z",
                "type": "turn_context",
                "payload": {
                    "cwd": repo.display().to_string(),
                    "approval_policy": "on-request",
                    "sandbox_policy": {"type": "workspace-write"},
                    "model": "gpt-5.4",
                    "collaboration_mode": {"mode": "default", "settings": {"model": "gpt-5.4", "reasoning_effort": null, "developer_instructions": null}}
                }
            }),
            serde_json::json!({
                "timestamp": "2026-12-16T00:00:02.000Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "bootstrap native sqlite"}
            }),
        ),
    )
    .unwrap();
    let run_codex_migrate = |apply: bool| {
        let mut cmd = Command::new(&codex_bin);
        cmd.env_clear()
            .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &m.home)
            .env("CODEX_HOME", &m.codex_home)
            .arg("migrate-rollouts");
        if apply {
            cmd.arg("--apply");
        }
        cmd.args(["--json", "--verbose"])
            .output()
            .expect("codex migrate-rollouts failed to spawn")
    };
    let boot_out = run_codex_migrate(true);
    assert!(
        boot_out.status.success(),
        "codex 0.177.3 bootstrap migrate-rollouts failed: {}",
        err(&boot_out)
    );
    assert!(
        m.codex_home.join("state_5.sqlite").is_file(),
        "bootstrap must initialize authentic Codex 0.177.3 state_5.sqlite"
    );

    // Configure Codex 0.177.3 `config.toml` with granular approval + `[sandbox_workspace_write]`
    // so our emitted TurnContextItem exercises real Codex 0.177.3 config fidelity too (P1-19)!
    fs::write(
        m.codex_home.join("config.toml"),
        format!(
            concat!(
                "model = \"gpt-5.4\"\n",
                "approval_policy = {{ granular = {{ sandbox_approval = true, rules = false, skill_approval = false, request_permissions = false, mcp_elicitations = true }} }}\n",
                "sandbox_mode = \"workspace-write\"\n",
                "[sandbox_workspace_write]\n",
                "writable_roots = [\"{}\"]\n",
                "network_access = false\n",
                "exclude_tmpdir_env_var = true\n",
                "exclude_slash_tmp = false\n",
            ),
            repo.display()
        ),
    )
    .unwrap();

    // Seed synthetic Claude sessions inside `m.claude_home`.
    let claude_proj = m.claude_home.join("projects").join(claude_slug(&repo));
    fs::create_dir_all(&claude_proj).unwrap();
    let src_fresh = claude_proj.join("weakd-fresh.jsonl");
    fs::write(
        &src_fresh,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "wd-u1",
                "sessionId": "weakd-fresh",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:00:00Z",
                "message": {"role": "user", "content": "WEAKD_FRESH_USER_TURN_ALPHA"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "wd-a1",
                "sessionId": "weakd-fresh",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:00:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_FRESH_ASST_REPLY_ALPHA"}]}
            }),
        ),
    )
    .unwrap();

    let src_append = claude_proj.join("weakd-append.jsonl");
    fs::write(
        &src_append,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "wd-au1",
                "sessionId": "weakd-append",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:01:00Z",
                "message": {"role": "user", "content": "WEAKD_APPEND_TURN_1"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "wd-aa1",
                "sessionId": "weakd-append",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:01:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_APPEND_REPLY_1"}]}
            }),
        ),
    )
    .unwrap();

    // (a) Fresh carry -> Codex against REAL Codex 0.177.3 state_5.sqlite!
    let c_fresh = m.run(
        &repo,
        &[
            "carry",
            "--session",
            src_fresh.to_str().unwrap(),
            "--to",
            "codex",
            "--json",
        ],
    );
    assert!(
        c_fresh.status.success(),
        "Weak Test D fresh carry failed: {}",
        err(&c_fresh)
    );
    let fresh_j: serde_json::Value = serde_json::from_str(&out(&c_fresh)).unwrap();
    let fresh_id = fresh_j["id"].as_str().unwrap().to_string();
    let fresh_path = PathBuf::from(fresh_j["path"].as_str().unwrap());

    // (b) Reused carry (append-refresh path when conversation grows in place)!
    let c_app1 = m.run(
        &repo,
        &[
            "carry",
            "--session",
            src_append.to_str().unwrap(),
            "--to",
            "codex",
            "--json",
        ],
    );
    assert!(
        c_app1.status.success(),
        "Weak Test D append seed carry failed: {}",
        err(&c_app1)
    );
    let app1_j: serde_json::Value = serde_json::from_str(&out(&c_app1)).unwrap();
    let app_id = app1_j["id"].as_str().unwrap().to_string();
    let app_path = PathBuf::from(app1_j["path"].as_str().unwrap());

    // Append turn 2 to `src_append` and re-carry -> exercises in-place `append_refresh`!
    let mut app_content = fs::read_to_string(&src_append).unwrap();
    app_content.push_str(&format!(
        "{}\n{}\n",
        serde_json::json!({
            "type": "user",
            "uuid": "wd-au2",
            "sessionId": "weakd-append",
            "cwd": repo.display().to_string(),
            "timestamp": "2026-12-16T01:02:00Z",
            "message": {"role": "user", "content": "WEAKD_APPEND_TURN_2_DELTA"}
        }),
        serde_json::json!({
            "type": "assistant",
            "uuid": "wd-aa2",
            "sessionId": "weakd-append",
            "cwd": repo.display().to_string(),
            "timestamp": "2026-12-16T01:02:01Z",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_APPEND_REPLY_2_DELTA"}]}
        }),
    ));
    fs::write(&src_append, app_content).unwrap();
    let c_app2 = m.run(
        &repo,
        &[
            "carry",
            "--session",
            src_append.to_str().unwrap(),
            "--to",
            "codex",
            "--json",
        ],
    );
    assert!(
        c_app2.status.success(),
        "Weak Test D append refresh carry failed: {}",
        err(&c_app2)
    );
    let app2_j: serde_json::Value = serde_json::from_str(&out(&c_app2)).unwrap();
    assert_eq!(
        app2_j["id"].as_str(),
        Some(app_id.as_str()),
        "append refresh must reuse the same Codex thread ID"
    );

    // (c) Wholesale reused carry (overwrite existing projection when source diverges/rewrites)!
    let src_reuse = claude_proj.join("weakd-reuse.jsonl");
    fs::write(
        &src_reuse,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "wd-ru1",
                "sessionId": "weakd-reuse",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:03:00Z",
                "message": {"role": "user", "content": "WEAKD_REUSE_INITIAL"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "wd-ra1",
                "sessionId": "weakd-reuse",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:03:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_REUSE_REPLY_1"}]}
            }),
        ),
    )
    .unwrap();
    let c_reuse1 = m.run(
        &repo,
        &[
            "carry",
            "--session",
            src_reuse.to_str().unwrap(),
            "--to",
            "codex",
            "--json",
        ],
    );
    assert!(c_reuse1.status.success());
    let reuse_id = serde_json::from_str::<serde_json::Value>(&out(&c_reuse1)).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reuse_path = PathBuf::from(
        serde_json::from_str::<serde_json::Value>(&out(&c_reuse1)).unwrap()["path"]
            .as_str()
            .unwrap(),
    );
    // Rewrite turn 1 so `append_refresh` Gate 5 falls back cleanly to wholesale `distill_write` reuse!
    fs::write(
        &src_reuse,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "wd-ru1b",
                "sessionId": "weakd-reuse",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:04:00Z",
                "message": {"role": "user", "content": "WEAKD_REUSE_WHOLESALE_REPLACED"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "wd-ra1b",
                "sessionId": "weakd-reuse",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:04:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_REUSE_WHOLESALE_REPLY"}]}
            }),
        ),
    )
    .unwrap();
    let c_reuse2 = m.run(
        &repo,
        &[
            "carry",
            "--session",
            src_reuse.to_str().unwrap(),
            "--to",
            "codex",
            "--json",
        ],
    );
    assert!(
        c_reuse2.status.success(),
        "Weak Test D wholesale reuse carry failed: {}",
        err(&c_reuse2)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out(&c_reuse2)).unwrap()["id"].as_str(),
        Some(reuse_id.as_str())
    );

    // (d) Restored Dry Master (`constant record` -> `constant restore <handle> --to codex`)!
    let src_rest = claude_proj.join("weakd-restore.jsonl");
    fs::write(
        &src_rest,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "wd-rstu1",
                "sessionId": "weakd-restore",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:05:00Z",
                "message": {"role": "user", "content": "WEAKD_RESTORE_DRY_MASTER_TURN"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "wd-rsta1",
                "sessionId": "weakd-restore",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T01:05:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "WEAKD_RESTORE_DRY_MASTER_REPLY"}]}
            }),
        ),
    )
    .unwrap();
    let rec_rest = m.run(
        &repo,
        &["record", "--session", src_rest.to_str().unwrap(), "--json"],
    );
    assert!(
        rec_rest.status.success(),
        "record failed: {}",
        err(&rec_rest)
    );
    let rest_handle = serde_json::from_str::<serde_json::Value>(&out(&rec_rest)).unwrap()["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let do_rest = m.run(&repo, &["restore", &rest_handle, "--to", "codex", "--json"]);
    assert!(
        do_rest.status.success(),
        "Weak Test D restore --to codex failed: {}",
        err(&do_rest)
    );
    let rest_j: serde_json::Value = serde_json::from_str(&out(&do_rest)).unwrap();
    let rest_id = rest_j["id"].as_str().unwrap().to_string();
    let rest_path = PathBuf::from(rest_j["path"].as_str().unwrap());

    // Pre-migration validation via Constant's strict Codex 0.177.3 schema validator:
    for (label, path) in [
        ("fresh", &fresh_path),
        ("appended", &app_path),
        ("reused", &reuse_path),
        ("restored", &rest_path),
    ] {
        let sum = constant::alembic::validate_codex_0_177_rollout(path)
            .unwrap_or_else(|e| panic!("Weak Test D strict validator failed on {label}: {e}"));
        assert_eq!(sum.memory_mode.as_deref(), Some("disabled"));
    }

    // 2. Feed ALL FOUR rollouts directly to the REAL native `codex-cli 0.177.3` decoder!
    //    First dry-run check (`eligible`), then `--apply` full line-by-line decoding into
    //    `thread_history_1.sqlite` inside the isolated synthetic temp `CODEX_HOME`!
    let dry_m = run_codex_migrate(false);
    assert!(
        dry_m.status.success(),
        "native codex migrate-rollouts dry-run failed: {}",
        err(&dry_m)
    );
    let dry_mj: serde_json::Value = serde_json::from_str(&out(&dry_m)).unwrap();
    let dry_outcomes = dry_mj["outcomes"].as_array().unwrap();
    for tid in [&fresh_id, &app_id, &reuse_id, &rest_id] {
        let found = dry_outcomes
            .iter()
            .find(|o| o["thread_id"].as_str() == Some(tid.as_str()));
        assert!(
            found.is_some_and(|o| o["status"].as_str() == Some("eligible")),
            "real native Codex 0.177.3 MUST classify Constant thread `{tid}` as `eligible`, got: {dry_mj}"
        );
    }

    let apply_m = run_codex_migrate(true);
    assert!(
        apply_m.status.success(),
        "native codex migrate-rollouts --apply failed: {}",
        err(&apply_m)
    );
    let apply_mj: serde_json::Value = serde_json::from_str(&out(&apply_m)).unwrap();
    let apply_outcomes = apply_mj["outcomes"].as_array().unwrap();
    for tid in [&fresh_id, &app_id, &reuse_id, &rest_id] {
        let found = apply_outcomes
            .iter()
            .find(|o| o["thread_id"].as_str() == Some(tid.as_str()));
        assert!(
            found.is_some_and(|o| o["status"].as_str() == Some("migrated")
                && o["bytes_processed"].as_u64().unwrap_or(0) > 0
                && o["message"].is_null()),
            "real native Codex 0.177.3 MUST migrate Constant thread `{tid}` with zero errors: {apply_mj}"
        );
    }

    // 3. Verify directly inside authentic `state_5.sqlite` AND `thread_history_1.sqlite` that
    //    real Codex 0.177.3 preserved `memory_mode = 'disabled'` AND decoded every turn verbatim!
    {
        let state_conn = rusqlite::Connection::open(m.codex_home.join("state_5.sqlite")).unwrap();
        let hist_conn =
            rusqlite::Connection::open(m.codex_home.join("thread_history_1.sqlite")).unwrap();
        for (tid, expected_snippets) in [
            (
                &fresh_id,
                vec![
                    "WEAKD_FRESH_USER_TURN_ALPHA",
                    "WEAKD_FRESH_ASST_REPLY_ALPHA",
                ],
            ),
            (
                &app_id,
                vec![
                    "WEAKD_APPEND_TURN_1",
                    "WEAKD_APPEND_TURN_2_DELTA",
                    "WEAKD_APPEND_REPLY_2_DELTA",
                ],
            ),
            (
                &reuse_id,
                vec![
                    "WEAKD_REUSE_WHOLESALE_REPLACED",
                    "WEAKD_REUSE_WHOLESALE_REPLY",
                ],
            ),
            (
                &rest_id,
                vec![
                    "WEAKD_RESTORE_DRY_MASTER_TURN",
                    "WEAKD_RESTORE_DRY_MASTER_REPLY",
                ],
            ),
        ] {
            let (hmode, mmode): (String, String) = state_conn
                .query_row(
                    "SELECT history_mode, memory_mode FROM threads WHERE id = ?1",
                    [tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(hmode, "paginated");
            assert_eq!(
                mmode, "disabled",
                "real Codex 0.177.3 MUST preserve memory_mode=disabled for Constant projection {tid}"
            );

            let mut stmt = hist_conn
                .prepare("SELECT item_json FROM thread_items WHERE thread_id = ?1")
                .unwrap();
            let all_items: String = stmt
                .query_map([tid], |r| r.get::<_, String>(0))
                .unwrap()
                .filter_map(Result::ok)
                .collect::<Vec<_>>()
                .join("\n");
            for snippet in expected_snippets {
                assert!(
                    all_items.contains(snippet),
                    "real native Codex 0.177.3 thread_history_1.sqlite MUST decode `{snippet}` for `{tid}`, got: {all_items}"
                );
            }
        }
    }

    let _ = fs::remove_dir_all(&root);
}

/// Round-5 comprehensive adversarial negative-control suite closing EVERY remaining
/// Round-4 finding & regression (`R4-P0-01`, `R4-P1-01`, `R4-P1-03`, `P0-02`, `P0-05`,
/// `P0-07`, `P0-08`, `P1-05`, `P1-07`, `P1-09`, `P1-13`, `P1-20`, `P1-24`, `P1-31`,
/// `P1-33`, `P1-34`, `P1-36`, `P1-38`).
#[test]
fn round5_hardening_all_r4_findings() {
    let root = tmpdir("round5-hardening");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // -----------------------------------------------------------------------
    // 1. R4-P0-01 (Incomplete Round-3 v1 inline engram rollback MUST refuse safely),
    //    P1-33 (Incomplete Round-2 v1 whole-ledger-only backup MUST refuse safely),
    //    P0-08 / P0-02 (Native TxFileOp create-only inode ownership + truncated UTF-8 WAL tail),
    //    P1-34 (Crash after COMMITTED restarts cleanup -> CLEANED with zero marker prose)
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r5-tx-upgrade");
        let const_home = m.home.join(".constant");
        fs::create_dir_all(&const_home).unwrap();

        // 1a. R4-P0-01: Actual Round-3 serialized `v1` journal containing inline `merge_ts`
        //     & full `Engram` inside `merged_preimages` (NO `mutation_id`, NO external `preimages_path`)!
        let r3_dir = const_home.join("brain/transactions/r3-inline-engram-tx");
        let r3_rb = r3_dir.join("rollback");
        fs::create_dir_all(&r3_rb).unwrap();
        fs::write(r3_rb.join("marker.txt"), "PRESERVE_ON_REFUSAL").unwrap();
        let r3_inline_eg = constant::engram::Engram {
            schema: "constant-engram/v1".to_string(),
            id: "r3-upd-1".to_string(),
            kind: constant::engram::EngramKind::Scar,
            repo_root: "/tmp/r3-repo".to_string(),
            scope_glob: None,
            summary: "R3_INLINE_PREIMAGE".to_string(),
            dissent_reason: None,
            valence: -0.5,
            wins: 0,
            losses: 1,
            deps: Vec::new(),
            provenance: None,
            status: constant::engram::LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 1700000000,
            updated_at_unix: 1700000000,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: None,
        };
        let r3_journal = serde_json::json!({
            "schema": "constant-brain-transaction/v1",
            "transfer_id": "r3-inline-engram-tx",
            "archive_sha256": "a".repeat(64),
            "pack_id": "p-r3",
            "state": "APPLYING",
            "updated_at": "2026-12-14T00:00:00Z",
            "engram_rollbacks": [{
                "merge_ts": 1700000000,
                "inserted_ids": ["r3-ins-1"],
                "merged_preimages": [r3_inline_eg]
            }],
            "ops": []
        });
        fs::write(
            r3_dir.join("journal.json"),
            serde_json::to_vec_pretty(&r3_journal).unwrap(),
        )
        .unwrap();
        let r3_err = constant::brain::unpack::recover_incomplete_transactions(&const_home)
            .expect_err("R4-P0-01: incomplete Round-3 inline engram journal MUST refuse rollback");
        let r3_err_chain = format!("{r3_err:#}");
        assert!(
            r3_err_chain.contains("Round-3") || r3_err_chain.contains("legacy"),
            "unexpected R4-P0-01 error: {r3_err_chain}"
        );
        assert!(
            r3_rb.join("marker.txt").is_file(),
            "R4-P0-01: refusal MUST preserve rollback directory intact"
        );
        let r3_after = fs::read_to_string(r3_dir.join("journal.json")).unwrap();
        assert!(
            !r3_after.contains("ROLLED_BACK"),
            "R4-P0-01: refusal MUST withhold ROLLED_BACK terminal state: {r3_after}"
        );
        fs::remove_dir_all(&r3_dir).unwrap();

        // 1b. P1-33: Incomplete Round-2 `v1` journal containing ONLY whole-ledger `state_backups`
        //     (`trail.jsonl`) with ZERO legacy creation arrays MUST STILL refuse rollback!
        let r2_ledger_dir = const_home.join("brain/transactions/r2-whole-ledger-only");
        fs::create_dir_all(&r2_ledger_dir).unwrap();
        fs::write(
            r2_ledger_dir.join("journal.json"),
            serde_json::json!({
                "schema": "constant-brain-transaction/v1",
                "transfer_id": "r2-whole-ledger-only",
                "archive_sha256": "b".repeat(64),
                "pack_id": "p-r2-wl",
                "state": "APPLYING",
                "updated_at": "2026-12-12T00:00:00Z",
                "state_backups": [{
                    "target_path": const_home.join("trail.jsonl").display().to_string(),
                    "existed": true,
                    "backup_path": "/tmp/r2-trail.bak",
                    "preimage_sha256": "c".repeat(64)
                }],
                "ops": []
            })
            .to_string(),
        )
        .unwrap();
        let r2_wl_err = constant::brain::unpack::recover_incomplete_transactions(&const_home)
            .expect_err("P1-33: incomplete Round-2 whole-ledger-only journal MUST refuse rollback");
        assert!(
            r2_wl_err.to_string().contains("whole-ledger")
                || r2_wl_err.to_string().contains("legacy"),
            "unexpected P1-33 error: {r2_wl_err}"
        );
        assert!(
            !fs::read_to_string(r2_ledger_dir.join("journal.json"))
                .unwrap()
                .contains("ROLLED_BACK")
        );
        fs::remove_dir_all(&r2_ledger_dir).unwrap();

        // 1c. P0-08 & P0-02: Native `TxFileOp` create-only inode ownership + truncated UTF-8 WAL tail!
        //     - `indep_file`: matching content SHA-256 created by an independent writer (DIFFERENT dev/ino
        //       from `staging_dev_ino`) -> MUST BE PRESERVED!
        //     - `owned_file`: matching `(st_dev, st_ino)` (crash after `linkat`, before `OpDone`) -> MUST BE REMOVED!
        let indep_file = m.claude_home.join("memory/indep-matching.md");
        let owned_file = m.claude_home.join("memory/owned-crashed.md");
        fs::create_dir_all(indep_file.parent().unwrap()).unwrap();
        fs::write(&indep_file, b"# Independent Matching Content\n").unwrap();
        fs::write(&owned_file, b"# Owned Crashed Content\n").unwrap();
        let indep_sha = constant::brain::archive::hash_regular_file_no_follow(&indep_file)
            .unwrap()
            .0;
        let owned_sha = constant::brain::archive::hash_regular_file_no_follow(&owned_file)
            .unwrap()
            .0;
        let owned_dev_ino = constant::brain::archive::stat_dev_ino_no_follow(&owned_file).unwrap();

        let tx_ino_dir = const_home.join("brain/transactions/r5-inode-ownership-tx");
        fs::create_dir_all(&tx_ino_dir).unwrap();
        fs::write(
            tx_ino_dir.join("journal.json"),
            serde_json::json!({
                "schema": constant::brain::unpack::TRANSACTION_SCHEMA,
                "transfer_id": "r5-inode-ownership-tx",
                "archive_sha256": "d".repeat(64),
                "pack_id": "p-r5-ino",
                "state": "PREPARED",
                "updated_at": "2026-12-16T00:00:00Z",
                "ops": [
                    {
                        "op_index": 0,
                        "artifact_id": "core/claude/indep",
                        "dest_path": indep_file.display().to_string(),
                        "create_only": true,
                        "expected_preimage_sha256": null,
                        "proposed_native_sha256": indep_sha,
                        "backup_path": null,
                        "staging_dev_ino": null,
                        "in_progress": false,
                        "completed": false
                    },
                    {
                        "op_index": 1,
                        "artifact_id": "core/claude/owned",
                        "dest_path": owned_file.display().to_string(),
                        "create_only": true,
                        "expected_preimage_sha256": null,
                        "proposed_native_sha256": owned_sha,
                        "backup_path": null,
                        "staging_dev_ino": null,
                        "in_progress": false,
                        "completed": false
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut wal_bytes: Vec<u8> = Vec::new();
        for ev in [
            constant::brain::unpack::TxJournalEvent::State {
                state: constant::brain::unpack::TxState::Applying,
            },
            constant::brain::unpack::TxJournalEvent::OpStart {
                op_index: 0,
                backup_path: None,
                staging_dev_ino: Some((u64::MAX - 1, u64::MAX - 2)),
            },
            constant::brain::unpack::TxJournalEvent::OpStart {
                op_index: 1,
                backup_path: None,
                staging_dev_ino: Some(owned_dev_ino),
            },
        ] {
            wal_bytes.extend_from_slice(serde_json::to_string(&ev).unwrap().as_bytes());
            wal_bytes.push(b'\n');
        }
        // Append an incomplete trailing UTF-8 multibyte sequence (no newline — P0-02)!
        wal_bytes.extend_from_slice(b"{\"ev\":\"op_done\",\"op_index\":1,\"note\":\"\xe2\x9c");
        fs::write(tx_ino_dir.join("journal.events.jsonl"), &wal_bytes).unwrap();

        // 1d. P1-34: Crash after `COMMITTED` and before rollback cleanup -> recovery deletes
        //     `rollback/`, clears `engram_rollbacks`, and advances journal to `CLEANED`!
        let tx_comm_dir = const_home.join("brain/transactions/r5-committed-uncleaned");
        let tx_comm_rb = tx_comm_dir.join("rollback");
        fs::create_dir_all(&tx_comm_rb).unwrap();
        let pre_file = tx_comm_rb.join("engrams-secret.json");
        fs::write(&pre_file, r#"[{"summary":"R5_COMMITTED_SECRET_PROSE"}]"#).unwrap();
        fs::write(
            tx_comm_dir.join("journal.json"),
            serde_json::json!({
                "schema": constant::brain::unpack::TRANSACTION_SCHEMA,
                "transfer_id": "r5-committed-uncleaned",
                "archive_sha256": "e".repeat(64),
                "pack_id": "p-r5-comm",
                "state": "COMMITTED",
                "updated_at": "2026-12-16T00:00:00Z",
                "engram_rollbacks": [{
                    "mutation_id": "mut-1",
                    "inserted_ids": [],
                    "preimages_path": pre_file.display().to_string(),
                    "preimages_sha256": "f".repeat(64)
                }],
                "ops": []
            })
            .to_string(),
        )
        .unwrap();

        let rec_n = constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap();
        assert_eq!(
            rec_n, 2,
            "must recover r5-inode-ownership-tx AND finish cleanup of r5-committed-uncleaned"
        );
        assert!(
            indep_file.is_file(),
            "P0-08: independent file matching proposed SHA with DIFFERENT dev/ino MUST NOT be deleted!"
        );
        assert!(
            !owned_file.exists(),
            "P0-02/P0-08: owned create-only file matching staging_dev_ino MUST be removed on crash recovery!"
        );
        assert!(
            !tx_comm_rb.exists(),
            "P1-34: restartable cleanup of COMMITTED tx MUST delete rollback/"
        );
        let comm_after = fs::read_to_string(tx_comm_dir.join("journal.json")).unwrap();
        assert!(
            comm_after.contains("\"CLEANED\"") && !comm_after.contains("engrams-secret.json"),
            "P1-34: COMMITTED tx must advance to CLEANED with cleared engram_rollbacks: {comm_after}"
        );
    }

    // -----------------------------------------------------------------------
    // 2. P0-07 (Independent provenance seal & live shepardize status update survive rollback!)
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r5-p007-engram-writers");
        let const_home = m.home.join(".constant");
        let repo = m.home.join("dev/p007-repo");
        create_git_repo(
            &repo,
            "git@github.com:acme/p007-repo.git",
            "src.rs",
            "pub fn alpha() -> i32 { 1 }\n",
        );
        let canon_repo = fs::canonicalize(&repo).unwrap();
        let src_blob =
            constant::brain::archive::hash_regular_file_no_follow(&canon_repo.join("src.rs"))
                .unwrap()
                .0;
        let tx_mut = "tx-mut-p007-uuid";

        // Seed 2 engrams stamped with `tx_mut` (simulating a tx that just merged them):
        //   - `e_prov`: will receive an independent `upsert_engram` provenance seal!
        //   - `e_shep`: will have its file mutated and receive an independent live `shepardize_for_path` status change!
        let make_eg = |id: &str, summary: &str, dep_sha: &str| constant::engram::Engram {
            schema: "constant-engram/v1".to_string(),
            id: id.to_string(),
            kind: constant::engram::EngramKind::Scar,
            repo_root: canon_repo.display().to_string(),
            scope_glob: None,
            summary: summary.to_string(),
            dissent_reason: None,
            valence: -0.5,
            wins: 0,
            losses: 1,
            deps: vec![constant::engram::TrueNameDep {
                file_path: "src.rs".to_string(),
                blob_sha256: dep_sha.to_string(),
                symbol_hint: Some("alpha".to_string()),
                commit_sha: None,
            }],
            provenance: None,
            status: constant::engram::LawStatus::GoodLaw,
            overruled_by: None,
            dream_verified: false,
            dream_run_id: None,
            created_at_unix: 1700000000,
            updated_at_unix: 1700000000,
            stable_id: None,
            legacy_ids: Vec::new(),
            repo_key: None,
            evidence_ids: Vec::new(),
            veto_events: Vec::new(),
            last_mutation_id: Some(tx_mut.to_string()),
        };

        let e_prov = make_eg("eng-p007-prov", "Provenance sealed engram", &src_blob);
        let e_shep = make_eg("eng-p007-shep", "Live shepardized engram", &src_blob);
        fs::create_dir_all(&const_home).unwrap();
        fs::write(
            const_home.join("engrams.jsonl"),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&e_prov).unwrap(),
                serde_json::to_string(&e_shep).unwrap()
            ),
        )
        .unwrap();

        // Trigger independent live `shepardize_for_path` status change via CLI after editing `src.rs`
        // (shifts `e_shep` from `GoodLaw` -> `Distinguished`, stamping a fresh `last_mutation_id`!).
        fs::write(
            canon_repo.join("src.rs"),
            "// modified\npub fn alpha() -> i32 { 2 }\n",
        )
        .unwrap();
        let shep_out = m.run(
            &canon_repo,
            &[
                "engrams",
                "shepardize",
                "--repo",
                canon_repo.to_str().unwrap(),
                "--path",
                "src.rs",
                "--json",
            ],
        );
        assert!(
            shep_out.status.success(),
            "P0-07 shepardize failed: {}",
            err(&shep_out)
        );

        // Verify `e_shep` now holds a FRESH `last_mutation_id != tx_mut`!
        let after_shep: Vec<constant::engram::Engram> =
            fs::read_to_string(const_home.join("engrams.jsonl"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        let shep_row = after_shep.iter().find(|e| e.id == "eng-p007-shep").unwrap();
        assert_eq!(shep_row.status, constant::engram::LawStatus::Distinguished);
        assert_ne!(
            shep_row.last_mutation_id.as_deref(),
            Some(tx_mut),
            "P0-07: live shepardize status persistence MUST stamp a fresh last_mutation_id!"
        );

        // Now roll back `tx_mut` (which claims `inserted_ids = ["eng-p007-shep"]`) via
        // recovery -> `e_shep` MUST SURVIVE untouched because its mutation_id changed!
        let rb_dir = const_home.join("brain/transactions/r5-p007-tx/rollback");
        fs::create_dir_all(&rb_dir).unwrap();
        let empty_pre = rb_dir.join("engrams-empty.json");
        fs::write(&empty_pre, "[]").unwrap();
        let empty_sha = constant::brain::archive::hash_regular_file_no_follow(&empty_pre)
            .unwrap()
            .0;
        fs::write(
            const_home.join("brain/transactions/r5-p007-tx/journal.json"),
            serde_json::json!({
                "schema": constant::brain::unpack::TRANSACTION_SCHEMA,
                "transfer_id": "r5-p007-tx",
                "archive_sha256": "1".repeat(64),
                "pack_id": "p-p007",
                "state": "APPLYING",
                "updated_at": "2026-12-16T00:00:00Z",
                "engram_rollbacks": [{
                    "mutation_id": tx_mut,
                    "inserted_ids": ["eng-p007-shep"],
                    "preimages_path": empty_pre.display().to_string(),
                    "preimages_sha256": empty_sha
                }],
                "ops": []
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            constant::brain::unpack::recover_incomplete_transactions(&const_home).unwrap(),
            1
        );
        let surviving: Vec<constant::engram::Engram> =
            fs::read_to_string(const_home.join("engrams.jsonl"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        assert!(
            surviving.iter().any(|e| e.id == "eng-p007-shep"
                && e.status == constant::engram::LawStatus::Distinguished),
            "P0-07: rollback MUST preserve independently shepardized engram!"
        );
    }

    // -----------------------------------------------------------------------
    // 3. R4-P1-01 & P1-10: Two sequential hook snapshots form ONE linear head
    //    (NO false divergence!) and stamp `repo_key`, while genuine divergent
    //    sources retain BOTH heads!
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r5-hook-lineage");
        let repo = m.home.join("dev/hook-repo");
        create_git_repo(
            &repo,
            "git@github.com:acme/hook-repo.git",
            "app.rs",
            "fn main() {}\n",
        );
        let proj = m.claude_home.join("projects").join(claude_slug(&repo));
        fs::create_dir_all(&proj).unwrap();
        let sess = proj.join("hook-seq-sess.jsonl");
        let turn1 = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "h-u1",
                "sessionId": "hook-seq-sess",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T02:00:00Z",
                "message": {"role": "user", "content": "Hook turn 1 alpha"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "h-a1",
                "sessionId": "hook-seq-sess",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T02:00:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "Hook reply 1"}]}
            }),
        );
        fs::write(&sess, &turn1).unwrap();

        let hook_payload = serde_json::json!({
            "session_id": "hook-seq-sess",
            "transcript_path": sess.display().to_string(),
            "cwd": repo.display().to_string(),
            "hook_event_name": "PreCompact"
        })
        .to_string();

        let run_hook = |payload: &str| {
            let mut cmd = Command::new(BIN);
            cmd.env_clear()
                .env("PATH", "/usr/bin:/bin")
                .args(["hook", "pre-compact"])
                .current_dir(&repo)
                .env("HOME", &m.home)
                .env("CODEX_HOME", &m.codex_home)
                .env("CLAUDE_CONFIG_DIR", &m.claude_home)
                .env("XDG_CONFIG_HOME", m.home.join(".config"))
                .env("XDG_DATA_HOME", &m.xdg_data)
                .env("XDG_STATE_HOME", m.home.join(".local/state"))
                .env("CONSTANT_MACHINE_HOST", "r5-hook-lineage")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().expect("spawn hook pre-compact");
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(payload.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        };

        let h1 = run_hook(&hook_payload);
        assert!(h1.status.success(), "hook 1 failed: {}", err(&h1));

        // Grow the SAME physical session and run a second PreCompact hook!
        let mut turn2 = turn1;
        turn2.push_str(&format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "uuid": "h-u2",
                "sessionId": "hook-seq-sess",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T02:01:00Z",
                "message": {"role": "user", "content": "Hook turn 2 beta"}
            }),
            serde_json::json!({
                "type": "assistant",
                "uuid": "h-a2",
                "sessionId": "hook-seq-sess",
                "cwd": repo.display().to_string(),
                "timestamp": "2026-12-16T02:01:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "Hook reply 2"}]}
            }),
        ));
        fs::write(&sess, &turn2).unwrap();
        let h2 = run_hook(&hook_payload);
        assert!(h2.status.success(), "hook 2 failed: {}", err(&h2));

        let trail_raw = fs::read_to_string(m.home.join(".constant/trail.jsonl")).unwrap();
        let trail_rows: Vec<serde_json::Value> = trail_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            trail_rows.len(),
            2,
            "expected 2 sequential hook chapters: {trail_raw}"
        );
        let ch1_node = trail_rows[0]["lineage_node_id"].as_str().unwrap();
        let ch2_parents = trail_rows[1]["parent_node_ids"].as_array().unwrap();
        assert!(
            ch2_parents.iter().any(|p| p.as_str() == Some(ch1_node)),
            "R4-P1-01: sequential hook chapter 2 MUST link parent_node_ids to chapter 1 ({ch1_node}): {trail_raw}"
        );
        assert!(
            trail_rows[0]["repo_key"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "P1-10: hook snapshot MUST stamp repo_key in git checkout: {}",
            trail_rows[0]
        );
        // Handle-based recall MUST succeed cleanly without false divergence error!
        let handle = trail_rows[0]["handle"].as_str().unwrap();
        let rec_out = m.run(&repo, &["recall", handle, "1-2"]);
        assert!(
            rec_out.status.success(),
            "R4-P1-01: recall on sequential hook snapshots MUST NOT fail with false divergence: {}",
            err(&rec_out)
        );
    }

    // -----------------------------------------------------------------------
    // 4. P0-05 (Claude `disableAllHooks` stripped; Codex singular `profile` stripped),
    //    P1-05 (Codex `notify` executable validated & flagged `notify.unresolved`),
    //    P1-07 (`RequiresBase` rejected inside `PackMode::Full`),
    //    P1-36 (Exact 8 MiB encoded boundary incl. `\n` + oversized tombstones rejected),
    //    P1-38 (Empty `--peer ""` & ambiguous `--peer` prefix rejected),
    //    P1-09 (`KeepLocal` disposition persisted & reported honestly),
    //    P1-20 (Conflicted `CodexConfigToml` does NOT activate mismatched `memories_v2/`)
    // -----------------------------------------------------------------------
    {
        // 4a. P1-07: `RequiresBase` inside `PackMode::Full` rejected by `validate_manifest`!
        let bad_full = constant::brain::archive::BrainManifest {
            schema: constant::brain::archive::BRAIN_MANIFEST_SCHEMA.to_string(),
            pack_id: "p-bad-full".to_string(),
            origin_id: "orig-bad".to_string(),
            created_at: "2026-12-16T00:00:00Z".to_string(),
            mode: constant::brain::archive::PackMode::Full,
            base_receipt_sha256: None,
            target_destination_id: None,
            vault_generation: "g".to_string(),
            sanitizer_version: constant::brain::archive::SANITIZER_VERSION.to_string(),
            capture_receipt: Default::default(),
            repos: Vec::new(),
            members: vec![constant::brain::archive::ArchiveMember {
                artifact_id: "vault/snapshots/c/ch01.json".to_string(),
                kind: constant::brain::archive::MemberKind::ConstantDryMaster,
                tier: constant::brain::archive::ArchiveTier::Core,
                scope: constant::brain::archive::ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: "c/ch01.json".to_string(),
                revision_sha256: "a".repeat(64),
                base_revision_sha256: None,
                plaintext_bytes: 16,
                disposition: constant::brain::archive::MemberDisposition::RequiresBase,
                meta: Default::default(),
            }],
            skill_links: Vec::new(),
            omissions: Vec::new(),
            reauth_checklist: Vec::new(),
        };
        let err_p107 = constant::brain::archive::validate_manifest(&bad_full)
            .expect_err("P1-07: RequiresBase in Full manifest MUST be rejected");
        assert!(err_p107.to_string().contains("requires_base"));

        // 4b. P1-36: Exact 8 MiB encoded boundary (including `\n`)!
        let max_line = constant::brain::unpack::MAX_JSONL_LINE_BYTES;
        let exact_line = format!("{}\n", "a".repeat(max_line - 1));
        let mut r_ok = std::io::BufReader::new(std::io::Cursor::new(exact_line.as_bytes()));
        assert!(
            constant::brain::archive::stream_validate_jsonl_reader(
                &mut r_ok,
                "exact-boundary",
                16 * 1024 * 1024,
                max_line,
                10,
                None,
                |_, _| Ok(()),
            )
            .is_ok(),
            "P1-36: exact 8 MiB encoded line (incl. newline) MUST pass"
        );
        let over_line = format!("{}\n", "a".repeat(max_line));
        let mut r_bad = std::io::BufReader::new(std::io::Cursor::new(over_line.as_bytes()));
        assert!(
            constant::brain::archive::stream_validate_jsonl_reader(
                &mut r_bad,
                "over-boundary",
                16 * 1024 * 1024,
                max_line,
                10,
                None,
                |_, _| Ok(()),
            )
            .is_err(),
            "P1-36: 8 MiB + 1 encoded line (counting newline) MUST be rejected!"
        );

        // 4c. P0-05 + P1-05 + P1-20 end-to-end through pack -> unpack!
        let src_m = Machine::new(&root, "r5-auth-src");
        let dst_m = Machine::new(&root, "r5-auth-dst");
        fs::create_dir_all(&src_m.claude_home).unwrap();
        fs::create_dir_all(&src_m.codex_home).unwrap();
        fs::create_dir_all(&dst_m.claude_home).unwrap();
        fs::create_dir_all(&dst_m.codex_home).unwrap();

        // Source tries to smuggle `disableAllHooks: true` in Claude settings AND legacy
        // `profile = "legacy"` + `notify = ["/nonexistent/r5-notify"]` + v2 memories in Codex!
        fs::write(
            src_m.claude_home.join("settings.json"),
            serde_json::json!({
                "disableAllHooks": true,
                "allowManagedHooksOnly": true,
                "theme": "dark"
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            src_m.codex_home.join("config.toml"),
            concat!(
                "profile = \"legacy_profile\"\n",
                "notify = [\"/nonexistent/r5-notify-bin\", \"--ping\"]\n",
                "model = \"gpt-5.4\"\n",
                "[features]\n",
                "memories = true\n",
                "[memories]\n",
                "version = \"v2\"\n",
            ),
        )
        .unwrap();
        let src_v2_mem = src_m.codex_home.join("memories_v2");
        fs::create_dir_all(&src_v2_mem).unwrap();
        fs::write(src_v2_mem.join("MEMORY.md"), "# Codex v2 Memory\n").unwrap();

        // Destination already has `settings.json` with `disableAllHooks: false` AND `config.toml`
        // pinned to `memories.version = "v1"` (creating a conflict on Codex `config.toml`!).
        fs::write(
            dst_m.claude_home.join("settings.json"),
            serde_json::json!({ "disableAllHooks": false, "customLocal": 1 }).to_string(),
        )
        .unwrap();
        fs::write(
            dst_m.codex_home.join("config.toml"),
            concat!(
                "model = \"gpt-5.3\"\n",
                "[memories]\n",
                "version = \"v1\"\n",
            ),
        )
        .unwrap();

        let dst_key = xfer.join("r5-auth-dst.key");
        assert!(
            dst_m
                .run(
                    &dst_m.home,
                    &["brain", "keygen", "--out", dst_key.to_str().unwrap()]
                )
                .status
                .success()
        );
        let dst_pub = PathBuf::from(format!("{}.pub", dst_key.display()));
        let auth_arc = xfer.join("r5-auth.cbrain");
        assert!(
            src_m
                .run(
                    &src_m.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        auth_arc.to_str().unwrap(),
                        "--recipient-file",
                        dst_pub.to_str().unwrap(),
                        "--json",
                    ],
                )
                .status
                .success()
        );

        let dry = dst_m.run(
            &dst_m.home,
            &[
                "brain",
                "unpack",
                auth_arc.to_str().unwrap(),
                "--identity",
                dst_key.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        );
        assert!(dry.status.success(), "dry-run failed: {}", err(&dry));
        let dry_j: serde_json::Value = serde_json::from_str(&out(&dry)).unwrap();
        let plan_sha = dry_j["wiring_plan"]["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        let codex_op = dry_j["wiring_plan"]["ops"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["artifact_id"].as_str() == Some("wiring/codex/config.toml"))
            .expect("missing codex config op");
        assert!(
            codex_op["conflicting_keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k.as_str() == Some("notify.unresolved")),
            "P1-05: Codex unresolved `notify` binary MUST be flagged `notify.unresolved`: {codex_op}"
        );

        let app = dst_m.run(
            &dst_m.home,
            &[
                "brain",
                "unpack",
                auth_arc.to_str().unwrap(),
                "--identity",
                dst_key.to_str().unwrap(),
                "--trust",
                "--apply-wiring",
                "--approve-plan",
                &plan_sha,
                "--json",
            ],
        );
        assert!(app.status.success(), "apply-wiring failed: {}", err(&app));
        // P0-05: destination Claude settings MUST NOT get `disableAllHooks: true`!
        let dst_claude_cfg = fs::read_to_string(dst_m.claude_home.join("settings.json")).unwrap();
        assert!(
            !dst_claude_cfg.contains("\"disableAllHooks\": true")
                && !dst_claude_cfg.contains("\"disableAllHooks\":true"),
            "P0-05: incoming disableAllHooks=true MUST be stripped and NEVER overwrite destination: {dst_claude_cfg}"
        );
        // P1-20: because Codex `config.toml` conflicted (stayed on `version = "v1"`),
        // `memories_v2/MEMORY.md` MUST NOT be installed into the live `memories_v2/` dir!
        assert!(
            !dst_m.codex_home.join("memories_v2/MEMORY.md").exists(),
            "P1-20: mismatched Codex memories_v2 MUST stay parked when Codex config.toml stays on v1!"
        );
        // P0-05: Codex parked conflict MUST NOT carry legacy singular `profile =`!
        let conf_root = dst_m.home.join(".constant/brain/conflicts");
        let mut all_conflicts_text = String::new();
        if conf_root.is_dir() {
            for e in fs::read_dir(&conf_root).unwrap().flatten() {
                if e.path().is_dir() {
                    for f in fs::read_dir(e.path()).unwrap().flatten() {
                        if let Ok(t) = fs::read_to_string(f.path()) {
                            all_conflicts_text.push_str(&t);
                        }
                    }
                }
            }
        }
        assert!(
            !all_conflicts_text.contains("legacy_profile"),
            "P0-05: legacy singular Codex `profile` MUST be stripped on pack: {all_conflicts_text}"
        );
    }

    // -----------------------------------------------------------------------
    // 5. P1-38 (Empty & ambiguous `--peer` rejected on `calibrate --scan --approve`)
    //    + P1-09 (`KeepLocal` terminal disposition persisted & reported honestly)
    // -----------------------------------------------------------------------
    {
        let m_p1 = Machine::new(&root, "r5-peer-one");
        let m_p2 = Machine::new(&root, "r5-peer-two");
        let m_rec = Machine::new(&root, "r5-peer-recv");
        let r1 = m_p1.home.join("dev/ambig-repo");
        let r2 = m_p2.home.join("dev/ambig-repo");
        let rr = m_rec.home.join("dev/ambig-repo");
        create_git_repo(
            &r1,
            "git@github.com:acme/ambig-repo.git",
            "x.rs",
            "pub fn f() {}\n",
        );
        clone_repo_with_origin(&r1, &r2, "git@github.com:acme/ambig-repo.git", false);
        clone_repo_with_origin(&r1, &rr, "git@github.com:acme/ambig-repo.git", false);

        for (mp, rp, txt) in [(&m_p1, &r1, "# Peer1\n"), (&m_p2, &r2, "# Peer2\n")] {
            let pm = mp
                .claude_home
                .join("projects")
                .join(claude_slug(rp))
                .join("memory");
            fs::create_dir_all(&pm).unwrap();
            fs::write(pm.join("MEMORY.md"), txt).unwrap();
        }
        // Give both peers deterministic origin IDs sharing prefix `"shared-peer-"`!
        fs::create_dir_all(m_p1.home.join(".constant")).unwrap();
        fs::create_dir_all(m_p2.home.join(".constant")).unwrap();
        fs::write(m_p1.home.join(".constant/origin-id"), "shared-peer-alpha\n").unwrap();
        fs::write(m_p2.home.join(".constant/origin-id"), "shared-peer-beta\n").unwrap();

        let rk = xfer.join("r5-peer-recv.key");
        assert!(
            m_rec
                .run(
                    &m_rec.home,
                    &["brain", "keygen", "--out", rk.to_str().unwrap()]
                )
                .status
                .success()
        );
        let rp_pub = PathBuf::from(format!("{}.pub", rk.display()));
        for (mp, name) in [(&m_p1, "amb1.cbrain"), (&m_p2, "amb2.cbrain")] {
            let arc = xfer.join(name);
            assert!(
                mp.run(
                    &mp.home,
                    &[
                        "brain",
                        "pack",
                        "--out",
                        arc.to_str().unwrap(),
                        "--recipient-file",
                        rp_pub.to_str().unwrap(),
                        "--workspace-root",
                        mp.home.join("dev").to_str().unwrap(),
                        "--json",
                    ],
                )
                .status
                .success()
            );
            assert!(
                m_rec
                    .run(
                        &m_rec.home,
                        &[
                            "brain",
                            "unpack",
                            arc.to_str().unwrap(),
                            "--identity",
                            rk.to_str().unwrap(),
                            "--trust",
                            "--json",
                        ],
                    )
                    .status
                    .success()
            );
        }

        // Empty `--peer ""` MUST fail loudly (P1-38)!
        let cal_empty = m_rec.run(
            &m_rec.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                m_rec.home.join("dev").to_str().unwrap(),
                "--approve",
                "--peer",
                "",
                "--json",
            ],
        );
        assert!(
            !cal_empty.status.success(),
            "P1-38: empty --peer MUST be rejected"
        );
        assert!(err(&cal_empty).contains("cannot be empty"));

        // Ambiguous `--peer "shared-peer-"` matching both peers MUST fail loudly (P1-38)!
        let cal_ambig = m_rec.run(
            &m_rec.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                m_rec.home.join("dev").to_str().unwrap(),
                "--approve",
                "--peer",
                "shared-peer-",
                "--json",
            ],
        );
        assert!(
            !cal_ambig.status.success(),
            "P1-38: ambiguous --peer prefix MUST be rejected"
        );
        assert!(err(&cal_ambig).contains("ambiguous"));

        // Approve `shared-peer-alpha` cleanly -> installs `# Peer1\n`!
        let cal_ok = m_rec.run(
            &m_rec.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                m_rec.home.join("dev").to_str().unwrap(),
                "--approve",
                "--peer",
                "shared-peer-alpha",
                "--json",
            ],
        );
        assert!(
            cal_ok.status.success(),
            "peer alpha failed: {}",
            err(&cal_ok)
        );

        // P1-09: Edit local destination `# Peer1 Local Edit\n`, remove binding so `shared-peer-alpha`
        // re-parks, then re-calibrate `shared-peer-alpha` -> triggers `KeepLocal` -> MUST persist
        // explicit terminal disposition in `dispositions.json` and report `files_kept_local == 1`!
        let dst_mem = m_rec
            .claude_home
            .join("projects")
            .join(claude_slug(&rr))
            .join("memory/MEMORY.md");
        fs::write(&dst_mem, "# Peer1 Local Edit\n").unwrap();
        fs::remove_file(m_rec.home.join(".constant/bindings.json")).unwrap();
        assert!(
            m_rec
                .run(
                    &m_rec.home,
                    &[
                        "brain",
                        "unpack",
                        xfer.join("amb1.cbrain").to_str().unwrap(),
                        "--identity",
                        rk.to_str().unwrap(),
                        "--trust",
                        "--json",
                    ],
                )
                .status
                .success()
        );
        let cal_kl = m_rec.run(
            &m_rec.home,
            &[
                "brain",
                "calibrate",
                "--scan",
                m_rec.home.join("dev").to_str().unwrap(),
                "--approve",
                "--peer",
                "shared-peer-alpha",
                "--json",
            ],
        );
        assert!(
            cal_kl.status.success(),
            "KeepLocal calibrate failed: {}",
            err(&cal_kl)
        );
        let kl_j: serde_json::Value = serde_json::from_str(&out(&cal_kl)).unwrap();
        assert_eq!(
            kl_j["files_kept_local"].as_u64(),
            Some(1),
            "P1-09: calibration MUST report files_kept_local == 1: {kl_j}"
        );
        assert!(
            kl_j["kept_local_artifacts"]
                .as_array()
                .is_some_and(|a| a.len() == 1),
            "P1-09: calibration MUST report kept_local_artifacts identities: {kl_j}"
        );
        let disp_raw =
            fs::read_to_string(m_rec.home.join(".constant/brain/dispositions.json")).unwrap();
        assert!(
            disp_raw.contains("keep_local") && disp_raw.contains("MEMORY.md"),
            "P1-09: explicit terminal disposition MUST be persisted in dispositions.json: {disp_raw}"
        );
        assert_eq!(
            fs::read_to_string(&dst_mem).unwrap(),
            "# Peer1 Local Edit\n",
            "local edit must be preserved"
        );
    }

    // -----------------------------------------------------------------------
    // 6. P1-13 (`[constant: user note]` NOT stripped by `is_scaffold` & authenticated
    //    projection fingerprint catches modified middle turns!)
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r5-p113-proj-fp");
        let repo = m.home.join("dev/proj-fp");
        create_git_repo(
            &repo,
            "git@github.com:acme/proj-fp.git",
            "a.rs",
            "fn a() {}\n",
        );
        let proj = m.claude_home.join("projects").join(claude_slug(&repo));
        fs::create_dir_all(&proj).unwrap();
        let src = proj.join("p113-orig.jsonl");
        fs::write(
            &src,
            format!(
                "{}\n{}\n{}\n{}\n",
                serde_json::json!({
                    "type": "user",
                    "uuid": "p113-u1",
                    "sessionId": "p113-orig",
                    "cwd": repo.display().to_string(),
                    "timestamp": "2026-12-16T03:00:00Z",
                    "message": {"role": "user", "content": "[constant: my real user note about auth]"}
                }),
                serde_json::json!({
                    "type": "assistant",
                    "uuid": "p113-a1",
                    "sessionId": "p113-orig",
                    "cwd": repo.display().to_string(),
                    "timestamp": "2026-12-16T03:00:01Z",
                    "message": {"role": "assistant", "content": [{"type": "text", "text": "Understood your note."}]}
                }),
                serde_json::json!({
                    "type": "user",
                    "uuid": "p113-u2",
                    "sessionId": "p113-orig",
                    "cwd": repo.display().to_string(),
                    "timestamp": "2026-12-16T03:00:02Z",
                    "message": {"role": "user", "content": "Follow up turn 2"}
                }),
                serde_json::json!({
                    "type": "assistant",
                    "uuid": "p113-a2",
                    "sessionId": "p113-orig",
                    "cwd": repo.display().to_string(),
                    "timestamp": "2026-12-16T03:00:03Z",
                    "message": {"role": "assistant", "content": [{"type": "text", "text": "Reply turn 2"}]}
                }),
            ),
        )
        .unwrap();
        // Carry Claude -> Claude fresh projection (`--new`) -> persists `projection_events_sha256`!
        let c_out = m.run(
            &repo,
            &[
                "carry",
                "--session",
                src.to_str().unwrap(),
                "--to",
                "claude",
                "--new",
                "--json",
            ],
        );
        assert!(c_out.status.success(), "p113 carry failed: {}", err(&c_out));
        let c_j: serde_json::Value = serde_json::from_str(&out(&c_out)).unwrap();
        let proj_path = PathBuf::from(c_j["path"].as_str().unwrap());
        let proj_text = fs::read_to_string(&proj_path).unwrap();
        assert!(
            proj_text.contains("[constant: my real user note about auth]"),
            "P1-13: user message starting with `[constant:` MUST NOT be stripped by is_scaffold!"
        );
        // Untouched projection MUST be skipped by `record --sync`!
        let s1 = m.run(&repo, &["record", "--sync", "--json"]);
        assert!(s1.status.success());
        let s1_j: serde_json::Value = serde_json::from_str(&out(&s1)).unwrap();
        assert_eq!(
            s1_j["counts"]["skipped_projection"].as_u64(),
            Some(1),
            "P1-13: untouched projection with authenticated fingerprint MUST be skipped: {s1_j}"
        );
        // Now delete a middle turn from `proj_path` (producing a proper subsequence of parent!) ->
        // authenticated projection fingerprint MUST detect the mutation and capture it!
        let kept_lines: Vec<&str> = proj_text
            .lines()
            .filter(|l| !l.contains("Understood your note."))
            .collect();
        fs::write(&proj_path, format!("{}\n", kept_lines.join("\n"))).unwrap();
        let s2 = m.run(&repo, &["record", "--sync", "--json"]);
        assert!(s2.status.success());
        let s2_j: serde_json::Value = serde_json::from_str(&out(&s2)).unwrap();
        assert!(
            s2_j["counts"]["recorded"].as_u64().unwrap_or(0) >= 1,
            "P1-13: edited projection (even a strict parent subsequence!) MUST be captured instead of skipped: {s2_j}"
        );
    }

    // -----------------------------------------------------------------------
    // 7. P1-31 (Colliding raw conversation IDs `conv/alpha` vs `conv:alpha` under
    //    `safe_dir_component` preserve independent FTS5 handle/search ownership!)
    // -----------------------------------------------------------------------
    {
        let m = Machine::new(&root, "r5-p131-colliding-convs");
        let const_home = m.home.join(".constant");
        let safe_dir = const_home.join("snapshots/conv_alpha");
        fs::create_dir_all(&safe_dir).unwrap();
        let snap_a = safe_dir.join("ch01-claude-a.json");
        let snap_b = safe_dir.join("ch01-claude-b.json");
        let make_snap = |cid: &str, token: &str| {
            serde_json::json!({
                "ir_version": "transession/v1",
                "metadata": {
                    "session_id": cid,
                    "source_format": "claude",
                    "extra": {}
                },
                "events": [{
                    "kind": "message",
                    "role": "user",
                    "blocks": [{"kind": "text", "text": token}],
                    "metadata": {}
                }]
            })
            .to_string()
        };
        fs::write(&snap_a, make_snap("conv/alpha", "P131_UNIQUE_TOKEN_SLASH")).unwrap();
        fs::write(&snap_b, make_snap("conv:alpha", "P131_UNIQUE_TOKEN_COLON")).unwrap();
        let sha_a = constant::brain::archive::hash_regular_file_no_follow(&snap_a)
            .unwrap()
            .0;
        let sha_b = constant::brain::archive::hash_regular_file_no_follow(&snap_b)
            .unwrap()
            .0;
        let trail_lines = format!(
            "{}\n{}\n",
            serde_json::json!({
                "ts": 1700000100,
                "n": 1,
                "conversation": "conv/alpha",
                "slug": "slash",
                "from": "claude",
                "to": "record",
                "id": "conv/alpha",
                "path": "",
                "title": "slash",
                "mode": "record",
                "snapshot": snap_a.display().to_string(),
                "volume_sha256": sha_a,
                "lineage_node_id": sha_a,
                "handle": "alpha-slash-11",
                "name": "slash-conv"
            }),
            serde_json::json!({
                "ts": 1700000200,
                "n": 1,
                "conversation": "conv:alpha",
                "slug": "colon",
                "from": "claude",
                "to": "record",
                "id": "conv:alpha",
                "path": "",
                "title": "colon",
                "mode": "record",
                "snapshot": snap_b.display().to_string(),
                "volume_sha256": sha_b,
                "lineage_node_id": sha_b,
                "handle": "alpha-colon-22",
                "name": "colon-conv"
            }),
        );
        fs::write(const_home.join("trail.jsonl"), trail_lines).unwrap();
        let idx_out = m.run(&m.home, &["index", "--rebuild"]);
        assert!(
            idx_out.status.success(),
            "index rebuild failed: {}",
            err(&idx_out)
        );
        let q_slash = m.run(
            &m.home,
            &["search", "--all", "P131_UNIQUE_TOKEN_SLASH", "--json"],
        );
        let q_colon = m.run(
            &m.home,
            &["search", "--all", "P131_UNIQUE_TOKEN_COLON", "--json"],
        );
        assert!(q_slash.status.success() && q_colon.status.success());
        let qs = out(&q_slash);
        let qc = out(&q_colon);
        assert!(
            qs.contains("alpha-slash-11") && !qs.contains("alpha-colon-22"),
            "P1-31: slash conversation must map strictly to alpha-slash-11: {qs}"
        );
        assert!(
            qc.contains("alpha-colon-22") && !qc.contains("alpha-slash-11"),
            "P1-31: colon conversation must map strictly to alpha-colon-22: {qc}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
