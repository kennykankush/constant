//! Phase 3 Milestone 1 integration & adversarial tests for `constant brain sync`:
//! - Four-runtime discovery, precedence, shadowing, fallback, coverage & conflict preview
//! - Full marker round trip: sync -> pack -> unpack -> second sync (zero diff) -> remove (byte-exact)
//! - Adversarial controls: plan drift, legacy/malformed/duplicate markers, local edits inside
//!   generated blocks, secrets & machine paths, symlinked destinations, and sync-created file removal.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use constant::brain::archive::hash_regular_file_no_follow;

fn sha256_bytes(bytes: &[u8]) -> String {
    let p = std::env::temp_dir().join(format!("constant-p3-sha-{}", uuid::Uuid::new_v4()));
    fs::write(&p, bytes).unwrap();
    let sha = hash_regular_file_no_follow(&p).unwrap().0;
    let _ = fs::remove_file(&p);
    sha
}

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "constant-brain-p3-{label}-{}-{nanos}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

struct Machine {
    home: PathBuf,
    claude_home: PathBuf,
    codex_home: PathBuf,
    gemini_home: PathBuf,
    opencode_config: PathBuf,
}

impl Machine {
    fn new(root: &Path, name: &str) -> Self {
        let home = root.join(name);
        let claude_home = home.join(".claude");
        let codex_home = home.join(".codex");
        let gemini_home = home.join(".gemini");
        let opencode_config = home.join(".config").join("opencode");
        fs::create_dir_all(&home).unwrap();
        Self {
            home,
            claude_home,
            codex_home,
            gemini_home,
            opencode_config,
        }
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_constant"))
            .args(args)
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("CLAUDE_CONFIG_DIR", &self.claude_home)
            .env("CODEX_HOME", &self.codex_home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("XDG_STATE_HOME", self.home.join(".local/state"))
            .env("XDG_CACHE_HOME", self.home.join(".cache"))
            .env("CONSTANT_NO_UPDATE_CHECK", "1")
            .env("CONSTANT_SYNC_SKIP_VERSION_PROBE", "1")
            .output()
            .expect("constant binary failed to execute")
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn target_entry<'a>(report: &'a serde_json::Value, rt: &str) -> &'a serde_json::Value {
    report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["runtime"] == rt)
        .unwrap_or_else(|| panic!("missing runtime `{rt}` in report: {report}"))
}

#[test]
fn phase3_four_runtime_preview_shadowing_fallback_coverage_and_conflict() {
    let root = tmpdir("four-runtime-preview");
    let m = Machine::new(&root, "host");

    // 1. Seed all four runtimes with realistic asymmetric setups:
    //    - Claude: existing global file (lacks plain-text rule); project CLAUDE.md covers packing rule.
    //    - Codex: non-empty AGENTS.override.md shadows AGENTS.md AND exceeds 32 KiB budget!
    //    - Antigravity: local global_rules.md directly contradicts plain-text preference.
    //    - OpenCode: AGENTS.md ABSENT while ~/.claude/CLAUDE.md exists -> fallback_masked!
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "# Claude Global\n- Prefer small reversible commits.\n",
    )
    .unwrap();

    let project_dir = m.home.join("work").join("app");
    fs::create_dir_all(project_dir.join(".git")).unwrap();
    fs::write(
        project_dir.join("CLAUDE.md"),
        "# Project Rules\n- Always keep original files intact when packing.\n",
    )
    .unwrap();

    fs::create_dir_all(&m.codex_home).unwrap();
    fs::write(m.codex_home.join("AGENTS.md"), "# Default Codex\n").unwrap();
    let big_override = format!(
        "# Local Override\n{}\n",
        "Keep Codex override rules explicit. ".repeat(1100)
    );
    assert!(big_override.len() > 32 * 1024);
    fs::write(m.codex_home.join("AGENTS.override.md"), &big_override).unwrap();

    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::write(
        agy_dir.join("global_rules.md"),
        "# Local Antigravity\n- Never use plain text output.\n",
    )
    .unwrap();

    // Audit preview with NO `--source` MUST be 100% read-only (never even creating ~/.constant)!
    let audit = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--cwd",
            project_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(audit.status.success(), "audit failed: {}", err(&audit));
    assert!(
        !m.home.join(".constant").exists(),
        "dry-run audit MUST NOT create ~/.constant!"
    );
    let audit_j: serde_json::Value = serde_json::from_str(&out(&audit)).unwrap();
    assert_eq!(audit_j["action"], "audit_preview");
    assert_eq!(audit_j["dry_run"], true);
    assert_eq!(
        target_entry(&audit_j, "codex")["disposition"],
        "shadowed",
        "Codex non-empty override must surface shadowed in audit: {audit_j}"
    );
    assert!(
        target_entry(&audit_j, "codex")["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("32 KiB"))),
        "Codex >32 KiB override must trigger budget warning: {audit_j}"
    );
    assert_eq!(
        target_entry(&audit_j, "opencode")["disposition"],
        "fallback_masked",
        "OpenCode absent AGENTS.md + present CLAUDE.md must surface fallback_masked: {audit_j}"
    );
    assert_eq!(
        target_entry(&audit_j, "claude")["observation_kind"],
        "observed_file_predicted_load"
    );

    // 2. Preview sharing an explicit authored rules file (including a machine-local path line
    //    that MUST be omitted rather than leaked into any block!).
    let rules_file = root.join("shared_rules.md");
    fs::write(
        &rules_file,
        "# Shared Personal Rules\n\
         - Prefer plain text output.\n\
         - Always keep original files intact when packing.\n\
         - Load custom tool from /Users/alice/private/tool.sh\n",
    )
    .unwrap();

    let preview = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--cwd",
            project_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        preview.status.success(),
        "preview failed: {}",
        err(&preview)
    );
    assert!(
        !m.home.join(".constant").exists(),
        "dry-run sync preview MUST stay 100% read-only!"
    );
    let pj: serde_json::Value = serde_json::from_str(&out(&preview)).unwrap();
    assert_eq!(pj["action"], "sync");
    assert_eq!(
        pj["source"]["authored_rule_lines"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "machine-local path line must be omitted: {pj}"
    );
    assert_eq!(pj["source"]["rejected_lines"].as_array().unwrap().len(), 1);
    assert_eq!(target_entry(&pj, "claude")["disposition"], "would_update");
    assert_eq!(target_entry(&pj, "codex")["disposition"], "shadowed");
    assert_eq!(
        target_entry(&pj, "antigravity")["disposition"],
        "scoped_conflict"
    );
    assert!(
        !target_entry(&pj, "antigravity")["conflicts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        target_entry(&pj, "opencode")["disposition"],
        "fallback_masked"
    );

    // 3. Separate check: when Claude already covers ALL proposed rules, disposition is `already_covered`!
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "# Claude Global\n- Prefer plain text output.\n- Always keep original files intact when packing.\n",
    )
    .unwrap();
    let covered_preview = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(covered_preview.status.success());
    let cj: serde_json::Value = serde_json::from_str(&out(&covered_preview)).unwrap();
    assert_eq!(
        target_entry(&cj, "claude")["disposition"],
        "already_covered"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_sync_pack_unpack_resync_and_remove_byte_exact_roundtrip() {
    let root = tmpdir("sync-pack-unpack-remove");
    let mac = Machine::new(&root, "mac");
    let linux = Machine::new(&root, "linux");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // Generate PQ age keypair for Linux receiver.
    let linux_key = xfer.join("linux.key");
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

    // Seed Machine A with tricky edge-case line endings & managed blocks:
    // - Claude: authoritative source
    // - Codex: LF WITHOUT trailing newline
    // - Antigravity: CRLF WITHOUT trailing newline
    // - OpenCode: pre-existing file containing an unrelated `other-tool` Constant managed block
    fs::create_dir_all(&mac.claude_home).unwrap();
    fs::create_dir_all(&mac.codex_home).unwrap();
    let mac_agy_dir = mac.gemini_home.join("antigravity");
    fs::create_dir_all(&mac_agy_dir).unwrap();
    fs::create_dir_all(&mac.opencode_config).unwrap();

    let orig_claude = "# Claude Authoritative\n- Prefer plain text output.\n- Always keep original files intact.\n";
    let orig_codex = "Codex local rule without trailing newline";
    let orig_agy = "Antigravity CRLF rule 1\r\nAntigravity CRLF rule 2";
    let orig_opencode = "OpenCode authored rule\n<!-- constant:start other-tool -->\nKeep this untouched\n<!-- constant:end -->\n";

    let mac_claude_p = mac.claude_home.join("CLAUDE.md");
    let mac_codex_p = mac.codex_home.join("AGENTS.md");
    let mac_agy_p = mac_agy_dir.join("global_rules.md");
    let mac_opencode_p = mac.opencode_config.join("AGENTS.md");

    fs::write(&mac_claude_p, orig_claude).unwrap();
    fs::write(&mac_codex_p, orig_codex).unwrap();
    fs::write(&mac_agy_p, orig_agy).unwrap();
    fs::write(&mac_opencode_p, orig_opencode).unwrap();

    let sha_claude_0 = sha256_bytes(orig_claude.as_bytes());
    let sha_codex_0 = sha256_bytes(orig_codex.as_bytes());
    let sha_agy_0 = sha256_bytes(orig_agy.as_bytes());
    let sha_opencode_0 = sha256_bytes(orig_opencode.as_bytes());

    // 1. `--apply` WITHOUT `--approve-plan` MUST fail closed!
    let unapproved = mac.run(
        &mac.home,
        &["brain", "sync", "--source", "claude", "--apply", "--json"],
    );
    assert!(!unapproved.status.success());
    assert!(err(&unapproved).contains("--approve-plan"));

    // 2. Preview & apply on Machine A.
    let pre1 = mac.run(
        &mac.home,
        &["brain", "sync", "--source", "claude", "--dry-run", "--json"],
    );
    assert!(pre1.status.success(), "pre1 failed: {}", err(&pre1));
    let pre1_j: serde_json::Value = serde_json::from_str(&out(&pre1)).unwrap();
    let plan1_sha = pre1_j["plan_sha256"].as_str().unwrap().to_string();
    assert_eq!(
        target_entry(&pre1_j, "claude")["disposition"],
        "authoritative_source"
    );
    assert_eq!(
        target_entry(&pre1_j, "codex")["disposition"],
        "would_update"
    );
    assert_eq!(
        target_entry(&pre1_j, "antigravity")["disposition"],
        "would_update"
    );
    assert_eq!(
        target_entry(&pre1_j, "opencode")["disposition"],
        "would_update"
    );

    let app1 = mac.run(
        &mac.home,
        &[
            "brain",
            "sync",
            "--source",
            "claude",
            "--apply",
            "--approve-plan",
            &plan1_sha,
            "--json",
        ],
    );
    assert!(app1.status.success(), "app1 failed: {}", err(&app1));
    let app1_j: serde_json::Value = serde_json::from_str(&out(&app1)).unwrap();
    assert_eq!(app1_j["applied"], true);
    assert_eq!(app1_j["changed_targets"].as_array().unwrap().len(), 3);

    // Check CRLF preservation on Antigravity and unrelated block preservation on OpenCode.
    let agy_after = fs::read_to_string(&mac_agy_p).unwrap();
    assert!(
        !agy_after.replace("\r\n", "").contains('\n'),
        "Antigravity CRLF file must not acquire bare LF bytes!"
    );
    assert!(agy_after.contains("<!-- constant:start brain v1 -->"));
    let oc_after = fs::read_to_string(&mac_opencode_p).unwrap();
    assert!(oc_after.contains(
        "<!-- constant:start other-tool -->\nKeep this untouched\n<!-- constant:end -->\n"
    ));
    assert!(oc_after.contains("<!-- constant:start brain v1 -->"));

    // 3. Second identical run MUST produce ZERO edits (`noop_converged`)!
    let pre2 = mac.run(
        &mac.home,
        &["brain", "sync", "--source", "claude", "--dry-run", "--json"],
    );
    assert!(pre2.status.success());
    let pre2_j: serde_json::Value = serde_json::from_str(&out(&pre2)).unwrap();
    for rt in ["codex", "antigravity", "opencode"] {
        assert_eq!(
            target_entry(&pre2_j, rt)["disposition"],
            "noop_converged",
            "second sync run must be zero-diff noop_converged for {rt}: {pre2_j}"
        );
    }

    // 4. Pack on Machine A -> Unpack on Machine B:
    //    ZERO generated `brain v1` lines may leak into the archive, AND no-trailing-NL / CRLF
    //    originals MUST unpack byte-for-byte identical to pre-sync originals!
    let archive = xfer.join("phase3.cbrain");
    let pack = mac.run(
        &mac.home,
        &[
            "brain",
            "pack",
            "--out",
            archive.to_str().unwrap(),
            "--recipient-file",
            linux_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(pack.status.success(), "pack failed: {}", err(&pack));
    let pack_sha =
        serde_json::from_str::<serde_json::Value>(&out(&pack)).unwrap()["archive_sha256"]
            .as_str()
            .unwrap()
            .to_string();

    let unpack = linux.run(
        &linux.home,
        &[
            "brain",
            "unpack",
            archive.to_str().unwrap(),
            "--identity",
            linux_key.to_str().unwrap(),
            "--expected-sha256",
            &pack_sha,
            "--json",
        ],
    );
    assert!(unpack.status.success(), "unpack failed: {}", err(&unpack));

    let lin_codex = fs::read(linux.codex_home.join("AGENTS.md")).unwrap();
    let lin_agy = fs::read(
        linux
            .gemini_home
            .join("antigravity")
            .join("global_rules.md"),
    )
    .unwrap();
    let lin_oc = fs::read(linux.opencode_config.join("AGENTS.md")).unwrap();

    assert_eq!(
        sha256_bytes(&lin_codex),
        sha_codex_0,
        "Codex unpacked bytes MUST match original pre-sync bytes (zero self-ingestion, no stray newline)!"
    );
    assert_eq!(
        sha256_bytes(&lin_agy),
        sha_agy_0,
        "Antigravity unpacked CRLF bytes MUST match original pre-sync bytes!"
    );
    assert_eq!(
        String::from_utf8(lin_oc).unwrap(),
        "OpenCode authored rule\n",
        "OpenCode unpacked bytes must strip managed blocks cleanly without self-ingestion!"
    );

    // 5. Sync on Machine B -> second sync on Machine B is zero-diff!
    let lin_pre = linux.run(
        &linux.home,
        &["brain", "sync", "--source", "claude", "--dry-run", "--json"],
    );
    assert!(lin_pre.status.success());
    let lin_plan_sha =
        serde_json::from_str::<serde_json::Value>(&out(&lin_pre)).unwrap()["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
    assert!(
        linux
            .run(
                &linux.home,
                &[
                    "brain",
                    "sync",
                    "--source",
                    "claude",
                    "--apply",
                    "--approve-plan",
                    &lin_plan_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );
    let lin_pre2 = linux.run(
        &linux.home,
        &["brain", "sync", "--source", "claude", "--dry-run", "--json"],
    );
    let lin_pre2_j: serde_json::Value = serde_json::from_str(&out(&lin_pre2)).unwrap();
    for rt in ["codex", "antigravity", "opencode"] {
        assert_eq!(
            target_entry(&lin_pre2_j, rt)["disposition"],
            "noop_converged"
        );
    }

    // 6. Remove on Machine A -> EVERY file returns to its EXACT pre-sync SHA-256!
    let rem_pre = mac.run(
        &mac.home,
        &["brain", "sync", "--remove", "--dry-run", "--json"],
    );
    assert!(
        rem_pre.status.success(),
        "rem_pre failed: {}",
        err(&rem_pre)
    );
    let rem_pre_j: serde_json::Value = serde_json::from_str(&out(&rem_pre)).unwrap();
    let rem_sha = rem_pre_j["plan_sha256"].as_str().unwrap().to_string();
    assert_eq!(
        target_entry(&rem_pre_j, "claude")["disposition"],
        "noop_converged"
    );
    for rt in ["codex", "antigravity", "opencode"] {
        assert_eq!(
            target_entry(&rem_pre_j, rt)["disposition"],
            "would_remove_block"
        );
    }

    let rem_app = mac.run(
        &mac.home,
        &[
            "brain",
            "sync",
            "--remove",
            "--apply",
            "--approve-plan",
            &rem_sha,
            "--json",
        ],
    );
    assert!(
        rem_app.status.success(),
        "rem_app failed: {}",
        err(&rem_app)
    );

    assert_eq!(
        sha256_bytes(&fs::read(&mac_claude_p).unwrap()),
        sha_claude_0
    );
    assert_eq!(
        sha256_bytes(&fs::read(&mac_codex_p).unwrap()),
        sha_codex_0,
        "Codex file MUST be restored byte-exact (no trailing newline)!"
    );
    assert_eq!(
        sha256_bytes(&fs::read(&mac_agy_p).unwrap()),
        sha_agy_0,
        "Antigravity CRLF file MUST be restored byte-exact!"
    );
    assert_eq!(
        sha256_bytes(&fs::read(&mac_opencode_p).unwrap()),
        sha_opencode_0,
        "OpenCode file (including unrelated other-tool block) MUST be restored byte-exact!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn phase3_adversarial_drift_tamper_markers_secrets_symlinks_and_created_file_removal() {
    use std::os::unix::fs::symlink;

    let root = tmpdir("adversarial-controls");
    let m = Machine::new(&root, "host");

    let rules_file = root.join("rules.md");
    fs::write(&rules_file, "- Prefer plain text output.\n").unwrap();

    // (a) Plan drift between preview and --apply MUST fail closed without mutating any file!
    fs::create_dir_all(&m.codex_home).unwrap();
    let codex_p = m.codex_home.join("AGENTS.md");
    fs::write(&codex_p, "Initial Codex note\n").unwrap();
    let pre = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert!(pre.status.success());
    let stale_sha = serde_json::from_str::<serde_json::Value>(&out(&pre)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    // Mutate target between preview and apply!
    fs::write(&codex_p, "Edited concurrently after preview\n").unwrap();
    let drifted = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--apply",
            "--approve-plan",
            &stale_sha,
            "--json",
        ],
    );
    assert!(!drifted.status.success());
    assert!(
        err(&drifted).contains("plan_sha256 mismatch"),
        "expected plan_sha256 mismatch on drift, got: {}",
        err(&drifted)
    );
    assert_eq!(
        fs::read_to_string(&codex_p).unwrap(),
        "Edited concurrently after preview\n"
    );

    // (b) Legacy `<!-- constant:brain:start -->`, unclosed fences, and duplicate `brain v1`
    //     blocks MUST all be reported `blocked` and never overwritten!
    for (label, bad_body) in [
        (
            "legacy-marker",
            "Header\n<!-- constant:brain:start -->\nold\n<!-- constant:brain:end -->\n",
        ),
        (
            "unclosed-fence",
            "Header\n<!-- constant:start brain v1 -->\nunclosed\n",
        ),
        (
            "duplicate-brain-v1",
            "<!-- constant:start brain v1 -->\n- a\n<!-- constant:end -->\n<!-- constant:start brain v1 -->\n- b\n<!-- constant:end -->\n",
        ),
    ] {
        fs::write(&codex_p, bad_body).unwrap();
        let bp = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--dry-run",
                "--json",
            ],
        );
        assert!(
            bp.status.success(),
            "[{label}] preview should succeed with blocked status"
        );
        let bj: serde_json::Value = serde_json::from_str(&out(&bp)).unwrap();
        assert_eq!(
            target_entry(&bj, "codex")["disposition"],
            "blocked",
            "[{label}] MUST be blocked: {bj}"
        );
    }

    // (c) Manual local edit inside a synced `brain v1` block MUST block both re-sync AND --remove!
    fs::write(&codex_p, "Clean base\n").unwrap();
    let p_clean = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let sha_clean =
        serde_json::from_str::<serde_json::Value>(&out(&p_clean)).unwrap()["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &sha_clean,
                "--json",
            ],
        )
        .status
        .success()
    );
    // Simulate human manually editing inside the generated block.
    let tampered = fs::read_to_string(&codex_p)
        .unwrap()
        .replace("plain text", "hand-edited prose");
    fs::write(&codex_p, &tampered).unwrap();

    let resync_tampered = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let rt_j: serde_json::Value = serde_json::from_str(&out(&resync_tampered)).unwrap();
    assert_eq!(target_entry(&rt_j, "codex")["disposition"], "blocked");
    assert!(target_entry(&rt_j, "codex")["diff_preview"].is_string());

    let rem_tampered = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--remove",
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let rmt_j: serde_json::Value = serde_json::from_str(&out(&rem_tampered)).unwrap();
    assert_eq!(target_entry(&rmt_j, "codex")["disposition"], "blocked");

    // (d) Source containing a secret MUST fail closed!
    let secret_rules = root.join("secret_rules.md");
    fs::write(
        &secret_rules,
        "- Prefer plain text.\n- API key: sk-ant-api03-SecretTestToken1234567890abcdef\n",
    )
    .unwrap();
    let sec_out = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            secret_rules.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(!sec_out.status.success());
    assert!(err(&sec_out).contains("residual secret scanner"));

    // (e) Symlinked destination MUST be reported `blocked` and NEVER followed or replaced!
    let external = root.join("outside.md");
    fs::write(&external, "External untouched target\n").unwrap();
    fs::remove_file(&codex_p).unwrap();
    symlink(&external, &codex_p).unwrap();
    let sym_pre = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let sym_j: serde_json::Value = serde_json::from_str(&out(&sym_pre)).unwrap();
    assert_eq!(target_entry(&sym_j, "codex")["disposition"], "blocked");
    assert_eq!(
        fs::read_to_string(&external).unwrap(),
        "External untouched target\n"
    );

    // (f) Sync-created file removal: deletes file when untouched, preserves user additions when
    //     authored text was later added outside the owned block!
    let m2 = Machine::new(&root, "created-file-host");
    let m2_codex = m2.codex_home.join("AGENTS.md");
    assert!(!m2_codex.exists());

    let create_pre = m2.run(
        &m2.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let cp_j: serde_json::Value = serde_json::from_str(&out(&create_pre)).unwrap();
    assert_eq!(target_entry(&cp_j, "codex")["disposition"], "would_create");
    let cp_sha = cp_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m2.run(
            &m2.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &cp_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert!(m2_codex.exists());

    // Untouched sync-created file -> --remove deletes it completely!
    let del_pre = m2.run(
        &m2.home,
        &[
            "brain",
            "sync",
            "--remove",
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let dp_j: serde_json::Value = serde_json::from_str(&out(&del_pre)).unwrap();
    assert_eq!(
        target_entry(&dp_j, "codex")["disposition"],
        "would_delete_created_file"
    );
    let dp_sha = dp_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m2.run(
            &m2.home,
            &[
                "brain",
                "sync",
                "--remove",
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &dp_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert!(
        !m2_codex.exists(),
        "untouched sync-created file MUST be deleted on --remove!"
    );

    // Re-create it, then user adds their own authored line OUTSIDE the block -> --remove MUST
    // keep the file and preserve the user's authored line verbatim!
    let c2 = m2.run(
        &m2.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let c2_sha = serde_json::from_str::<serde_json::Value>(&out(&c2)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        m2.run(
            &m2.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &c2_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    let cur_body = fs::read_to_string(&m2_codex).unwrap();
    fs::write(&m2_codex, format!("My own later note\n{cur_body}")).unwrap();

    let keep_pre = m2.run(
        &m2.home,
        &[
            "brain",
            "sync",
            "--remove",
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let kp_j: serde_json::Value = serde_json::from_str(&out(&keep_pre)).unwrap();
    assert_eq!(
        target_entry(&kp_j, "codex")["disposition"],
        "would_remove_block",
        "file with user-added prose outside block MUST NOT be deleted: {kp_j}"
    );
    let kp_sha = kp_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m2.run(
            &m2.home,
            &[
                "brain",
                "sync",
                "--remove",
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &kp_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert_eq!(
        fs::read_to_string(&m2_codex).unwrap(),
        "My own later note\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_five_minute_check_rule_removal_override_flip_and_human_preview() {
    let root = tmpdir("five-minute-check");
    let m = Machine::new(&root, "host");

    fs::create_dir_all(&m.codex_home).unwrap();
    let codex_agents = m.codex_home.join("AGENTS.md");
    let codex_override = m.codex_home.join("AGENTS.override.md");
    fs::write(&codex_agents, "# Base Codex\n- Keep diffs small.\n").unwrap();

    let rules_file = root.join("shared.md");
    fs::write(
        &rules_file,
        "- Prefer plain text output.\n- Always keep original files intact.\n",
    )
    .unwrap();

    // 1. Human preview (non-JSON) renders cleanly and shows `--approve-plan`.
    let human_pre = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
        ],
    );
    assert!(
        human_pre.status.success(),
        "human preview failed: {}",
        err(&human_pre)
    );
    let human_stdout = out(&human_pre);
    assert!(human_stdout.contains("Constant Brain Sync"));
    assert!(human_stdout.contains("--approve-plan"));

    // 2. Sync two rules into Codex AGENTS.md.
    let pre1 = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let sha1 = serde_json::from_str::<serde_json::Value>(&out(&pre1)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &sha1,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert!(
        fs::read_to_string(&codex_agents)
            .unwrap()
            .contains("Always keep original files intact")
    );

    // 3. Remove ONE shared rule from source -> preview identifies changed input & removes stale rule.
    fs::write(&rules_file, "- Prefer plain text output.\n").unwrap();
    let pre2 = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let pre2_j: serde_json::Value = serde_json::from_str(&out(&pre2)).unwrap();
    assert_eq!(
        target_entry(&pre2_j, "codex")["disposition"],
        "would_update"
    );
    assert!(
        target_entry(&pre2_j, "codex")["bytes_delta"]
            .as_i64()
            .unwrap()
            < 0
    );
    let sha2 = pre2_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                rules_file.to_str().unwrap(),
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &sha2,
                "--json",
            ],
        )
        .status
        .success()
    );
    let after_shrink = fs::read_to_string(&codex_agents).unwrap();
    assert!(after_shrink.contains("Prefer plain text output"));
    assert!(!after_shrink.contains("Always keep original files intact"));

    // 4. Introduce a local Codex override -> preview flips to `shadowed` and refuses edits,
    //    while `--remove` still cleanly strips Constant's stale block from AGENTS.md without
    //    touching AGENTS.override.md!
    fs::write(&codex_override, "# Local Override\n- Override rule.\n").unwrap();
    let pre_ov = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            rules_file.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let ov_j: serde_json::Value = serde_json::from_str(&out(&pre_ov)).unwrap();
    assert_eq!(target_entry(&ov_j, "codex")["disposition"], "shadowed");

    let rem_ov = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--remove",
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    let rem_j: serde_json::Value = serde_json::from_str(&out(&rem_ov)).unwrap();
    assert_eq!(
        target_entry(&rem_j, "codex")["disposition"],
        "would_remove_block"
    );
    let rem_sha = rem_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--remove",
                "--target",
                "codex",
                "--apply",
                "--approve-plan",
                &rem_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert_eq!(
        fs::read_to_string(&codex_agents).unwrap(),
        "# Base Codex\n- Keep diffs small.\n"
    );
    assert_eq!(
        fs::read_to_string(&codex_override).unwrap(),
        "# Local Override\n- Override rule.\n"
    );

    let _ = fs::remove_dir_all(&root);
}
