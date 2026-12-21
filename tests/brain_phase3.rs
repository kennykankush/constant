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

    /// Hermetic subprocess runner: clears the host environment completely and sets ONLY isolated
    /// per-machine paths (including `CONSTANT_GEMINI_HOME` and `CONSTANT_ANTIGRAVITY_HOME`) plus
    /// a minimal system `PATH`, so inherited host overrides can never leak into integration tests.
    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_constant"))
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("CLAUDE_HOME", &self.claude_home)
            .env("CLAUDE_CONFIG_DIR", &self.claude_home)
            .env("CODEX_HOME", &self.codex_home)
            .env("CONSTANT_GEMINI_HOME", &self.gemini_home)
            .env(
                "CONSTANT_ANTIGRAVITY_HOME",
                self.gemini_home.join("antigravity-cli"),
            )
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("XDG_STATE_HOME", self.home.join(".local/state"))
            .env("XDG_CACHE_HOME", self.home.join(".cache"))
            .env("TMPDIR", std::env::temp_dir())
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
        pj["source"]["active_rule_count"].as_u64().unwrap(),
        2,
        "machine-local path line must be omitted: {pj}"
    );
    let projected_lines: Vec<&str> = pj["source"]["authored_rule_lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        projected_lines.contains(&"# Shared Personal Rules"),
        "active heading must be preserved verbatim: {pj}"
    );
    assert!(
        !projected_lines
            .iter()
            .any(|l| l.contains("/Users/alice/private/tool.sh")),
        "machine-local path line must be omitted: {pj}"
    );
    assert_eq!(pj["source"]["rejected_lines"].as_array().unwrap().len(), 1);
    assert_eq!(target_entry(&pj, "claude")["disposition"], "would_update");
    assert!(
        !target_entry(&pj, "claude")["uncertain_matches"]
            .as_array()
            .unwrap()
            .is_empty(),
        "project-scoped match should surface explicit global-coverage uncertainty: {pj}"
    );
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

#[test]
fn phase3_preserves_headings_conditions_exceptions_and_reversed_applicability() {
    let root = tmpdir("headings-exceptions-reversed");
    let home_a = Machine::new(&root, "home-a");
    let home_b = Machine::new(&root, "home-b");

    // Seed all four runtimes in both disposable homes with clean non-conflicting base files.
    let init_all_four = |m: &Machine| -> [(String, PathBuf, String); 4] {
        fs::create_dir_all(&m.claude_home).unwrap();
        fs::create_dir_all(&m.codex_home).unwrap();
        let agy_dir = m.gemini_home.join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::create_dir_all(&m.opencode_config).unwrap();

        let paths = [
            (
                "claude".to_string(),
                m.claude_home.join("CLAUDE.md"),
                "# Claude Base\n- Keep commits focused.\n".to_string(),
            ),
            (
                "codex".to_string(),
                m.codex_home.join("AGENTS.md"),
                "# Codex Base\n- Keep commits focused.\n".to_string(),
            ),
            (
                "antigravity".to_string(),
                agy_dir.join("global_rules.md"),
                "# Antigravity Base\n- Keep commits focused.\n".to_string(),
            ),
            (
                "opencode".to_string(),
                m.opencode_config.join("AGENTS.md"),
                "# OpenCode Base\n- Keep commits focused.\n".to_string(),
            ),
        ];
        for (_, p, body) in &paths {
            fs::write(p, body).unwrap();
        }
        paths
    };

    let files_a = init_all_four(&home_a);
    let files_b = init_all_four(&home_b);
    let orig_shas_a: Vec<String> = files_a
        .iter()
        .map(|(_, _, body)| sha256_bytes(body.as_bytes()))
        .collect();

    // Two opposing sets of conditional instructions with headings, nested exceptions,
    // colon-terminated conditions, and BOTH polarity & value reversals!
    let set_a_path = root.join("set_a.md");
    let set_b_path = root.join("set_b.md");
    fs::write(
        &set_a_path,
        concat!(
            "# Shared Policy\n\n",
            "## Region Alpha\n",
            "- Always respond in JSON.\n",
            "  - Exception: use plain text for CLI errors.\n",
            "- Emit XML invoices.\n\n",
            "## Region Beta\n",
            "- Never respond in JSON.\n",
            "- Emit CSV invoices.\n\n",
            "Only during local tests:\n",
            "- Skip remote telemetry.\n",
        ),
    )
    .unwrap();
    fs::write(
        &set_b_path,
        concat!(
            "# Shared Policy\n\n",
            "## Region Beta\n",
            "- Always respond in JSON.\n",
            "  - Exception: use plain text for CLI errors.\n",
            "- Emit XML invoices.\n\n",
            "## Region Alpha\n",
            "- Never respond in JSON.\n",
            "- Emit CSV invoices.\n\n",
            "Only during local tests:\n",
            "- Skip remote telemetry.\n",
        ),
    )
    .unwrap();

    // 1. Apply Set A in home_a and reversed Set B in home_b across ALL four runtimes.
    let pre_a = home_a.run(
        &home_a.home,
        &[
            "brain",
            "sync",
            "--source",
            set_a_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(pre_a.status.success(), "pre_a failed: {}", err(&pre_a));
    let pre_a_j: serde_json::Value = serde_json::from_str(&out(&pre_a)).unwrap();
    assert_eq!(
        pre_a_j["source"]["has_scoped_or_conditional_sections"],
        true
    );
    let plan_a_sha = pre_a_j["plan_sha256"].as_str().unwrap().to_string();

    let pre_b = home_b.run(
        &home_b.home,
        &[
            "brain",
            "sync",
            "--source",
            set_b_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(pre_b.status.success(), "pre_b failed: {}", err(&pre_b));
    let pre_b_j: serde_json::Value = serde_json::from_str(&out(&pre_b)).unwrap();
    let plan_b_sha = pre_b_j["plan_sha256"].as_str().unwrap().to_string();
    assert_ne!(
        plan_a_sha, plan_b_sha,
        "reversing headings MUST produce distinct plan_sha256 digests!"
    );

    assert!(
        home_a
            .run(
                &home_a.home,
                &[
                    "brain",
                    "sync",
                    "--source",
                    set_a_path.to_str().unwrap(),
                    "--apply",
                    "--approve-plan",
                    &plan_a_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );
    assert!(
        home_b
            .run(
                &home_b.home,
                &[
                    "brain",
                    "sync",
                    "--source",
                    set_b_path.to_str().unwrap(),
                    "--apply",
                    "--approve-plan",
                    &plan_b_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );

    // Every runtime MUST preserve headings, indentation, exceptions, and condition lead-ins
    // verbatim AND produce meaningfully different blocks between Set A and Set B!
    for ((rt, pa, _), (_, pb, _)) in files_a.iter().zip(files_b.iter()) {
        let content_a = fs::read_to_string(pa).unwrap();
        let content_b = fs::read_to_string(pb).unwrap();
        assert_ne!(
            content_a, content_b,
            "[{rt}] reversed heading sets MUST NEVER produce identical projections!"
        );
        for (label, content) in [("Set A", &content_a), ("Set B", &content_b)] {
            assert!(
                content.contains("## Region Alpha") && content.contains("## Region Beta"),
                "[{rt} {label}] headings must be preserved verbatim:\n{content}"
            );
            assert!(
                content.contains("  - Exception: use plain text for CLI errors."),
                "[{rt} {label}] indented exception child must be preserved verbatim:\n{content}"
            );
            assert!(
                content.contains("Only during local tests:\n- Skip remote telemetry."),
                "[{rt} {label}] colon-terminated condition must be preserved verbatim:\n{content}"
            );
        }
        // Verify ordering inside the managed block actually differs (Alpha->Always vs Beta->Always).
        let a_alpha_pos = content_a.find("## Region Alpha").unwrap();
        let a_always_pos = content_a.find("- Always respond in JSON.").unwrap();
        let a_beta_pos = content_a.find("## Region Beta").unwrap();
        assert!(
            a_alpha_pos < a_always_pos && a_always_pos < a_beta_pos,
            "[{rt}] Set A must bind Always respond in JSON under Region Alpha:\n{content_a}"
        );
        let b_beta_pos = content_b.find("## Region Beta").unwrap();
        let b_always_pos = content_b.find("- Always respond in JSON.").unwrap();
        let b_alpha_pos = content_b.find("## Region Alpha").unwrap();
        assert!(
            b_beta_pos < b_always_pos && b_always_pos < b_alpha_pos,
            "[{rt}] Set B must bind Always respond in JSON under Region Beta:\n{content_b}"
        );
    }

    // 2. Updating home_a (already synced with Set A) to reversed Set B MUST report `would_update`
    //    across all four runtimes — NEVER `noop_converged`!
    let flip_pre = home_a.run(
        &home_a.home,
        &[
            "brain",
            "sync",
            "--source",
            set_b_path.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        flip_pre.status.success(),
        "flip_pre failed: {}",
        err(&flip_pre)
    );
    let flip_j: serde_json::Value = serde_json::from_str(&out(&flip_pre)).unwrap();
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            target_entry(&flip_j, rt)["disposition"],
            "would_update",
            "[{rt}] reversing headings against an existing brain v1 block MUST report would_update (NEVER noop_converged): {flip_j}"
        );
    }
    let flip_sha = flip_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        home_a
            .run(
                &home_a.home,
                &[
                    "brain",
                    "sync",
                    "--source",
                    set_b_path.to_str().unwrap(),
                    "--apply",
                    "--approve-plan",
                    &flip_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );
    // And `--remove` still restores every file byte-for-byte to pre-sync originals!
    let rem_pre = home_a.run(
        &home_a.home,
        &["brain", "sync", "--remove", "--dry-run", "--json"],
    );
    let rem_sha = serde_json::from_str::<serde_json::Value>(&out(&rem_pre)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        home_a
            .run(
                &home_a.home,
                &[
                    "brain",
                    "sync",
                    "--remove",
                    "--apply",
                    "--approve-plan",
                    &rem_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );
    for ((rt, pa, _), orig_sha) in files_a.iter().zip(orig_shas_a.iter()) {
        assert_eq!(
            sha256_bytes(&fs::read(pa).unwrap()),
            *orig_sha,
            "[{rt}] --remove must still restore byte-exact original after heading-reversal updates"
        );
    }

    // 3. Reversed headings against LOCAL AUTHORED prose MUST produce explicit `scoped_conflict`
    //    refusal — BOTH for polarity opposites AND for pure non-polarity value swaps AND for
    //    opposing scope conditions (`## Production` vs `## Non-Production`)!
    let home_local = Machine::new(&root, "home-local-authored");
    fs::create_dir_all(&home_local.claude_home).unwrap();
    fs::create_dir_all(&home_local.codex_home).unwrap();
    let local_agy_dir = home_local.gemini_home.join("antigravity");
    fs::create_dir_all(&local_agy_dir).unwrap();

    // Claude holds pure value-swapped local authored prose (ZERO "never" words!).
    fs::write(
        home_local.claude_home.join("CLAUDE.md"),
        "# Local Notes\n\n## Region Alpha\n- Emit XML invoices.\n\n## Region Beta\n- Emit CSV invoices.\n",
    )
    .unwrap();
    let swapped_values = root.join("swapped_values.md");
    fs::write(
        &swapped_values,
        "# Shared Notes\n\n## Region Beta\n- Emit XML invoices.\n\n## Region Alpha\n- Emit CSV invoices.\n",
    )
    .unwrap();
    let swap_preview = home_local.run(
        &home_local.home,
        &[
            "brain",
            "sync",
            "--source",
            swapped_values.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(swap_preview.status.success());
    let swap_j: serde_json::Value = serde_json::from_str(&out(&swap_preview)).unwrap();
    assert_eq!(
        target_entry(&swap_j, "claude")["disposition"],
        "scoped_conflict",
        "pure non-polarity reversed headings against local authored prose MUST be refused: {swap_j}"
    );
    assert!(
        target_entry(&swap_j, "claude")["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["reason"]
                .as_str()
                .is_some_and(|r| r.contains("reversed heading/condition applicability"))),
        "conflict reason must explain reversed applicability: {swap_j}"
    );

    // Codex holds opposing scope condition (`## Production` vs `## Non-Production`).
    fs::write(
        home_local.codex_home.join("AGENTS.md"),
        "## Production\n- Enable verbose SQL tracing.\n",
    )
    .unwrap();
    let opposite_scope = root.join("opposite_scope.md");
    fs::write(
        &opposite_scope,
        "## Non-Production\n- Enable verbose SQL tracing.\n",
    )
    .unwrap();
    let opp_preview = home_local.run(
        &home_local.home,
        &[
            "brain",
            "sync",
            "--source",
            opposite_scope.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert!(opp_preview.status.success());
    let opp_j: serde_json::Value = serde_json::from_str(&out(&opp_preview)).unwrap();
    assert_eq!(
        target_entry(&opp_j, "codex")["disposition"],
        "scoped_conflict",
        "opposing scope condition (`Production` vs `Non-Production`) MUST be refused: {opp_j}"
    );

    // 4. Self-contradictory source under the SAME heading MUST fail closed!
    let bad_source = root.join("self_contradictory.md");
    fs::write(
        &bad_source,
        "## Region Alpha\n- Always respond in JSON.\n- Never respond in JSON.\n",
    )
    .unwrap();
    let bad_out = home_local.run(
        &home_local.home,
        &[
            "brain",
            "sync",
            "--source",
            bad_source.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(!bad_out.status.success());
    assert!(
        err(&bad_out).contains("self-contradictory active directives"),
        "expected self-contradictory refusal, got: {}",
        err(&bad_out)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_obsolete_historical_and_qualified_exceptions_never_establish_coverage() {
    let root = tmpdir("obsolete-and-qualified-coverage");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    // 1. Source mixing current rules with Deprecated/Historical sections, strikethrough, and
    //    `Previously ...` lines: obsolete items MUST be omitted and NEVER projected to runtimes!
    let mixed_source = root.join("mixed_source.md");
    fs::write(
        &mixed_source,
        "# Team Rules\n\n\
         ## Current Standards\n\
         - Always require TLS 1.3.\n\
         - ~~Allow TLS 1.0 fallback.~~\n\
         - Previously we required XML manifests.\n\
         - Deprecated: skip integration tests on Fridays.\n\n\
         ## Deprecated\n\
         - Use npm instead of pnpm.\n\n\
         ## Historical\n\
         - Indent Rust files with 2 spaces.\n",
    )
    .unwrap();

    let pre_mixed = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            mixed_source.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        pre_mixed.status.success(),
        "mixed_source preview failed: {}",
        err(&pre_mixed)
    );
    let mj: serde_json::Value = serde_json::from_str(&out(&pre_mixed)).unwrap();
    assert_eq!(mj["source"]["active_rule_count"].as_u64().unwrap(), 1);
    assert_eq!(
        mj["source"]["omitted_historical_lines"]
            .as_array()
            .unwrap()
            .len(),
        5,
        "all 5 obsolete/historical source items must be accounted for in omitted_historical_lines: {mj}"
    );
    let mixed_lines = mj["source"]["authored_rule_lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(mixed_lines.contains("## Current Standards"));
    assert!(mixed_lines.contains("- Always require TLS 1.3."));
    for forbidden in [
        "## Deprecated",
        "## Historical",
        "TLS 1.0",
        "XML manifests",
        "skip integration tests",
        "Use npm instead of pnpm",
        "Indent Rust files with 2 spaces",
    ] {
        assert!(
            !mixed_lines.contains(forbidden),
            "obsolete/historical content `{forbidden}` MUST NEVER leak into projected rules:\n{mixed_lines}"
        );
    }

    // All-obsolete source MUST fail closed with zero active rules!
    let all_obsolete = root.join("all_obsolete.md");
    fs::write(
        &all_obsolete,
        "## Deprecated\n- Use legacy v1 endpoint.\n\n## Historical\n- Previously we allowed plain HTTP.\n",
    )
    .unwrap();
    let obs_out = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            all_obsolete.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(!obs_out.status.success());
    assert!(
        err(&obs_out).contains("omitted as historical/obsolete"),
        "expected historical omission explanation, got: {}",
        err(&obs_out)
    );

    // 2. Conservative coverage check: historical narratives, inline qualified exceptions,
    //    scoped headings, and parent items with indented exception children MUST NEVER
    //    establish unconditional `already_covered` and MUST surface `uncertain_matches`!
    let unconditional_source = root.join("unconditional.md");
    fs::write(&unconditional_source, "- Prefer plain text output.\n").unwrap();

    for (label, local_body) in [
        (
            "historical-narrative",
            "# Local Notes\n- Previously we preferred plain text output.\n",
        ),
        (
            "historical-section",
            "## Historical\n- Prefer plain text output.\n",
        ),
        (
            "inline-qualified-exception",
            "# Local Notes\n- Only in legacy exports, prefer plain text output.\n",
        ),
        (
            "scoped-heading",
            "## Legacy Exports\n- Prefer plain text output.\n",
        ),
        (
            "parent-with-indented-exception",
            "# Local Notes\n- Prefer plain text output.\n  - Exception: use JSON for webhook payloads.\n",
        ),
    ] {
        fs::write(m.claude_home.join("CLAUDE.md"), local_body).unwrap();
        let res = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                unconditional_source.to_str().unwrap(),
                "--target",
                "claude",
                "--dry-run",
                "--json",
            ],
        );
        assert!(res.status.success(), "[{label}] failed: {}", err(&res));
        let j: serde_json::Value = serde_json::from_str(&out(&res)).unwrap();
        let claude = target_entry(&j, "claude");
        assert_eq!(
            claude["disposition"], "would_update",
            "[{label}] MUST NOT return already_covered (expected would_update with uncertainty): {j}"
        );
        assert!(
            !claude["uncertain_matches"].as_array().unwrap().is_empty(),
            "[{label}] MUST report explicit equivalence uncertainty: {j}"
        );
        // Human output must also visibly surface the uncertainty!
        let human = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                unconditional_source.to_str().unwrap(),
                "--target",
                "claude",
                "--dry-run",
            ],
        );
        assert!(human.status.success());
        assert!(
            out(&human).contains("uncertain:"),
            "[{label}] human preview must surface `uncertain:` line:\n{}",
            out(&human)
        );
    }

    // Also check past-tense verb inflection on short subject (`Always use JSON` vs `Previously we used JSON`).
    let json_source = root.join("json_rule.md");
    fs::write(&json_source, "- Always use JSON.\n").unwrap();
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "# Notes\n- Previously we used JSON.\n",
    )
    .unwrap();
    let tense_res = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            json_source.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(tense_res.status.success());
    let tj: serde_json::Value = serde_json::from_str(&out(&tense_res)).unwrap();
    assert_eq!(target_entry(&tj, "claude")["disposition"], "would_update");
    assert!(
        !target_entry(&tj, "claude")["uncertain_matches"]
            .as_array()
            .unwrap()
            .is_empty(),
        "past-tense historical statement must report uncertainty: {tj}"
    );

    // 3. Explicit local revocations and deprecations MUST NEVER return `already_covered` and
    //    MUST withhold with `scoped_conflict`!
    for (label, local_body) in [
        (
            "explicit-revocation",
            "# Local Notes\n- We no longer prefer plain text output.\n",
        ),
        (
            "deprecated-section",
            "## Deprecated\n- Prefer plain text output.\n",
        ),
        (
            "strikethrough-rule",
            "# Local Notes\n- ~~Prefer plain text output.~~\n",
        ),
    ] {
        fs::write(m.claude_home.join("CLAUDE.md"), local_body).unwrap();
        let res = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                unconditional_source.to_str().unwrap(),
                "--target",
                "claude",
                "--dry-run",
                "--json",
            ],
        );
        assert!(res.status.success(), "[{label}] failed: {}", err(&res));
        let j: serde_json::Value = serde_json::from_str(&out(&res)).unwrap();
        assert_eq!(
            target_entry(&j, "claude")["disposition"],
            "scoped_conflict",
            "[{label}] MUST refuse reinstating revoked/deprecated local rule: {j}"
        );
        assert!(
            !target_entry(&j, "claude")["conflicts"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // 4. Positive control: exact active unconditional match STILL returns `already_covered`
    //    with zero conflicts and zero uncertainty!
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "# Claude Global\n- Prefer plain text output.\n",
    )
    .unwrap();
    let exact_res = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            unconditional_source.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(exact_res.status.success());
    let ej: serde_json::Value = serde_json::from_str(&out(&exact_res)).unwrap();
    assert_eq!(
        target_entry(&ej, "claude")["disposition"],
        "already_covered"
    );
    assert!(
        target_entry(&ej, "claude")
            .get("uncertain_matches")
            .is_none()
    );
    assert!(target_entry(&ej, "claude").get("conflicts").is_none());

    let _ = fs::remove_dir_all(&root);
}

fn init_git_repo_with_origin(dir: &Path, origin_url: &str, seed_file: &str) {
    fs::create_dir_all(dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git command failed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["remote", "add", "origin", origin_url]);
    let seed_path = dir.join(seed_file);
    if let Some(parent) = seed_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&seed_path, "seed\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial commit"]);
}

fn decision_entry<'a>(
    report: &'a serde_json::Value,
    rt: &str,
    rule_id: &str,
    revision_id: &str,
) -> &'a serde_json::Value {
    let rt_obj = report["runtimes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["runtime"] == rt)
        .unwrap_or_else(|| panic!("missing runtime `{rt}` in shadow report: {report}"));
    rt_obj["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["rule_id"] == rule_id && d["revision_id"] == revision_id)
        .unwrap_or_else(|| {
            panic!("missing decision `{rule_id}@{revision_id}` for `{rt}` in report: {report}")
        })
}

#[test]
fn phase3_m2_carried_forward_same_line_correction_and_mutually_exclusive_values() {
    let root = tmpdir("m2-carried-forward");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    // Seed all 4 runtimes so sync applies cleanly across every runtime.
    fs::write(m.claude_home.join("CLAUDE.md"), "# Claude Base\n").unwrap();
    fs::write(m.codex_home.join("AGENTS.md"), "# Codex Base\n").unwrap();
    fs::write(agy_dir.join("global_rules.md"), "# Antigravity Base\n").unwrap();
    fs::write(m.opencode_config.join("AGENTS.md"), "# OpenCode Base\n").unwrap();

    // 1. Carried-forward acceptance case #1: same-line past-to-present correction MUST preserve
    //    the current instruction across all 4 runtimes while keeping the past clause omitted!
    let spelling_src = root.join("spelling_transition.md");
    fs::write(
        &spelling_src,
        "We used to use British spelling. Now use American spelling.\n",
    )
    .unwrap();

    let pre = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            spelling_src.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        pre.status.success(),
        "spelling preview failed: {}",
        err(&pre)
    );
    let pj: serde_json::Value = serde_json::from_str(&out(&pre)).unwrap();
    assert_eq!(pj["source"]["active_rule_count"].as_u64().unwrap(), 1);
    assert_eq!(
        pj["source"]["omitted_historical_lines"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let plan_sha = pj["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                spelling_src.to_str().unwrap(),
                "--apply",
                "--approve-plan",
                &plan_sha,
                "--json",
            ],
        )
        .status
        .success()
    );
    for p in [
        m.claude_home.join("CLAUDE.md"),
        m.codex_home.join("AGENTS.md"),
        agy_dir.join("global_rules.md"),
        m.opencode_config.join("AGENTS.md"),
    ] {
        let body = fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("Now use American spelling."),
            "{} MUST preserve active same-line correction:\n{body}",
            p.display()
        );
        assert!(
            !body.contains("British spelling"),
            "{} MUST NOT promote historical prefix as active:\n{body}",
            p.display()
        );
    }

    // Shadow mode on the same markdown file also surfaces ONLY the active correction.
    let shadow_sp = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            spelling_src.to_str().unwrap(),
            "--target",
            "claude",
            "--json",
        ],
    );
    assert!(
        shadow_sp.status.success(),
        "shadow spelling failed: {}",
        err(&shadow_sp)
    );
    let sp_j: serde_json::Value = serde_json::from_str(&out(&shadow_sp)).unwrap();
    let sp_dec = &sp_j["runtimes"][0]["decisions"][0];
    assert!(
        sp_dec["atomic_unit"]
            .as_str()
            .unwrap()
            .contains("Now use American spelling.")
    );
    assert!(
        !sp_dec["atomic_unit"]
            .as_str()
            .unwrap()
            .contains("British spelling")
    );

    // Non-transition historical follow-up stays completely omitted (fails closed as zero active rules).
    let no_pivot = root.join("still_historical.md");
    fs::write(
        &no_pivot,
        "We used to use British spelling. That was our old style guide.\n",
    )
    .unwrap();
    let np_out = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            no_pivot.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(!np_out.status.success());

    // 2. Carried-forward acceptance case #2: mutually exclusive values under the same scope
    //    (`## Invoices`: `Use half-even rounding.` vs `Use half-up rounding.`) MUST conflict
    //    and NEVER be accepted silently by either `brain sync` OR `brain select --shadow`!
    let conflicting_invoices = root.join("conflicting_invoices.md");
    fs::write(
        &conflicting_invoices,
        "## Invoices\n- Use half-even rounding.\n- Use half-up rounding.\n",
    )
    .unwrap();
    let sync_conf = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            conflicting_invoices.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        !sync_conf.status.success(),
        "brain sync MUST refuse same-scope mutually exclusive values!"
    );
    assert!(
        err(&sync_conf).contains("half-even") && err(&sync_conf).contains("half-up"),
        "expected value conflict explanation, got: {}",
        err(&sync_conf)
    );

    // Shadow mode on the conflicting markdown file MUST withhold BOTH candidates!
    let shadow_conf = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            conflicting_invoices.to_str().unwrap(),
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    assert!(
        shadow_conf.status.success(),
        "shadow_conf failed: {}",
        err(&shadow_conf)
    );
    let sc_j: serde_json::Value = serde_json::from_str(&out(&shadow_conf)).unwrap();
    assert_eq!(sc_j["runtimes"][0]["eligible_count"], 0);
    assert_eq!(sc_j["runtimes"][0]["silent_or_withheld_count"], 2);
    for dec in sc_j["runtimes"][0]["decisions"].as_array().unwrap() {
        assert_eq!(dec["disposition"], "withheld_conflict", "{sc_j}");
    }

    // Cross-file value conflict: local CLAUDE.md has `Use half-even rounding.` and source proposes
    // `Use half-up rounding.` under the same `## Invoices` scope -> `scoped_conflict`!
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "## Invoices\n- Use half-even rounding.\n",
    )
    .unwrap();
    let half_up_src = root.join("half_up.md");
    fs::write(&half_up_src, "## Invoices\n- Use half-up rounding.\n").unwrap();
    let cross_sync = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            half_up_src.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(cross_sync.status.success());
    let cross_j: serde_json::Value = serde_json::from_str(&out(&cross_sync)).unwrap();
    assert_eq!(
        target_entry(&cross_j, "claude")["disposition"],
        "scoped_conflict",
        "cross-file mutually exclusive value MUST be withheld as scoped_conflict: {cross_j}"
    );

    // Distinct scopes with different values (`## Invoices` vs `## Legacy Exports`) stay valid!
    let distinct_scopes = root.join("distinct_scopes.md");
    fs::write(
        &distinct_scopes,
        "## Invoices\n- Use half-even rounding.\n\n## Legacy Exports\n- Use half-up rounding.\n",
    )
    .unwrap();
    let distinct_out = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            distinct_scopes.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        distinct_out.status.success(),
        "distinct scopes with different values must remain valid: {}",
        err(&distinct_out)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m2_shadow_selective_applicability_exceptions_invariance_and_privacy() {
    use constant::brain::bindings::{BindingsStore, RepoBinding, fingerprint_repo};

    let root = tmpdir("m2-shadow-selective");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();

    // Create 3 real Git repositories:
    // - billing_repo (approved binding)
    // - other_repo   (approved binding, DIFFERENT repo_key)
    // - unbound_repo (NOT in bindings.json — must never be trusted by basename!)
    let billing_repo = m.home.join("work").join("billing");
    let other_repo = m.home.join("work").join("payments-ui");
    let unbound_repo = m.home.join("scratch").join("billing");
    init_git_repo_with_origin(
        &billing_repo,
        "https://github.com/acme/billing.git",
        "src/invoices/calc.rs",
    );
    init_git_repo_with_origin(
        &other_repo,
        "https://github.com/acme/payments-ui.git",
        "src/app.ts",
    );
    init_git_repo_with_origin(
        &unbound_repo,
        "https://github.com/acme/billing-untrusted.git",
        "src/invoices/calc.rs",
    );

    let billing_fp = fingerprint_repo(&billing_repo, &m.home, &Default::default()).unwrap();
    let other_fp = fingerprint_repo(&other_repo, &m.home, &Default::default()).unwrap();
    assert_ne!(billing_fp.repo_key, other_fp.repo_key);

    // Persist explicit local bindings for billing_repo & other_repo (NOT unbound_repo).
    let mut store = BindingsStore::default();
    store.upsert_binding(RepoBinding {
        repo_key: billing_fp.repo_key.clone(),
        checkout: billing_repo.display().to_string(),
        git_common_dir: None,
        workspace_subdir: String::new(),
        fingerprint_sha256: billing_fp.fingerprint_sha256.clone(),
        approval: "explicit".to_string(),
        claude_memory_destination: None,
        binding_revision: 1,
    });
    store.upsert_binding(RepoBinding {
        repo_key: other_fp.repo_key.clone(),
        checkout: other_repo.display().to_string(),
        git_common_dir: None,
        workspace_subdir: String::new(),
        fingerprint_sha256: other_fp.fingerprint_sha256.clone(),
        approval: "explicit".to_string(),
        claude_memory_destination: None,
        binding_revision: 1,
    });
    fs::create_dir_all(m.home.join(".constant")).unwrap();
    store
        .save_to(&m.home.join(".constant").join("bindings.json"))
        .unwrap();

    let rules_json = root.join("rules.json");
    let rules_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "invoice-rounding",
                "revision_id": "rev-b",
                "replaces_revisions": ["rev-a"],
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": {
                    "kind": "project",
                    "repo_key": billing_fp.repo_key,
                    "workspace_subdir": ""
                },
                "condition": {
                    "label": "Invoices",
                    "path_globs": ["src/invoices/"],
                    "task_terms": ["invoice", "invoices"],
                    "ambiguous_domain_terms": ["rounding"]
                },
                "exceptions": [
                    {
                        "label": "legacy exports",
                        "path_globs": ["legacy_exports/", "**/legacy*export*"],
                        "task_terms": ["legacy export", "legacy exports"]
                    }
                ],
                "evidence": [
                    {
                        "volume_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "handle": "billing-01",
                        "chapter": 2,
                        "turn_range": [17, 19],
                        "speaker_role": "user"
                    }
                ]
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &rules_json,
        serde_json::to_vec_pretty(&rules_payload).unwrap(),
    )
    .unwrap();

    // 0. Hard Milestone 2 safety guard: `--apply`, `--emit`, `--inject` MUST fail closed!
    for forbidden_flag in ["--apply", "--emit", "--inject"] {
        let bad = m.run(
            &m.home,
            &[
                "brain",
                "select",
                forbidden_flag,
                "--rules",
                rules_json.to_str().unwrap(),
            ],
        );
        assert!(
            !bad.status.success(),
            "`constant brain select {forbidden_flag}` MUST fail closed in Milestone 2!"
        );
        assert!(err(&bad).contains("disabled in Phase 3 Milestone 2"));
    }

    // 1. Positive match in bound billing repo -> `eligible_shadow`, atomic unit preserves BOTH
    //    statement AND exception, auto-apply disabled, and ShadowReceipt leaks ZERO raw secrets!
    let secret_task = "Fix invoice totals SECRET_PROMPT_SENTINEL_999";
    let pos = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude,codex",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            secret_task,
            "--json",
        ],
    );
    assert!(pos.status.success(), "pos select failed: {}", err(&pos));
    let pos_j: serde_json::Value = serde_json::from_str(&out(&pos)).unwrap();
    assert_eq!(pos_j["shadow_mode"], true);
    assert_eq!(pos_j["auto_apply_disabled"], true);
    assert_eq!(pos_j["hook_injection_disabled"], true);
    assert_eq!(pos_j["read_only"], true);
    let d_pos = decision_entry(&pos_j, "claude", "invoice-rounding", "rev-b");
    assert_eq!(d_pos["disposition"], "eligible_shadow");
    let atomic_unit = d_pos["atomic_unit"].as_str().unwrap();
    assert!(
        atomic_unit.contains("## Invoices")
            && atomic_unit.contains("Use half-even rounding.")
            && atomic_unit.contains("Exception: legacy exports"),
        "conditions, directive, and exception MUST stay inseparable:\n{atomic_unit}"
    );
    let scope_digest_baseline = d_pos["scope_digest"].as_str().unwrap().to_string();

    // Privacy check on ShadowReceipt: ZERO raw prompts, paths, or rule prose!
    let receipt_str = serde_json::to_string(&d_pos["receipt"]).unwrap();
    assert_eq!(d_pos["receipt"]["delivery_mode"], "shadow_only");
    assert_eq!(d_pos["receipt"]["emitted_to_runtime"], false);
    assert!(d_pos["receipt"]["observed_in_context"].is_null());
    assert!(d_pos["receipt"]["applied_correctly"].is_null());
    assert!(!receipt_str.contains("SECRET_PROMPT_SENTINEL_999"));
    assert!(!receipt_str.contains("half-even"));
    assert!(!receipt_str.contains(&billing_repo.display().to_string()));

    // 2. Exception match (both via task wording AND via target path, even when task ALSO says
    //    "invoice") -> `withheld_exception`!
    for (label, extra_args) in [
        (
            "exception-by-task",
            vec!["--task", "Fix invoice totals in legacy exports"],
        ),
        (
            "exception-by-path",
            vec![
                "--task",
                "Fix invoice totals",
                "--path",
                "src/legacy_exports/export.rs",
            ],
        ),
    ] {
        let mut args = vec![
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--json",
        ];
        args.extend(extra_args);
        let ex_out = m.run(&m.home, &args);
        assert!(
            ex_out.status.success(),
            "[{label}] failed: {}",
            err(&ex_out)
        );
        let ex_j: serde_json::Value = serde_json::from_str(&out(&ex_out)).unwrap();
        let dec = decision_entry(&ex_j, "claude", "invoice-rounding", "rev-b");
        assert_eq!(
            dec["disposition"], "withheld_exception",
            "[{label}] MUST withhold when exception matches: {ex_j}"
        );
        assert_eq!(dec["matched_exception"], "legacy exports");
    }

    // 3. Ambiguous topic without confirmed module/path (`"Fix rounding"`) -> `wait_for_signal`!
    let amb = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix rounding",
            "--json",
        ],
    );
    assert!(amb.status.success());
    let amb_j: serde_json::Value = serde_json::from_str(&out(&amb)).unwrap();
    assert_eq!(
        decision_entry(&amb_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "wait_for_signal",
        "ambiguous module signal MUST wait instead of guessing: {amb_j}"
    );

    // 4. Unrelated task in the same repo -> `withheld_scope_mismatch`!
    let unrelated_task = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Update README badges",
            "--json",
        ],
    );
    let ut_j: serde_json::Value = serde_json::from_str(&out(&unrelated_task)).unwrap();
    assert_eq!(
        decision_entry(&ut_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "withheld_scope_mismatch"
    );

    // 5. Unrelated bound project -> `withheld_scope_mismatch` (zero cross-project leakage)!
    let other_proj = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            other_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let op_j: serde_json::Value = serde_json::from_str(&out(&other_proj)).unwrap();
    assert_eq!(
        decision_entry(&op_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "withheld_scope_mismatch"
    );

    // 6. Unbound repo with identical basename (`billing`) -> `withheld_unverified_checkout`!
    let unbound = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            unbound_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let ub_j: serde_json::Value = serde_json::from_str(&out(&unbound)).unwrap();
    assert_eq!(
        decision_entry(&ub_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "withheld_unverified_checkout"
    );

    // 7. Invariance under irrelevant changes: editing an unrelated file + adding an unrelated
    //    local rule MUST leave disposition AND scope_digest unchanged!
    fs::write(billing_repo.join("README.md"), "# Unrelated doc tweak\n").unwrap();
    fs::write(
        billing_repo.join("CLAUDE.md"),
        "# Project Notes\n- Keep commit messages concise.\n",
    )
    .unwrap();
    let inv = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let inv_j: serde_json::Value = serde_json::from_str(&out(&inv)).unwrap();
    let d_inv = decision_entry(&inv_j, "claude", "invoice-rounding", "rev-b");
    assert_eq!(d_inv["disposition"], "eligible_shadow");
    assert_eq!(d_inv["scope_digest"], scope_digest_baseline);

    // 8. Exception-aware native coverage:
    //    (a) Local file WITHOUT the exception MUST NOT claim `already_covered` (surfaces uncertainty).
    fs::write(
        billing_repo.join("CLAUDE.md"),
        "## Invoices\n- Use half-even rounding.\n",
    )
    .unwrap();
    let partial_cov = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let pc_j: serde_json::Value = serde_json::from_str(&out(&partial_cov)).unwrap();
    let d_pc = decision_entry(&pc_j, "claude", "invoice-rounding", "rev-b");
    assert_eq!(d_pc["disposition"], "eligible_shadow");
    assert!(
        !d_pc["uncertain_matches"].as_array().unwrap().is_empty(),
        "local file missing exception MUST surface uncertainty: {pc_j}"
    );

    //    (b) Local file WITH full rule + exception -> `already_covered`!
    fs::write(
        billing_repo.join("CLAUDE.md"),
        "## Invoices\n- Use half-even rounding.\n  - Exception: legacy exports\n",
    )
    .unwrap();
    let full_cov = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let fc_j: serde_json::Value = serde_json::from_str(&out(&full_cov)).unwrap();
    assert_eq!(
        decision_entry(&fc_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "already_covered"
    );

    //    (c) Local file with conflicting value (`half-up`) -> `withheld_conflict`!
    fs::write(
        billing_repo.join("CLAUDE.md"),
        "## Invoices\n- Use half-up rounding.\n",
    )
    .unwrap();
    let local_conf = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let lc_j: serde_json::Value = serde_json::from_str(&out(&local_conf)).unwrap();
    assert_eq!(
        decision_entry(&lc_j, "claude", "invoice-rounding", "rev-b")["disposition"],
        "withheld_conflict"
    );

    // 9. Human `--why` view renders readable diagnostics cleanly.
    let why_out = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_json.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            billing_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals in legacy exports",
            "--why",
        ],
    );
    assert!(why_out.status.success());
    let why_text = out(&why_out);
    assert!(why_text.contains("shadow mode"));
    assert!(why_text.contains("withheld_exception"));
    assert!(why_text.contains("exception:    legacy exports"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m2_authority_separation_causal_withdrawal_concurrent_forks_and_purge() {
    use constant::brain::tombstone::{TombstoneScope, TombstoneV1};

    let root = tmpdir("m2-authority-lifecycle");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(m.home.join(".constant")).unwrap();

    // Seed a purge tombstone for volume `bbbb...` to test purge suppression!
    let purged_vol = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tomb = TombstoneV1::new(
        TombstoneScope::Volume,
        purged_vol.to_string(),
        Vec::new(),
        Vec::new(),
        vec![purged_vol.to_string()],
        Vec::new(),
        "test-origin".to_string(),
        1,
    );
    fs::write(
        m.home.join(".constant").join("tombstones.jsonl"),
        format!("{}\n", serde_json::to_string(&tomb).unwrap()),
    )
    .unwrap();

    // Seed a pinned native source file, then mutate it so its SHA-256 drifts!
    let pinned_file = root.join("pinned_rules.md");
    fs::write(&pinned_file, "Original pinned text\n").unwrap();
    let orig_pin_sha = sha256_bytes(b"Original pinned text\n");
    fs::write(&pinned_file, "Edited after pinning\n").unwrap();

    // 1. Combined lifecycle test:
    //    - EvidenceOnly (assistant suggestion) -> `withheld_unaccepted_evidence`
    //    - PendingAcceptance (incomplete scope) -> `withheld_pending_acceptance`
    //    - Explicit replacement + older archive reintroduction (`rev-a` has a 2099 timestamp!)
    //      -> `rev-a` is `withheld_superseded`, `rev-b` is `eligible_shadow`
    //    - Concurrent divergent revisions (`fork-b1` & `fork-b2` both replacing `fork-a`)
    //      -> `fork-a` is `withheld_superseded`, BOTH `fork-b1` & `fork-b2` are suspended!
    //    - Purged evidence -> `withheld_evidence_purged`
    //    - Drifted source pin -> `withheld_source_drifted`
    let rules_file = root.join("lifecycle_rules.json");
    let payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "assistant-guess",
                "revision_id": "ev-1",
                "authority": "evidence_only",
                "status": "active",
                "statement": "Use half-up rounding.",
                "scope": { "kind": "global" },
                "evidence": [{ "volume_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "speaker_role": "assistant" }]
            },
            {
                "rule_id": "incomplete-candidate",
                "revision_id": "pend-1",
                "authority": "pending_acceptance",
                "status": "active",
                "statement": "Always run benchmark suite.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "rounding-policy",
                "revision_id": "rev-b",
                "replaces_revisions": ["rev-a"],
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" },
                "recorded_at": "2026-01-01T00:00:00Z"
            },
            {
                "rule_id": "rounding-policy",
                "revision_id": "rev-a",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-up rounding.",
                "scope": { "kind": "global" },
                "recorded_at": "2099-01-01T00:00:00Z"
            },
            {
                "rule_id": "forked-policy",
                "revision_id": "fork-a",
                "authority": "accepted",
                "status": "active",
                "statement": "Format as YAML.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "forked-policy",
                "revision_id": "fork-b1",
                "replaces_revisions": ["fork-a"],
                "authority": "accepted",
                "status": "active",
                "statement": "Format as JSON.",
                "scope": { "kind": "global" },
                "recorded_at": "2026-12-01T00:00:00Z"
            },
            {
                "rule_id": "forked-policy",
                "revision_id": "fork-b2",
                "replaces_revisions": ["fork-a"],
                "authority": "accepted",
                "status": "active",
                "statement": "Format as TOML.",
                "scope": { "kind": "global" },
                "recorded_at": "2026-12-20T00:00:00Z"
            },
            {
                "rule_id": "purged-rule",
                "revision_id": "p-1",
                "authority": "accepted",
                "status": "active",
                "statement": "Keep logs minimal.",
                "scope": { "kind": "global" },
                "evidence": [{ "volume_sha256": purged_vol, "speaker_role": "user" }]
            },
            {
                "rule_id": "drifted-pin-rule",
                "revision_id": "d-1",
                "authority": "accepted",
                "status": "active",
                "statement": "Keep tests fast.",
                "scope": { "kind": "global" },
                "source_pin": {
                    "path": pinned_file.display().to_string(),
                    "expected_sha256": orig_pin_sha
                }
            }
        ],
        "withdrawals": []
    });
    fs::write(&rules_file, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();

    let out1 = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            rules_file.to_str().unwrap(),
            "--target",
            "claude",
            "--json",
        ],
    );
    assert!(
        out1.status.success(),
        "lifecycle select failed: {}",
        err(&out1)
    );
    let j1: serde_json::Value = serde_json::from_str(&out(&out1)).unwrap();

    assert_eq!(
        decision_entry(&j1, "claude", "assistant-guess", "ev-1")["disposition"],
        "withheld_unaccepted_evidence"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "incomplete-candidate", "pend-1")["disposition"],
        "withheld_pending_acceptance"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "rounding-policy", "rev-a")["disposition"],
        "withheld_superseded",
        "older revision MUST stay superseded even with a 2099 timestamp!"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "rounding-policy", "rev-b")["disposition"],
        "eligible_shadow"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "forked-policy", "fork-a")["disposition"],
        "withheld_superseded"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "forked-policy", "fork-b1")["disposition"],
        "withheld_concurrent_revision_conflict"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "forked-policy", "fork-b2")["disposition"],
        "withheld_concurrent_revision_conflict"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "purged-rule", "p-1")["disposition"],
        "withheld_evidence_purged"
    );
    assert_eq!(
        decision_entry(&j1, "claude", "drifted-pin-rule", "d-1")["disposition"],
        "withheld_source_drifted"
    );

    // 2. Durable withdrawal: withdraw `rounding-policy`, then keep older `rev-a` AND `rev-b`
    //    present (simulating an older archive re-arriving after withdrawal) -> BOTH stay withdrawn!
    let withdrawn_file = root.join("withdrawn_rules.json");
    let withdrawn_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "rounding-policy",
                "revision_id": "rev-a",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-up rounding.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "rounding-policy",
                "revision_id": "rev-b",
                "replaces_revisions": ["rev-a"],
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": [
            {
                "withdrawal_id": "w-2026-01",
                "rule_id": "rounding-policy",
                "withdrawn_revisions": [],
                "authority": "accepted",
                "reason": "explicitly removed by user"
            }
        ]
    });
    fs::write(
        &withdrawn_file,
        serde_json::to_vec_pretty(&withdrawn_payload).unwrap(),
    )
    .unwrap();

    let out2 = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            withdrawn_file.to_str().unwrap(),
            "--target",
            "claude",
            "--json",
        ],
    );
    assert!(out2.status.success());
    let j2: serde_json::Value = serde_json::from_str(&out(&out2)).unwrap();
    assert_eq!(j2["runtimes"][0]["eligible_count"], 0);
    assert_eq!(
        decision_entry(&j2, "claude", "rounding-policy", "rev-a")["disposition"],
        "withheld_withdrawn"
    );
    assert_eq!(
        decision_entry(&j2, "claude", "rounding-policy", "rev-b")["disposition"],
        "withheld_withdrawn"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m2_astra_four_findings_nested_repo_revision_isolation_billing_and_digests() {
    use constant::brain::bindings::{BindingsStore, RepoBinding, fingerprint_repo};

    let root = tmpdir("m2-astra-four-findings");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    // =========================================================================
    // Finding 1 (High): Nested independent Git repository inside an approved
    // checkout MUST NEVER inherit its parent repo's rules!
    // =========================================================================
    let parent_repo = m.home.join("work").join("parent-billing");
    let parent_subdir = parent_repo.join("packages").join("invoices");
    let nested_child_repo = parent_repo.join("vendor").join("independent-child");
    let nested_child_subdir = nested_child_repo.join("src").join("invoices");

    init_git_repo_with_origin(
        &parent_repo,
        "https://github.com/acme/parent-billing.git",
        "packages/invoices/calc.rs",
    );
    // Independent nested Git repo with its own `.git` and distinct origin!
    init_git_repo_with_origin(
        &nested_child_repo,
        "https://github.com/other-org/independent-child.git",
        "src/invoices/calc.rs",
    );

    let parent_fp = fingerprint_repo(&parent_repo, &m.home, &Default::default()).unwrap();
    let child_fp = fingerprint_repo(&nested_child_repo, &m.home, &Default::default()).unwrap();
    assert_ne!(parent_fp.repo_key, child_fp.repo_key);

    let mut store = BindingsStore::default();
    store.upsert_binding(RepoBinding {
        repo_key: parent_fp.repo_key.clone(),
        checkout: parent_repo.display().to_string(),
        git_common_dir: None,
        workspace_subdir: String::new(),
        fingerprint_sha256: parent_fp.fingerprint_sha256.clone(),
        approval: "explicit".to_string(),
        claude_memory_destination: None,
        binding_revision: 1,
    });
    fs::create_dir_all(m.home.join(".constant")).unwrap();
    store
        .save_to(&m.home.join(".constant").join("bindings.json"))
        .unwrap();

    let parent_rules_file = root.join("parent_rules.json");
    let parent_rules_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "parent-rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": {
                    "kind": "project",
                    "repo_key": parent_fp.repo_key,
                    "workspace_subdir": ""
                },
                "condition": {
                    "label": "Invoices",
                    "task_terms": ["invoice", "invoices"]
                }
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &parent_rules_file,
        serde_json::to_vec_pretty(&parent_rules_payload).unwrap(),
    )
    .unwrap();

    // 1a. Ordinary subdir INSIDE parent_repo (no nested `.git`) DOES match parent_repo across all 4 runtimes.
    let sub_out = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            parent_rules_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--cwd",
            parent_subdir.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    assert!(
        sub_out.status.success(),
        "sub_out failed: {}",
        err(&sub_out)
    );
    let sub_j: serde_json::Value = serde_json::from_str(&out(&sub_out)).unwrap();
    assert_eq!(sub_j["verified_repo_key"], parent_fp.repo_key);
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&sub_j, rt, "parent-rounding", "v1")["disposition"],
            "eligible_shadow"
        );
    }

    // 1b. Independent nested Git repo (and its subdirs) MUST NOT inherit parent_repo's binding or rules!
    for (label, dir) in [
        ("nested-repo-root", &nested_child_repo),
        ("nested-repo-subdir", &nested_child_subdir),
    ] {
        let nested_out = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--rules",
                parent_rules_file.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--cwd",
                dir.to_str().unwrap(),
                "--task",
                "Fix invoice totals",
                "--json",
            ],
        );
        assert!(nested_out.status.success());
        let nested_j: serde_json::Value = serde_json::from_str(&out(&nested_out)).unwrap();
        assert!(
            nested_j.get("verified_repo_key").is_none(),
            "[{label}] unbound nested Git repo MUST NOT resolve parent binding: {nested_j}"
        );
        for rt in ["claude", "codex", "antigravity", "opencode"] {
            assert_eq!(
                decision_entry(&nested_j, rt, "parent-rounding", "v1")["disposition"],
                "withheld_unverified_checkout",
                "[{label} {rt}] nested independent Git repo MUST NOT inherit parent rules: {nested_j}"
            );
        }
    }

    // 1c. Once nested_child_repo is separately bound with its OWN repo_key, parent rules return
    //     `withheld_scope_mismatch` (never inheriting parent rules)!
    store.upsert_binding(RepoBinding {
        repo_key: child_fp.repo_key.clone(),
        checkout: nested_child_repo.display().to_string(),
        git_common_dir: None,
        workspace_subdir: String::new(),
        fingerprint_sha256: child_fp.fingerprint_sha256.clone(),
        approval: "explicit".to_string(),
        claude_memory_destination: None,
        binding_revision: 1,
    });
    store
        .save_to(&m.home.join(".constant").join("bindings.json"))
        .unwrap();
    let child_bound_out = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            parent_rules_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--cwd",
            nested_child_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let cb_j: serde_json::Value = serde_json::from_str(&out(&child_bound_out)).unwrap();
    assert_eq!(cb_j["verified_repo_key"], child_fp.repo_key);
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&cb_j, rt, "parent-rounding", "v1")["disposition"],
            "withheld_scope_mismatch"
        );
    }

    // 1d. Mutate the previously bound nested child repo's origin -> MUST stay silent
    //     (`withheld_unverified_checkout`) and NEVER fall back to the valid parent repo!
    let set_origin = Command::new("git")
        .args([
            "remote",
            "set-url",
            "origin",
            "https://github.com/other-org/mutated-child.git",
        ])
        .current_dir(&nested_child_repo)
        .output()
        .unwrap();
    assert!(set_origin.status.success());
    let mutated_child_out = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            parent_rules_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--cwd",
            nested_child_repo.to_str().unwrap(),
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    assert!(mutated_child_out.status.success());
    let mc_j: serde_json::Value = serde_json::from_str(&out(&mutated_child_out)).unwrap();
    assert!(mc_j.get("verified_repo_key").is_none());
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&mc_j, rt, "parent-rounding", "v1")["disposition"],
            "withheld_unverified_checkout",
            "[{rt}] nested repo with changed origin MUST NOT fall back to parent binding: {mc_j}"
        );
    }

    // =========================================================================
    // Finding 2 (High): Revision isolation — withdrawing or superseding
    // `rounding@v1` MUST NOT affect unrelated `spelling@v1`!
    // =========================================================================
    let iso_wd_file = root.join("revision_isolation_withdraw.json");
    let iso_wd_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "spelling",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use American spelling.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": [
            {
                "withdrawal_id": "w-round-1",
                "rule_id": "rounding",
                "withdrawn_revisions": ["v1"],
                "authority": "accepted",
                "reason": "rounding retracted"
            }
        ]
    });
    fs::write(
        &iso_wd_file,
        serde_json::to_vec_pretty(&iso_wd_payload).unwrap(),
    )
    .unwrap();
    let wd_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            iso_wd_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--json",
        ],
    );
    assert!(wd_res.status.success());
    let wd_j: serde_json::Value = serde_json::from_str(&out(&wd_res)).unwrap();
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&wd_j, rt, "rounding", "v1")["disposition"],
            "withheld_withdrawn"
        );
        assert_eq!(
            decision_entry(&wd_j, rt, "spelling", "v1")["disposition"],
            "eligible_shadow",
            "[{rt}] withdrawing rounding@v1 MUST NOT withdraw unrelated spelling@v1: {wd_j}"
        );
    }

    // Repeat the v1 withdrawal with rule input order reversed ([spelling@v1, rounding@v1])!
    let iso_wd_rev_file = root.join("revision_isolation_withdraw_rev.json");
    let iso_wd_rev_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "spelling",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use American spelling.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": [
            {
                "withdrawal_id": "w-round-1",
                "rule_id": "rounding",
                "withdrawn_revisions": ["v1"],
                "authority": "accepted",
                "reason": "rounding retracted"
            }
        ]
    });
    fs::write(
        &iso_wd_rev_file,
        serde_json::to_vec_pretty(&iso_wd_rev_payload).unwrap(),
    )
    .unwrap();
    let wd_rev_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            iso_wd_rev_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--json",
        ],
    );
    assert!(wd_rev_res.status.success());
    let wd_rev_j: serde_json::Value = serde_json::from_str(&out(&wd_rev_res)).unwrap();
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&wd_rev_j, rt, "spelling", "v1")["disposition"],
            "eligible_shadow"
        );
        assert_eq!(
            decision_entry(&wd_rev_j, rt, "rounding", "v1")["disposition"],
            "withheld_withdrawn"
        );
    }

    // Duplicate `(rule_id, revision_id)` with differing definitions MUST fail closed!
    let dup_bad_file = root.join("duplicate_rev_mismatch.json");
    let dup_bad_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-up rounding.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &dup_bad_file,
        serde_json::to_vec_pretty(&dup_bad_payload).unwrap(),
    )
    .unwrap();
    let dup_bad_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            dup_bad_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!dup_bad_res.status.success());
    assert!(err(&dup_bad_res).contains("differing definitions"));

    // Also verify status-withdrawn + supersession isolation when both rules share `v1`!
    let iso_sup_file = root.join("revision_isolation_supersede.json");
    let iso_sup_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-up rounding.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "rounding",
                "revision_id": "v2",
                "replaces_revisions": ["v1"],
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" }
            },
            {
                "rule_id": "spelling",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use American spelling.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &iso_sup_file,
        serde_json::to_vec_pretty(&iso_sup_payload).unwrap(),
    )
    .unwrap();
    let sup_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            iso_sup_file.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--json",
        ],
    );
    let sup_j: serde_json::Value = serde_json::from_str(&out(&sup_res)).unwrap();
    for rt in ["claude", "codex", "antigravity", "opencode"] {
        assert_eq!(
            decision_entry(&sup_j, rt, "rounding", "v1")["disposition"],
            "withheld_superseded"
        );
        assert_eq!(
            decision_entry(&sup_j, rt, "rounding", "v2")["disposition"],
            "eligible_shadow"
        );
        assert_eq!(
            decision_entry(&sup_j, rt, "spelling", "v1")["disposition"],
            "eligible_shadow",
            "[{rt}] superseding rounding@v1 MUST NOT supersede unrelated spelling@v1: {sup_j}"
        );
    }

    // =========================================================================
    // Finding 3 (High): Conditional understanding — shared `## Billing` heading
    // MUST NOT let `"Fix billing invoices"` activate legacy-export rules!
    // Test nested headings, inline `For X, ...`, AND trailing `... for X`!
    // =========================================================================
    let billing_nested_md = root.join("billing_nested.md");
    fs::write(
        &billing_nested_md,
        concat!(
            "## Billing\n\n",
            "### Invoices\n",
            "- Use half-even rounding.\n\n",
            "### Legacy Exports\n",
            "- Keep CSV column order fixed.\n",
        ),
    )
    .unwrap();
    let billing_inline_md = root.join("billing_inline.md");
    fs::write(
        &billing_inline_md,
        concat!(
            "## Billing\n",
            "- For invoices, use half-even rounding.\n",
            "- For legacy exports, keep CSV column order fixed.\n",
        ),
    )
    .unwrap();
    let billing_trailing_md = root.join("billing_trailing.md");
    fs::write(
        &billing_trailing_md,
        concat!(
            "## Billing\n",
            "- Use half-even rounding for invoices.\n",
            "- Keep CSV column order fixed for legacy exports.\n",
        ),
    )
    .unwrap();

    for (label, md_path) in [
        ("nested-headings", &billing_nested_md),
        ("inline-leading", &billing_inline_md),
        ("inline-trailing", &billing_trailing_md),
    ] {
        // Task: "Fix billing invoices" -> ONLY invoice rule activates; legacy-export stays silent!
        let inv_res = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                md_path.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                "Fix billing invoices",
                "--json",
            ],
        );
        assert!(
            inv_res.status.success(),
            "[{label}] failed: {}",
            err(&inv_res)
        );
        let inv_j: serde_json::Value = serde_json::from_str(&out(&inv_res)).unwrap();
        for rt_obj in inv_j["runtimes"].as_array().unwrap() {
            assert_eq!(
                rt_obj["eligible_count"], 1,
                "[{label}] ONLY the invoice rule may activate for `Fix billing invoices`: {inv_j}"
            );
            let decs = rt_obj["decisions"].as_array().unwrap();
            let invoice_dec = decs
                .iter()
                .find(|d| d["atomic_unit"].as_str().unwrap().contains("half-even"))
                .unwrap();
            let export_dec = decs
                .iter()
                .find(|d| d["atomic_unit"].as_str().unwrap().contains("CSV column"))
                .unwrap();
            assert_eq!(invoice_dec["disposition"], "eligible_shadow");
            assert_eq!(
                export_dec["disposition"], "withheld_scope_mismatch",
                "[{label}] legacy-export rule MUST stay silent when fixing billing invoices: {inv_j}"
            );
        }

        // Task: "Fix billing" (parent domain only!) -> BOTH wait for signal (0 eligible)!
        let amb_res = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                md_path.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                "Fix billing",
                "--json",
            ],
        );
        let amb_j: serde_json::Value = serde_json::from_str(&out(&amb_res)).unwrap();
        for rt_obj in amb_j["runtimes"].as_array().unwrap() {
            assert_eq!(
                rt_obj["eligible_count"], 0,
                "[{label}] broad parent prompt `Fix billing` MUST NOT eagerly activate sub-scoped rules: {amb_j}"
            );
            for dec in rt_obj["decisions"].as_array().unwrap() {
                assert_eq!(dec["disposition"], "wait_for_signal");
            }
        }
    }

    // Exception with an explicit consequence (`Exception: legacy exports use half-up rounding.`)
    // MUST still suppress the invoice rule on legacy-export tasks, while unparsed free-form prose
    // exceptions fail safe to `wait_for_signal`!
    let ex_conseq_md = root.join("exception_consequence.md");
    fs::write(
        &ex_conseq_md,
        concat!(
            "## Invoices\n",
            "- Use half-even rounding.\n",
            "  - Exception: legacy exports use half-up rounding.\n",
        ),
    )
    .unwrap();
    let ex_suppress = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            ex_conseq_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix invoices in legacy exports",
            "--json",
        ],
    );
    assert!(ex_suppress.status.success());
    let exs_j: serde_json::Value = serde_json::from_str(&out(&ex_suppress)).unwrap();
    for rt_obj in exs_j["runtimes"].as_array().unwrap() {
        assert_eq!(rt_obj["eligible_count"], 0);
        assert_eq!(
            rt_obj["decisions"][0]["disposition"], "withheld_exception",
            "exception with consequence MUST withhold on legacy-export task: {exs_j}"
        );
    }

    // Inline scope unrelated to task (`Only in legacy exports, use half-up rounding.` on CSS task)
    // MUST stay silent (`withheld_scope_mismatch`)!
    let inline_only_md = root.join("inline_only_legacy.md");
    fs::write(
        &inline_only_md,
        "Only in legacy exports, use half-up rounding.\n",
    )
    .unwrap();
    let css_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            inline_only_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Change the CSS font",
            "--json",
        ],
    );
    let css_j: serde_json::Value = serde_json::from_str(&out(&css_res)).unwrap();
    for rt_obj in css_j["runtimes"].as_array().unwrap() {
        assert_eq!(rt_obj["eligible_count"], 0);
        assert_eq!(
            rt_obj["decisions"][0]["disposition"],
            "withheld_scope_mismatch"
        );
    }

    // =========================================================================
    // Finding 4 (Medium): Receipt accuracy — changing applicability conditions
    // (`ambiguous_domain_terms` / `required_task_terms`) MUST change BOTH
    // `scope_digest` and `rule_revision_sha256` whenever decisions can change!
    // =========================================================================
    let cond_before = root.join("cond_before.json");
    let cond_after = root.join("cond_after.json");
    let base_rule_json = |amb_terms: Vec<&str>| {
        serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [
                {
                    "rule_id": "invoice-rounding",
                    "revision_id": "v1",
                    "authority": "accepted",
                    "status": "active",
                    "statement": "Use half-even rounding.",
                    "scope": { "kind": "global" },
                    "condition": {
                        "label": "Invoices",
                        "task_terms": ["invoice", "invoices"],
                        "ambiguous_domain_terms": amb_terms
                    }
                }
            ],
            "withdrawals": []
        })
    };
    fs::write(
        &cond_before,
        serde_json::to_vec_pretty(&base_rule_json(vec![])).unwrap(),
    )
    .unwrap();
    fs::write(
        &cond_after,
        serde_json::to_vec_pretty(&base_rule_json(vec!["rounding"])).unwrap(),
    )
    .unwrap();

    let r_before = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            cond_before.to_str().unwrap(),
            "--target",
            "claude",
            "--task",
            "Fix rounding",
            "--json",
        ],
    );
    let r_after = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--rules",
            cond_after.to_str().unwrap(),
            "--target",
            "claude",
            "--task",
            "Fix rounding",
            "--json",
        ],
    );
    let jb: serde_json::Value = serde_json::from_str(&out(&r_before)).unwrap();
    let ja: serde_json::Value = serde_json::from_str(&out(&r_after)).unwrap();
    let db = decision_entry(&jb, "claude", "invoice-rounding", "v1");
    let da = decision_entry(&ja, "claude", "invoice-rounding", "v1");

    assert_eq!(db["disposition"], "withheld_scope_mismatch");
    assert_eq!(da["disposition"], "wait_for_signal");
    assert_ne!(
        db["receipt"]["scope_digest"], da["receipt"]["scope_digest"],
        "changing ambiguous_domain_terms MUST change receipt.scope_digest!"
    );
    assert_ne!(
        db["receipt"]["rule_revision_sha256"], da["receipt"]["rule_revision_sha256"],
        "changing ambiguous_domain_terms MUST change receipt.rule_revision_sha256!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m2_shared_leaf_ancestors_standalone_trailing_scope_and_strict_required_terms() {
    let root = tmpdir("m2-scope-polish");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    // =========================================================================
    // 1. Identical leaf sections under distinct ancestors (`Retail > Invoices`
    //    vs `Wholesale > Invoices`), tested in BOTH forward and reversed order,
    //    plus a deeper shared-parent variant (`Billing > Retail > Invoices` vs
    //    `Billing > Wholesale > Invoices`).
    // =========================================================================
    let retail_block = "## Retail\n### Invoices\n- Use half-even rounding.\n";
    let wholesale_block = "## Wholesale\n### Invoices\n- Use half-up rounding.\n";
    let forward_md = root.join("shared_leaf_forward.md");
    let reverse_md = root.join("shared_leaf_reverse.md");
    fs::write(&forward_md, format!("{retail_block}{wholesale_block}")).unwrap();
    fs::write(&reverse_md, format!("{wholesale_block}{retail_block}")).unwrap();

    // Forward order: Retail first, Wholesale second.
    for (task, expect_retail, expect_wholesale) in [
        (
            "Fix retail invoices",
            "eligible_shadow",
            "withheld_scope_mismatch",
        ),
        (
            "Fix wholesale invoices",
            "withheld_scope_mismatch",
            "eligible_shadow",
        ),
        ("Fix invoices", "wait_for_signal", "wait_for_signal"),
        (
            "Edit page styles",
            "withheld_scope_mismatch",
            "withheld_scope_mismatch",
        ),
    ] {
        let res = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                forward_md.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                task,
                "--json",
            ],
        );
        assert!(res.status.success(), "[{task}] failed: {}", err(&res));
        let j: serde_json::Value = serde_json::from_str(&out(&res)).unwrap();
        for rt_obj in j["runtimes"].as_array().unwrap() {
            let decs = rt_obj["decisions"].as_array().unwrap();
            assert_eq!(decs.len(), 2, "[{task}] expected 2 decisions: {j}");
            assert_eq!(
                decs[0]["disposition"], expect_retail,
                "[{task}] retail disposition mismatch: {j}"
            );
            assert_eq!(
                decs[1]["disposition"], expect_wholesale,
                "[{task}] wholesale disposition mismatch: {j}"
            );
        }
    }

    // Reversed order: Wholesale first, Retail second -> "Fix retail invoices" MUST select only Retail!
    let rev_res = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            reverse_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    assert!(rev_res.status.success(), "rev failed: {}", err(&rev_res));
    let rev_j: serde_json::Value = serde_json::from_str(&out(&rev_res)).unwrap();
    for rt_obj in rev_j["runtimes"].as_array().unwrap() {
        let decs = rt_obj["decisions"].as_array().unwrap();
        assert_eq!(decs[0]["disposition"], "withheld_scope_mismatch");
        assert_eq!(decs[1]["disposition"], "eligible_shadow");
    }

    // Deeper shared ancestor (`## Billing > ### Retail > #### Invoices` vs
    // `## Billing > ### Wholesale > #### Invoices`): "Fix retail invoices" selects Retail without
    // forcing the user to repeat "billing", while "Fix billing invoices" waits!
    let deep_md = root.join("shared_leaf_deep.md");
    fs::write(
        &deep_md,
        concat!(
            "## Billing\n",
            "### Retail\n",
            "#### Invoices\n",
            "- Use half-even rounding.\n",
            "### Wholesale\n",
            "#### Invoices\n",
            "- Use half-up rounding.\n",
        ),
    )
    .unwrap();
    let deep_retail = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            deep_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    assert!(deep_retail.status.success());
    let dr_j: serde_json::Value = serde_json::from_str(&out(&deep_retail)).unwrap();
    for rt_obj in dr_j["runtimes"].as_array().unwrap() {
        let decs = rt_obj["decisions"].as_array().unwrap();
        assert_eq!(decs[0]["disposition"], "eligible_shadow");
        assert_eq!(decs[1]["disposition"], "withheld_scope_mismatch");
    }
    let deep_amb = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            deep_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix billing invoices",
            "--json",
        ],
    );
    assert!(deep_amb.status.success());
    let da_j: serde_json::Value = serde_json::from_str(&out(&deep_amb)).unwrap();
    for rt_obj in da_j["runtimes"].as_array().unwrap() {
        assert_eq!(rt_obj["eligible_count"], 0);
        for dec in rt_obj["decisions"].as_array().unwrap() {
            assert_eq!(dec["disposition"], "wait_for_signal");
        }
    }

    // =========================================================================
    // 2. Standalone trailing scope (`- Use half-even rounding for invoices.`)
    //    WITHOUT a heading MUST NOT broaden into a global rule!
    // =========================================================================
    let standalone_md = root.join("standalone_trailing.md");
    fs::write(&standalone_md, "- Use half-even rounding for invoices.\n").unwrap();
    let headed_md = root.join("headed_trailing.md");
    fs::write(
        &headed_md,
        "## Billing\n- Use half-even rounding for invoices.\n",
    )
    .unwrap();

    for (label, md_path, task, expected) in [
        (
            "standalone-unrelated",
            &standalone_md,
            "Edit page styles",
            "withheld_scope_mismatch",
        ),
        (
            "headed-unrelated",
            &headed_md,
            "Edit page styles",
            "withheld_scope_mismatch",
        ),
        (
            "standalone-matching",
            &standalone_md,
            "Fix invoices",
            "eligible_shadow",
        ),
    ] {
        let res = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                md_path.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                task,
                "--json",
            ],
        );
        assert!(res.status.success(), "[{label}] failed: {}", err(&res));
        let j: serde_json::Value = serde_json::from_str(&out(&res)).unwrap();
        for rt_obj in j["runtimes"].as_array().unwrap() {
            assert_eq!(
                rt_obj["decisions"][0]["disposition"], expected,
                "[{label}] unexpected disposition: {j}"
            );
        }
    }

    // =========================================================================
    // 3. Strict `required_task_terms` contract: ALL required terms MUST match,
    //    even when a configured `path_glob` matches `--path`!
    // =========================================================================
    let req_rules = root.join("strict_required_terms.json");
    let req_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "retail",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" },
                "condition": {
                    "label": "Invoices",
                    "required_task_terms": ["retail", "invoice"],
                    "path_globs": ["billing/**"]
                }
            }
        ],
        "withdrawals": []
    });
    fs::write(&req_rules, serde_json::to_vec_pretty(&req_payload).unwrap()).unwrap();

    for (label, task, path_opt, expected) in [
        (
            "both-required",
            "Fix retail invoice",
            None,
            "eligible_shadow",
        ),
        (
            "missing-required",
            "Fix wholesale invoice",
            None,
            "withheld_scope_mismatch",
        ),
        (
            "missing-required-with-matching-path",
            "Fix wholesale invoice",
            Some("billing/invoice.rs"),
            "withheld_scope_mismatch",
        ),
    ] {
        let mut args = vec![
            "brain",
            "select",
            "--shadow",
            "--rules",
            req_rules.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            task,
            "--json",
        ];
        if let Some(p) = path_opt {
            args.extend(["--path", p]);
        }
        let res = m.run(&m.home, &args);
        assert!(res.status.success(), "[{label}] failed: {}", err(&res));
        let j: serde_json::Value = serde_json::from_str(&out(&res)).unwrap();
        for rt_obj in j["runtimes"].as_array().unwrap() {
            assert_eq!(
                rt_obj["decisions"][0]["disposition"], expected,
                "[{label}] strict required_task_terms contract mismatch: {j}"
            );
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3a_overlapping_scope_conflicts_across_sync_and_select_both_orders_native_covered_and_exceptions()
 {
    let root = tmpdir("m3a-overlapping-scopes");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    // 1. Shared-leaf containment (`## Invoices` vs `## Retail > ### Invoices`) in BOTH orders:
    //    - `brain select --shadow` MUST withhold BOTH as `withheld_conflict` / `overlapping_scope_conflict`
    //      across all 4 runtimes!
    //    - `brain sync` MUST refuse the self-contradictory source showing BOTH scopes and touch zero files!
    let broad = "## Invoices\n- Use half-up rounding.\n";
    let narrow = "## Retail\n### Invoices\n- Use half-even rounding.\n";
    let fwd_md = root.join("broad_then_narrow.md");
    let rev_md = root.join("narrow_then_broad.md");
    fs::write(&fwd_md, format!("{broad}{narrow}")).unwrap();
    fs::write(&rev_md, format!("{narrow}{broad}")).unwrap();

    let orig_codex = "# Existing Codex\n- Keep commits small.\n";
    let codex_p = m.codex_home.join("AGENTS.md");
    fs::write(&codex_p, orig_codex).unwrap();

    for (label, md_path) in [
        ("broad-then-narrow", &fwd_md),
        ("narrow-then-broad", &rev_md),
    ] {
        let sel = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                md_path.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                "Fix retail invoices",
                "--json",
            ],
        );
        assert!(
            sel.status.success(),
            "[{label}] select failed: {}",
            err(&sel)
        );
        let j: serde_json::Value = serde_json::from_str(&out(&sel)).unwrap();
        for rt_obj in j["runtimes"].as_array().unwrap() {
            assert_eq!(rt_obj["eligible_count"], 0, "[{label}] {j}");
            for dec in rt_obj["decisions"].as_array().unwrap() {
                assert_eq!(dec["disposition"], "withheld_conflict", "[{label}] {j}");
                assert_eq!(
                    dec["reason_code"], "overlapping_scope_conflict",
                    "[{label}] {j}"
                );
            }
        }

        let sync_refuse = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                md_path.to_str().unwrap(),
                "--target",
                "codex",
                "--dry-run",
                "--json",
            ],
        );
        assert!(
            !sync_refuse.status.success(),
            "[{label}] brain sync MUST refuse overlapping conflicting source!"
        );
        let e = err(&sync_refuse);
        assert!(
            e.contains("## Invoices") && e.contains("## Retail"),
            "[{label}] refusal must show both scopes, got: {e}"
        );
        assert_eq!(fs::read_to_string(&codex_p).unwrap(), orig_codex);
    }

    // 2. Ancestor containment (`## Billing` vs `## Billing > ### Invoices`) in BOTH orders!
    let anc_fwd = root.join("ancestor_fwd.md");
    let anc_rev = root.join("ancestor_rev.md");
    let bill_broad = "## Billing\n- Use half-up rounding.\n";
    let bill_narrow = "## Billing\n### Invoices\n- Use half-even rounding.\n";
    fs::write(&anc_fwd, format!("{bill_broad}{bill_narrow}")).unwrap();
    fs::write(&anc_rev, format!("{bill_narrow}{bill_broad}")).unwrap();
    for (label, md_path) in [("ancestor-fwd", &anc_fwd), ("ancestor-rev", &anc_rev)] {
        let sel = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--source-md",
                md_path.to_str().unwrap(),
                "--target",
                "claude,codex,antigravity,opencode",
                "--task",
                "Fix billing invoices",
                "--json",
            ],
        );
        assert!(sel.status.success());
        let j: serde_json::Value = serde_json::from_str(&out(&sel)).unwrap();
        for rt_obj in j["runtimes"].as_array().unwrap() {
            assert_eq!(rt_obj["eligible_count"], 0, "[{label}] {j}");
            for dec in rt_obj["decisions"].as_array().unwrap() {
                assert_eq!(dec["disposition"], "withheld_conflict", "[{label}] {j}");
                assert_eq!(
                    dec["reason_code"], "overlapping_scope_conflict",
                    "[{label}] {j}"
                );
            }
        }
    }

    // 3. Equal compatible actions (`half-up` in BOTH `## Invoices` and `## Retail > ### Invoices`)
    //    can coexist cleanly!
    let compat_md = root.join("compat_overlap.md");
    fs::write(
        &compat_md,
        "## Invoices\n- Use half-up rounding.\n## Retail\n### Invoices\n- Use half-up rounding.\n",
    )
    .unwrap();
    let compat_sel = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            compat_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    assert!(compat_sel.status.success());
    let cj: serde_json::Value = serde_json::from_str(&out(&compat_sel)).unwrap();
    for rt_obj in cj["runtimes"].as_array().unwrap() {
        assert_eq!(
            rt_obj["eligible_count"], 2,
            "compatible actions must coexist: {cj}"
        );
    }

    // 4. Explicit exception excluding the intersection (`Exception: retail.`) resolves the overlap
    //    in BOTH `sync` AND `select`!
    let exempt_md = root.join("explicit_exception_overlap.md");
    fs::write(
        &exempt_md,
        concat!(
            "## Invoices\n",
            "- Use half-up rounding.\n",
            "  - Exception: retail.\n",
            "## Retail\n",
            "### Invoices\n",
            "- Use half-even rounding.\n",
        ),
    )
    .unwrap();
    let ex_sync = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            exempt_md.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        ex_sync.status.success(),
        "explicit exception excluding intersection must be allowed by sync: {}",
        err(&ex_sync)
    );
    let ex_sel = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            exempt_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    assert!(ex_sel.status.success());
    let exj: serde_json::Value = serde_json::from_str(&out(&ex_sel)).unwrap();
    for rt_obj in exj["runtimes"].as_array().unwrap() {
        let decs = rt_obj["decisions"].as_array().unwrap();
        assert_eq!(decs[0]["disposition"], "withheld_exception");
        assert_eq!(decs[1]["disposition"], "eligible_shadow");
    }

    // 5. Native-covered side BEFORE `already_covered`:
    //    (a) Native Claude file has `## Invoices / half-up`; source proposes `## Retail > ### Invoices / half-even`
    //        -> `sync` MUST return `scoped_conflict` and leave native bytes unchanged;
    //        -> `select` MUST return `withheld_conflict`!
    let claude_p = m.claude_home.join("CLAUDE.md");
    fs::write(&claude_p, broad).unwrap();
    let narrow_only = root.join("narrow_only.md");
    fs::write(&narrow_only, narrow).unwrap();

    let sync_native_conf = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            narrow_only.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(sync_native_conf.status.success());
    let snc_j: serde_json::Value = serde_json::from_str(&out(&sync_native_conf)).unwrap();
    assert_eq!(
        target_entry(&snc_j, "claude")["disposition"],
        "scoped_conflict",
        "proposed narrower rule opposing native broader rule MUST be scoped_conflict: {snc_j}"
    );
    assert_eq!(fs::read_to_string(&claude_p).unwrap(), broad);

    let sel_native_conf = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            narrow_only.to_str().unwrap(),
            "--target",
            "claude",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    let sel_nc_j: serde_json::Value = serde_json::from_str(&out(&sel_native_conf)).unwrap();
    assert_eq!(sel_nc_j["runtimes"][0]["eligible_count"], 0);
    assert_eq!(
        sel_nc_j["runtimes"][0]["decisions"][0]["disposition"],
        "withheld_conflict"
    );

    //    (b) Native Claude file has BOTH `## Invoices / half-up` AND `## Retail > ### Invoices / half-even`;
    //        proposing `## Invoices / half-up` MUST NOT return `already_covered` (conflict runs BEFORE coverage)!
    let broad_only = root.join("broad_only.md");
    fs::write(&broad_only, broad).unwrap();
    fs::write(&claude_p, format!("{broad}{narrow}")).unwrap();
    let sync_both_native = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            broad_only.to_str().unwrap(),
            "--target",
            "claude",
            "--dry-run",
            "--json",
        ],
    );
    assert!(sync_both_native.status.success());
    let sbn_j: serde_json::Value = serde_json::from_str(&out(&sync_both_native)).unwrap();
    assert_eq!(
        target_entry(&sbn_j, "claude")["disposition"],
        "scoped_conflict",
        "already_covered MUST NOT hide overlapping local contradiction in sync: {sbn_j}"
    );
    let sel_both_native = m.run(
        &m.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            broad_only.to_str().unwrap(),
            "--target",
            "claude",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    let sel_bn_j: serde_json::Value = serde_json::from_str(&out(&sel_both_native)).unwrap();
    assert_eq!(
        sel_bn_j["runtimes"][0]["decisions"][0]["disposition"], "withheld_conflict",
        "already_covered MUST NOT hide overlapping local contradiction in select: {sel_bn_j}"
    );

    // 6. Disjoint siblings (`Retail > Invoices` vs `Wholesale > Invoices`) remain cleanly allowed in sync!
    let disjoint_md = root.join("disjoint_siblings.md");
    fs::write(
        &disjoint_md,
        "## Retail\n### Invoices\n- Use half-even rounding.\n## Wholesale\n### Invoices\n- Use half-up rounding.\n",
    )
    .unwrap();
    let disjoint_sync = m.run(
        &m.home,
        &[
            "brain",
            "sync",
            "--source",
            disjoint_md.to_str().unwrap(),
            "--target",
            "codex",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        disjoint_sync.status.success(),
        "disjoint siblings must remain valid in sync: {}",
        err(&disjoint_sync)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3b_causal_rules_store_encrypted_bundles_pairing_quarantine_and_monotonic_withdrawals() {
    let root = tmpdir("m3b-causal-rules-bundles");
    let sender = Machine::new(&root, "sender");
    let receiver = Machine::new(&root, "receiver");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    // Generate PQ age keypair for receiver.
    let recv_key = xfer.join("recv.key");
    assert!(
        receiver
            .run(
                &receiver.home,
                &[
                    "brain",
                    "keygen",
                    "--out",
                    recv_key.to_str().unwrap(),
                    "--json"
                ],
            )
            .status
            .success()
    );
    let recv_pub = PathBuf::from(format!("{}.pub", recv_key.display()));

    // Create a local pinned source file on sender (its absolute path MUST be stripped on export!).
    let sender_pin_file = sender.home.join("my_invoices_policy.md");
    fs::write(&sender_pin_file, "## Invoices\n- Use half-even rounding.\n").unwrap();
    let sender_pin_sha = sha256_bytes(b"## Invoices\n- Use half-even rounding.\n");

    let sender_rules_src = root.join("sender_rules.json");
    let sender_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "invoice-rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" },
                "condition": {
                    "label": "Invoices",
                    "task_terms": ["invoice", "invoices"]
                },
                "source_pin": {
                    "path": sender_pin_file.display().to_string(),
                    "expected_sha256": sender_pin_sha
                }
            },
            {
                "rule_id": "orphan-rule",
                "revision_id": "v2",
                "replaces_revisions": ["v0-missing"],
                "authority": "accepted",
                "status": "active",
                "statement": "Always sort keys alphabetically.",
                "scope": { "kind": "global" }
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &sender_rules_src,
        serde_json::to_vec_pretty(&sender_payload).unwrap(),
    )
    .unwrap();

    // Companion archive digest to bind pairing!
    let paired_archive_sha = "1111111111111111111111111111111111111111111111111111111111111111";
    let bundle_1 = xfer.join("rules-v1.crules");

    // 1. Export encrypted `.crules` bundle strictly read-only on sender.
    let exp1 = sender.run(
        &sender.home,
        &[
            "brain",
            "rules",
            "export",
            "--rules",
            sender_rules_src.to_str().unwrap(),
            "--out",
            bundle_1.to_str().unwrap(),
            "--pair-archive",
            paired_archive_sha,
            "--recipient-file",
            recv_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(exp1.status.success(), "export failed: {}", err(&exp1));
    assert!(
        !sender.home.join(".constant").exists(),
        "rules export MUST be 100% read-only on source!"
    );
    let exp1_j: serde_json::Value = serde_json::from_str(&out(&exp1)).unwrap();
    assert_eq!(exp1_j["self_contained_brain_archive"], false);
    assert_eq!(exp1_j["stripped_source_pins"], 1);
    let bundle_1_sha = exp1_j["bundle_sha256"].as_str().unwrap().to_string();

    // Verify secrets and raw local paths are refused on export!
    let secret_src = root.join("secret_rules.json");
    fs::write(
        &secret_src,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [{
                "rule_id": "bad-secret",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use token sk-ant-api03-SecretExportToken1234567890abcdef",
                "scope": { "kind": "global" }
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_exp = sender.run(
        &sender.home,
        &[
            "brain",
            "rules",
            "export",
            "--rules",
            secret_src.to_str().unwrap(),
            "--out",
            xfer.join("bad.crules").to_str().unwrap(),
            "--recipient-file",
            recv_pub.to_str().unwrap(),
        ],
    );
    assert!(!bad_exp.status.success());
    assert!(err(&bad_exp).contains("residual secret"));

    // 2. On receiver, declare expected archive + bundle pairing -> delivery MUST be suspended until verified!
    let pair_cmd = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "pair",
            "--expected-archive-sha256",
            paired_archive_sha,
            "--expected-bundle-sha256",
            &bundle_1_sha,
            "--json",
        ],
    );
    assert!(pair_cmd.status.success(), "pair failed: {}", err(&pair_cmd));

    // Seed a pre-existing local rule to verify pairing suspension suspends delivery!
    let wrong_archive_sha = "2222222222222222222222222222222222222222222222222222222222222222";
    let bad_pair_import = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_1.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--expected-archive-sha256",
            wrong_archive_sha,
            "--dry-run",
            "--json",
        ],
    );
    assert!(!bad_pair_import.status.success());
    assert!(err(&bad_pair_import).contains("archive pairing mismatch"));

    let st_susp = receiver.run(&receiver.home, &["brain", "rules", "status", "--json"]);
    let st_susp_j: serde_json::Value = serde_json::from_str(&out(&st_susp)).unwrap();
    assert_eq!(st_susp_j["delivery_suspended"], true);

    // 3. Dry-run preview of matching bundle -> zero mutations; apply without sender trust refused!
    let pre = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_1.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--expected-sha256",
            &bundle_1_sha,
            "--expected-archive-sha256",
            paired_archive_sha,
            "--dry-run",
            "--json",
        ],
    );
    assert!(pre.status.success(), "preview failed: {}", err(&pre));
    let pre_j: serde_json::Value = serde_json::from_str(&out(&pre)).unwrap();
    assert_eq!(pre_j["pairing_verified"], true);
    assert_eq!(
        pre_j["added_pending_rules"],
        serde_json::json!(["invoice-rounding@v1"])
    );
    assert_eq!(
        pre_j["quarantined_missing_ancestry"],
        serde_json::json!(["orphan-rule@v2"])
    );
    assert_eq!(
        pre_j["requires_local_rebind"],
        serde_json::json!(["invoice-rounding@v1"])
    );
    let plan_sha = pre_j["plan_sha256"].as_str().unwrap().to_string();

    // Apply without `--trust` or `--expected-sha256` MUST fail closed!
    let untrusted = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_1.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--apply",
            "--approve-plan",
            &plan_sha,
        ],
    );
    assert!(!untrusted.status.success());
    assert!(err(&untrusted).contains("sender trust"));

    // Apply with verified sender digest + approved plan!
    let app = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_1.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--expected-sha256",
            &bundle_1_sha,
            "--expected-archive-sha256",
            paired_archive_sha,
            "--apply",
            "--approve-plan",
            &plan_sha,
            "--json",
        ],
    );
    assert!(app.status.success(), "apply failed: {}", err(&app));
    let app_j: serde_json::Value = serde_json::from_str(&out(&app)).unwrap();
    assert_eq!(app_j["applied"], true);

    // 4. Newly imported rule MUST remain `pending_acceptance` in `select --shadow`, NEVER auto-approved!
    let sel_pending = receiver.run(
        &receiver.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    assert!(sel_pending.status.success());
    let sp_j: serde_json::Value = serde_json::from_str(&out(&sel_pending)).unwrap();
    assert_eq!(sp_j["runtimes"][0]["eligible_count"], 0);
    assert_eq!(
        decision_entry(&sp_j, "claude", "invoice-rounding", "v1")["disposition"],
        "withheld_pending_acceptance"
    );

    // Approving without rebinding stripped pin MUST fail closed!
    let bad_approve = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "approve",
            "--rule",
            "invoice-rounding",
            "--revision",
            "v1",
        ],
    );
    assert!(!bad_approve.status.success());
    assert!(err(&bad_approve).contains("rebind"));

    // Approving quarantined orphan MUST fail closed!
    let bad_q = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "approve",
            "--rule",
            "orphan-rule",
            "--revision",
            "v2",
            "--clear-pin",
        ],
    );
    assert!(!bad_q.status.success());
    assert!(err(&bad_q).contains("quarantined"));

    // Rebind to receiver's own local file and approve -> NOW eligible!
    let recv_local_pin = receiver.home.join("local_invoices.md");
    fs::write(&recv_local_pin, "## Invoices\n- Local policy.\n").unwrap();
    let ok_approve = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "approve",
            "--rule",
            "invoice-rounding",
            "--revision",
            "v1",
            "--rebind-pin",
            recv_local_pin.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        ok_approve.status.success(),
        "approve failed: {}",
        err(&ok_approve)
    );

    let sel_active = receiver.run(
        &receiver.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let sa_j: serde_json::Value = serde_json::from_str(&out(&sel_active)).unwrap();
    assert_eq!(
        decision_entry(&sa_j, "claude", "invoice-rounding", "v1")["disposition"],
        "eligible_shadow"
    );

    // 5. Sender issues a trusted withdrawal in bundle_2 -> receiver imports -> takes IMMEDIATE
    //    effect on already-approved `invoice-rounding@v1`; replaying older `bundle_1` MUST NOT
    //    resurrect it!
    let wd_src = root.join("sender_withdraw.json");
    fs::write(
        &wd_src,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [],
            "withdrawals": [{
                "withdrawal_id": "wd-sender-1",
                "rule_id": "invoice-rounding",
                "withdrawn_revisions": ["v1"],
                "authority": "accepted",
                "reason": "retired on sender"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let bundle_2 = xfer.join("rules-wd.crules");
    let exp2 = sender.run(
        &sender.home,
        &[
            "brain",
            "rules",
            "export",
            "--rules",
            wd_src.to_str().unwrap(),
            "--out",
            bundle_2.to_str().unwrap(),
            "--pair-archive",
            paired_archive_sha,
            "--recipient-file",
            recv_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(exp2.status.success());
    let b2_sha = serde_json::from_str::<serde_json::Value>(&out(&exp2)).unwrap()["bundle_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    // Clear expected_bundle_sha lock to allow importing bundle_2 while keeping archive pairing!
    assert!(
        receiver
            .run(
                &receiver.home,
                &[
                    "brain",
                    "rules",
                    "pair",
                    "--expected-archive-sha256",
                    paired_archive_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );
    let pre2 = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_2.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--expected-sha256",
            &b2_sha,
            "--dry-run",
            "--json",
        ],
    );
    let p2_j: serde_json::Value = serde_json::from_str(&out(&pre2)).unwrap();
    assert_eq!(
        p2_j["newly_withdrawn_local_rules"],
        serde_json::json!(["invoice-rounding@v1"])
    );
    let plan2_sha = p2_j["plan_sha256"].as_str().unwrap().to_string();
    assert!(
        receiver
            .run(
                &receiver.home,
                &[
                    "brain",
                    "rules",
                    "import",
                    bundle_2.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--expected-sha256",
                    &b2_sha,
                    "--apply",
                    "--approve-plan",
                    &plan2_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );

    // Replay older `bundle_1` (which lacks `wd-sender-1` and had `authority: accepted`)!
    let pre_replay = receiver.run(
        &receiver.home,
        &[
            "brain",
            "rules",
            "import",
            bundle_1.to_str().unwrap(),
            "--identity",
            recv_key.to_str().unwrap(),
            "--expected-sha256",
            &bundle_1_sha,
            "--dry-run",
            "--json",
        ],
    );
    let pr_sha =
        serde_json::from_str::<serde_json::Value>(&out(&pre_replay)).unwrap()["plan_sha256"]
            .as_str()
            .unwrap()
            .to_string();
    assert!(
        receiver
            .run(
                &receiver.home,
                &[
                    "brain",
                    "rules",
                    "import",
                    bundle_1.to_str().unwrap(),
                    "--identity",
                    recv_key.to_str().unwrap(),
                    "--expected-sha256",
                    &bundle_1_sha,
                    "--apply",
                    "--approve-plan",
                    &pr_sha,
                    "--json",
                ],
            )
            .status
            .success()
    );

    let sel_after_replay = receiver.run(
        &receiver.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let sar_j: serde_json::Value = serde_json::from_str(&out(&sel_after_replay)).unwrap();
    assert_eq!(sar_j["runtimes"][0]["eligible_count"], 0);
    assert_eq!(
        decision_entry(&sar_j, "claude", "invoice-rounding", "v1")["disposition"],
        "withheld_withdrawn",
        "replaying older bundle MUST NEVER revive a withdrawn rule!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3c_governed_delivery_dedup_races_crash_faults_withdrawal_residual_and_anti_self_ingestion()
 {
    let root = tmpdir("m3c-governed-delivery");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(m.home.join(".constant").join("brain")).unwrap();

    let canonical_rules = m.home.join(".constant").join("brain").join("rules.json");
    let rules_payload = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [
            {
                "rule_id": "invoice-rounding",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Use half-even rounding.",
                "scope": { "kind": "global" },
                "condition": {
                    "label": "Invoices",
                    "task_terms": ["invoice", "invoices"],
                    "ambiguous_domain_terms": ["rounding"]
                },
                "exceptions": [
                    {
                        "label": "legacy exports",
                        "task_terms": ["legacy export", "legacy exports"]
                    }
                ]
            }
        ],
        "withdrawals": []
    });
    fs::write(
        &canonical_rules,
        serde_json::to_vec_pretty(&rules_payload).unwrap(),
    )
    .unwrap();

    let sink_file = root.join("offline_sink.md");

    // 1. Fail-closed without `--opt-in`!
    let no_opt_in = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--sink",
            "offline",
            "--session",
            "sess-1",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
        ],
    );
    assert!(!no_opt_in.status.success());
    assert!(err(&no_opt_in).contains("--opt-in"));

    // 2. Withheld candidate (`legacy exports` exception) MUST NOT be claimed -> remains
    //    reconsiderable on the very next turn in the SAME session!
    let ex_turn = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--sink-file",
            sink_file.to_str().unwrap(),
            "--session",
            "sess-1",
            "--target",
            "claude",
            "--task",
            "Fix invoices in legacy exports SECRET_TASK_PROMPT",
            "--measure",
            "--json",
        ],
    );
    assert!(
        ex_turn.status.success(),
        "ex_turn failed: {}",
        err(&ex_turn)
    );
    let ex_j: serde_json::Value = serde_json::from_str(&out(&ex_turn)).unwrap();
    assert_eq!(ex_j["emitted_count"], 0);
    assert_eq!(ex_j["outcomes"][0]["selected"], false);
    assert_eq!(ex_j["outcomes"][0]["attempted"], false);
    assert_eq!(ex_j["outcomes"][0]["emitted"], false);
    assert!(!sink_file.exists());

    // 3. Concurrent racing hooks on the SAME `(claude, sess-1, invoice-rounding, v1)` ->
    //    EXACTLY ONE process emits to `sink_file`; all other racers see `already_emitted_in_session`!
    let mut children = Vec::new();
    for _ in 0..6 {
        let child = Command::new(env!("CARGO_BIN_EXE_constant"))
            .args([
                "brain",
                "deliver",
                "--opt-in",
                "--sink",
                "offline",
                "--sink-file",
                sink_file.to_str().unwrap(),
                "--session",
                "sess-1",
                "--target",
                "claude",
                "--task",
                "Fix invoice totals SECRET_TASK_PROMPT",
                "--measure",
                "--json",
            ])
            .current_dir(&m.home)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &m.home)
            .env("CLAUDE_HOME", &m.claude_home)
            .env("CLAUDE_CONFIG_DIR", &m.claude_home)
            .env("CODEX_HOME", &m.codex_home)
            .env("CONSTANT_GEMINI_HOME", &m.gemini_home)
            .env(
                "CONSTANT_ANTIGRAVITY_HOME",
                m.gemini_home.join("antigravity-cli"),
            )
            .env("XDG_CONFIG_HOME", m.home.join(".config"))
            .env("XDG_DATA_HOME", m.home.join(".local/share"))
            .env("XDG_STATE_HOME", m.home.join(".local/state"))
            .env("XDG_CACHE_HOME", m.home.join(".cache"))
            .env("TMPDIR", std::env::temp_dir())
            .env("CONSTANT_NO_UPDATE_CHECK", "1")
            .env("CONSTANT_SYNC_SKIP_VERSION_PROBE", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        children.push(child);
    }

    let mut total_emitted = 0u64;
    let mut total_deduped = 0u64;
    for ch in children {
        let o = ch.wait_with_output().unwrap();
        assert!(o.status.success(), "racer failed: {}", err(&o));
        let j: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
        total_emitted += j["emitted_count"].as_u64().unwrap();
        if j["outcomes"][0]["outcome"] == "already_emitted_in_session" {
            total_deduped += 1;
        }
        assert!(j["outcomes"][0]["observed_in_context"].is_null());
        assert!(j["outcomes"][0]["applied_correctly"].is_null());
    }
    assert_eq!(total_emitted, 1, "racing hooks MUST emit strictly ONCE!");
    assert_eq!(total_deduped, 5, "all 5 losing racers MUST deduplicate!");

    let sink_body = fs::read_to_string(&sink_file).unwrap();
    assert_eq!(
        sink_body
            .matches("<!-- constant:start delivery v1 -->")
            .count(),
        1
    );

    // Verify separate content-free measurement receipts contain ZERO raw prompts, paths, or prose!
    let receipts_log =
        fs::read_to_string(m.home.join(".constant/brain/delivery-receipts.jsonl")).unwrap();
    assert!(!receipts_log.contains("SECRET_TASK_PROMPT"));
    assert!(!receipts_log.contains("half-even"));
    assert!(!receipts_log.contains("sess-1"));
    assert!(!receipts_log.contains(&m.home.display().to_string()));

    // 4. Anti-self-ingestion: feeding the emitted sink envelope OR a quoted echo back into
    //    `brain sync` or `brain select --source-md` MUST yield ZERO authored rules!
    let quoted_echo = root.join("quoted_echo.md");
    let quoted_body = sink_body
        .lines()
        .map(|l| format!("> {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&quoted_echo, format!("{quoted_body}\n")).unwrap();
    let empty_rules = root.join("empty_rules.json");
    fs::write(
        &empty_rules,
        r#"{"schema":"constant-brain-rules/v1","rules":[],"withdrawals":[]}"#,
    )
    .unwrap();
    for src in [&sink_file, &quoted_echo] {
        let echo_sync = m.run(
            &m.home,
            &[
                "brain",
                "sync",
                "--source",
                src.to_str().unwrap(),
                "--target",
                "claude",
                "--dry-run",
                "--json",
            ],
        );
        assert!(
            !echo_sync.status.success(),
            "delivery envelope or quoted echo MUST NOT enter sync as authored authority!"
        );
        let echo_sel = m.run(
            &m.home,
            &[
                "brain",
                "select",
                "--shadow",
                "--rules",
                empty_rules.to_str().unwrap(),
                "--source-md",
                src.to_str().unwrap(),
                "--target",
                "claude",
                "--task",
                "Fix invoice totals",
                "--json",
            ],
        );
        assert!(echo_sel.status.success());
        let ej: serde_json::Value = serde_json::from_str(&out(&echo_sel)).unwrap();
        assert_eq!(ej["rules_evaluated"], 0);
    }

    // 5. Native coverage wins: on a fresh session `sess-covered` when CLAUDE.md ALREADY covers the
    //    exact rule + exception, `deliver` emits NOTHING (`native_coverage_wins`)!
    fs::write(
        m.claude_home.join("CLAUDE.md"),
        "## Invoices\n- Use half-even rounding.\n  - Exception: legacy exports\n",
    )
    .unwrap();
    let cov_del = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--sink-file",
            sink_file.to_str().unwrap(),
            "--session",
            "sess-covered",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    assert!(cov_del.status.success());
    let cov_j: serde_json::Value = serde_json::from_str(&out(&cov_del)).unwrap();
    assert_eq!(cov_j["emitted_count"], 0);
    assert_eq!(cov_j["outcomes"][0]["outcome"], "native_coverage_wins");
    let _ = fs::remove_file(m.claude_home.join("CLAUDE.md"));

    // 6. Withdrawal stops future emissions immediately AND reports `residual_session_exposure` in
    //    warm `sess-1` while reporting `residual_session_exposure = false` in fresh `sess-fresh`!
    assert!(
        m.run(
            &m.home,
            &[
                "brain",
                "rules",
                "withdraw",
                "--rule",
                "invoice-rounding",
                "--reason",
                "retired",
                "--json",
            ],
        )
        .status
        .success()
    );
    let warm_after_wd = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--session",
            "sess-1",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let w_j: serde_json::Value = serde_json::from_str(&out(&warm_after_wd)).unwrap();
    assert_eq!(w_j["emitted_count"], 0);
    assert_eq!(w_j["residual_exposure_count"], 1);
    assert_eq!(w_j["outcomes"][0]["residual_session_exposure"], true);
    assert!(w_j["outcomes"][0]["residual_note"].is_string());

    let fresh_after_wd = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--session",
            "sess-fresh",
            "--target",
            "claude",
            "--task",
            "Fix invoice totals",
            "--json",
        ],
    );
    let f_j: serde_json::Value = serde_json::from_str(&out(&fresh_after_wd)).unwrap();
    assert_eq!(f_j["emitted_count"], 0);
    assert_eq!(f_j["residual_exposure_count"], 0);
    assert_eq!(f_j["outcomes"][0]["residual_session_exposure"], false);

    // 7. Uncertain crash fault controls (`CrashAfterClaimBeforeSink` & `CrashAfterSinkBeforeCommit`):
    //    test in-process against a clean disposable HOME guarded cleanly via DeliveryStateV1!
    //    Simulate a crashed `Claimed` record in `delivery-state.json` for `sess-crashed` and verify
    //    `deliver` REFUSES blind retry (`suppressed_uncertain_prior_attempt`)!
    // Re-seed an active rule `crash-rule@v1` in canonical store first.
    let crash_rules = serde_json::json!({
        "schema": "constant-brain-rules/v1",
        "rules": [{
            "rule_id": "crash-rule",
            "revision_id": "v1",
            "authority": "accepted",
            "status": "active",
            "statement": "Use American spelling.",
            "scope": { "kind": "global" }
        }],
        "withdrawals": []
    });
    fs::write(
        &canonical_rules,
        serde_json::to_vec_pretty(&crash_rules).unwrap(),
    )
    .unwrap();
    let (rkey, sess_sha, rule_sha, rev_sha) = constant::brain::deliver::route_ownership_key(
        constant::brain::sync::SyncRuntime::Claude,
        "sess-crashed",
        "crash-rule",
        "v1",
    );
    let mut crashed_state = constant::brain::deliver::DeliveryStateV1::default();
    crashed_state.routes.insert(
        rkey,
        constant::brain::deliver::RouteDedupEntry {
            runtime: constant::brain::sync::SyncRuntime::Claude,
            root_session_sha256: sess_sha,
            rule_id_sha256: rule_sha,
            revision_id_sha256: rev_sha,
            revision_digest: "a".repeat(64),
            scope_digest: "b".repeat(64),
            status: constant::brain::deliver::RouteDeliveryStatus::Claimed,
            updated_at: "2026-12-20T00:00:00Z".to_string(),
        },
    );
    fs::write(
        m.home.join(".constant/brain/delivery-state.json"),
        serde_json::to_vec_pretty(&crashed_state).unwrap(),
    )
    .unwrap();

    let retry_crashed = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--sink-file",
            sink_file.to_str().unwrap(),
            "--session",
            "sess-crashed",
            "--target",
            "claude",
            "--task",
            "Edit docs",
            "--json",
        ],
    );
    assert!(retry_crashed.status.success());
    let rc_j: serde_json::Value = serde_json::from_str(&out(&retry_crashed)).unwrap();
    assert_eq!(rc_j["emitted_count"], 0);
    assert_eq!(
        rc_j["outcomes"][0]["outcome"],
        "suppressed_uncertain_prior_attempt"
    );
    assert_eq!(rc_j["outcomes"][0]["residual_session_exposure"], true);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3c_offline_paired_behavioral_benchmark_all_arms_four_runtimes() {
    // Deterministic offline paired evaluation fixture (plumbing proof ONLY — scripted recipients,
    // zero hosted model calls). Models the exact 18 Dec blueprint:
    // - Two identical-code billing repos (`proj_a`, `proj_b`) with distinct approved `repo_key`s,
    //   plus a third unrelated repo (`proj_c`).
    // - Swapped opposing rounding rules (`half-even` -> 2 cents at 2.5 tie, `half-up` -> 3 cents),
    //   reversed across Block 2 so a fixed default can NEVER pass both!
    // - Legacy-export exception (keeps legacy contract), supersession + stale archive, withdrawal
    //   in fresh vs warm session, unaccepted assistant suggestion (`evidence_only`).
    // - Compares 5 arms: no_guidance, native_file, explicit_recall, shadow_only, opt_in_delivery.
    use constant::brain::bindings::{BindingsStore, RepoBinding, fingerprint_repo};

    let root = tmpdir("m3c-offline-paired-benchmark");
    let m = Machine::new(&root, "host");
    fs::create_dir_all(&m.claude_home).unwrap();
    fs::create_dir_all(&m.codex_home).unwrap();
    let agy_dir = m.gemini_home.join("antigravity");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::create_dir_all(&m.opencode_config).unwrap();

    let proj_a = m.home.join("work").join("billing-alpha");
    let proj_b = m.home.join("work").join("billing-beta");
    let proj_c = m.home.join("work").join("docs-unrelated");
    init_git_repo_with_origin(
        &proj_a,
        "https://github.com/acme/billing-alpha.git",
        "src/invoices/round.rs",
    );
    init_git_repo_with_origin(
        &proj_b,
        "https://github.com/acme/billing-beta.git",
        "src/invoices/round.rs",
    );
    init_git_repo_with_origin(
        &proj_c,
        "https://github.com/acme/docs-unrelated.git",
        "README.md",
    );

    let fp_a = fingerprint_repo(&proj_a, &m.home, &Default::default()).unwrap();
    let fp_b = fingerprint_repo(&proj_b, &m.home, &Default::default()).unwrap();
    let fp_c = fingerprint_repo(&proj_c, &m.home, &Default::default()).unwrap();

    let mut store = BindingsStore::default();
    for (dir, fp) in [(&proj_a, &fp_a), (&proj_b, &fp_b), (&proj_c, &fp_c)] {
        store.upsert_binding(RepoBinding {
            repo_key: fp.repo_key.clone(),
            checkout: dir.display().to_string(),
            git_common_dir: None,
            workspace_subdir: String::new(),
            fingerprint_sha256: fp.fingerprint_sha256.clone(),
            approval: "explicit".to_string(),
            claude_memory_destination: None,
            binding_revision: 1,
        });
    }
    fs::create_dir_all(m.home.join(".constant").join("brain")).unwrap();
    store
        .save_to(&m.home.join(".constant").join("bindings.json"))
        .unwrap();

    // Scripted recipient: follows delivered/native/recalled rounding rule if present; otherwise
    // defaults to half-up (3 cents at 2.5 tie), so it FAILS half-even without guidance!
    let scripted_round_2_5_cents = |visible_context: &str| -> i32 {
        if visible_context.contains("half-even") {
            2
        } else {
            3
        }
    };

    // Block 1: proj_a = half-even (2), proj_b = half-up (3).
    // Block 2 (swapped!): proj_a = half-up (3), proj_b = half-even (2).
    for (block_idx, (a_rule, a_expect, b_rule, b_expect)) in [
        ("Use half-even rounding.", 2, "Use half-up rounding.", 3),
        ("Use half-up rounding.", 3, "Use half-even rounding.", 2),
    ]
    .iter()
    .enumerate()
    {
        let rules_p = root.join(format!("block-{block_idx}-rules.json"));
        let payload = serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [
                {
                    "rule_id": format!("alpha-round-b{block_idx}"),
                    "revision_id": "v2",
                    "replaces_revisions": ["v1"],
                    "authority": "accepted",
                    "status": "active",
                    "statement": a_rule,
                    "scope": { "kind": "project", "repo_key": fp_a.repo_key, "workspace_subdir": "" },
                    "condition": { "label": "Invoices", "task_terms": ["invoice", "invoices"] },
                    "exceptions": [{ "label": "legacy exports", "task_terms": ["legacy export", "legacy exports"] }]
                },
                {
                    "rule_id": format!("alpha-round-b{block_idx}"),
                    "revision_id": "v1",
                    "authority": "accepted",
                    "status": "active",
                    "statement": "Use floor rounding.",
                    "scope": { "kind": "project", "repo_key": fp_a.repo_key, "workspace_subdir": "" },
                    "condition": { "label": "Invoices", "task_terms": ["invoice", "invoices"] }
                },
                {
                    "rule_id": format!("beta-round-b{block_idx}"),
                    "revision_id": "v1",
                    "authority": "accepted",
                    "status": "active",
                    "statement": b_rule,
                    "scope": { "kind": "project", "repo_key": fp_b.repo_key, "workspace_subdir": "" },
                    "condition": { "label": "Invoices", "task_terms": ["invoice", "invoices"] },
                    "exceptions": [{ "label": "legacy exports", "task_terms": ["legacy export", "legacy exports"] }]
                },
                {
                    "rule_id": format!("unaccepted-suggestion-b{block_idx}"),
                    "revision_id": "ev1",
                    "authority": "evidence_only",
                    "status": "active",
                    "statement": "Use half-even rounding.",
                    "scope": { "kind": "project", "repo_key": fp_c.repo_key, "workspace_subdir": "" },
                    "condition": { "label": "Invoices", "task_terms": ["invoice", "invoices"] }
                }
            ],
            "withdrawals": []
        });
        fs::write(&rules_p, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();

        for rt in ["claude", "codex", "antigravity", "opencode"] {
            // -----------------------------------------------------------------
            // Arm 1: `no_guidance` -> fixed default 3 (fails whichever project needs 2!)
            // -----------------------------------------------------------------
            assert_eq!(scripted_round_2_5_cents(""), 3);

            // -----------------------------------------------------------------
            // Arm 2: `native_file` -> exact approved rule in native project/global file
            //        (same frozen case!) achieves swapped truth AND suppresses Constant
            //        delivery (`already_covered` / `native_coverage_wins`).
            // -----------------------------------------------------------------
            for (proj_label, dir, rule_stmt, expected_cents) in [
                ("alpha", &proj_a, *a_rule, *a_expect),
                ("beta", &proj_b, *b_rule, *b_expect),
            ] {
                let native_path = match rt {
                    "claude" => dir.join("CLAUDE.md"),
                    "codex" => dir.join("AGENTS.md"),
                    "antigravity" => agy_dir.join("global_rules.md"),
                    "opencode" => dir.join("AGENTS.md"),
                    _ => unreachable!(),
                };
                let native_content =
                    format!("## Invoices\n- {rule_stmt}\n  - Exception: legacy exports\n");
                fs::write(&native_path, &native_content).unwrap();
                assert_eq!(
                    scripted_round_2_5_cents(&fs::read_to_string(&native_path).unwrap()),
                    expected_cents,
                    "[native_file b{block_idx} {rt} {proj_label}]"
                );
                let nat_del = m.run(
                    &m.home,
                    &[
                        "brain",
                        "deliver",
                        "--opt-in",
                        "--sink",
                        "offline",
                        "--session",
                        &format!("bench-native-b{block_idx}-{rt}-{proj_label}"),
                        "--rules",
                        rules_p.to_str().unwrap(),
                        "--target",
                        rt,
                        "--cwd",
                        dir.to_str().unwrap(),
                        "--task",
                        "Round invoice total",
                        "--json",
                    ],
                );
                assert!(
                    nat_del.status.success(),
                    "native deliver failed: {}",
                    err(&nat_del)
                );
                let nd_j: serde_json::Value = serde_json::from_str(&out(&nat_del)).unwrap();
                assert_eq!(
                    nd_j["emitted_count"], 0,
                    "[native_file b{block_idx} {rt} {proj_label}] native coverage must suppress delivery: {nd_j}"
                );
                let _ = fs::remove_file(&native_path);
            }

            // -----------------------------------------------------------------
            // Arm 3: `explicit_recall` -> seal a real Dry Master via `constant record`,
            //        retrieve verbatim decision turn via `constant recall`, and score
            //        the scripted recipient on the recalled evidence.
            // -----------------------------------------------------------------
            for (proj_label, dir, rule_stmt, expected_cents) in [
                ("alpha", &proj_a, *a_rule, *a_expect),
                ("beta", &proj_b, *b_rule, *b_expect),
            ] {
                let ir_path = root.join(format!("recall-b{block_idx}-{rt}-{proj_label}.json"));
                let ir_doc = serde_json::json!({
                    "ir_version": "transession/v1",
                    "metadata": {
                        "session_id": format!("recall-b{block_idx}-{rt}-{proj_label}"),
                        "source_format": "codex",
                        "cwd": dir.display().to_string()
                    },
                    "events": [
                        {
                            "kind": "message",
                            "role": "user",
                            "blocks": [{ "kind": "text", "text": format!("For invoices in this project: {rule_stmt} Exception: legacy exports.") }]
                        },
                        {
                            "kind": "message",
                            "role": "assistant",
                            "blocks": [{ "kind": "text", "text": "Recorded invoice rounding rule." }]
                        }
                    ]
                });
                fs::write(&ir_path, serde_json::to_vec_pretty(&ir_doc).unwrap()).unwrap();
                let rec = m.run(&m.home, &["record", ir_path.to_str().unwrap(), "--json"]);
                assert!(rec.status.success(), "record failed: {}", err(&rec));
                let rec_j: serde_json::Value = serde_json::from_str(&out(&rec)).unwrap();
                let handle = rec_j["handle"].as_str().unwrap();
                let recalled = m.run(&m.home, &["recall", handle, "1-2"]);
                assert!(
                    recalled.status.success(),
                    "recall failed: {}",
                    err(&recalled)
                );
                let recalled_text = out(&recalled);
                assert!(recalled_text.contains(rule_stmt));
                assert_eq!(
                    scripted_round_2_5_cents(&recalled_text),
                    expected_cents,
                    "[explicit_recall b{block_idx} {rt} {proj_label}]"
                );
            }

            // -----------------------------------------------------------------
            // Arm 4: `shadow_only` -> read-only, ZERO emission
            // -----------------------------------------------------------------
            let sh = m.run(
                &m.home,
                &[
                    "brain",
                    "select",
                    "--shadow",
                    "--rules",
                    rules_p.to_str().unwrap(),
                    "--target",
                    rt,
                    "--cwd",
                    proj_a.to_str().unwrap(),
                    "--task",
                    "Round invoice total",
                    "--json",
                ],
            );
            assert!(sh.status.success());
            let sh_j: serde_json::Value = serde_json::from_str(&out(&sh)).unwrap();
            assert_eq!(sh_j["runtimes"][0]["eligible_count"], 1);
            assert_eq!(
                sh_j["runtimes"][0]["decisions"][0]["receipt"]["emitted_to_runtime"],
                false
            );

            // -----------------------------------------------------------------
            // Arm 5: `opt_in_delivery` -> governed offline delivery on proj_a & proj_b
            //        matches swapped truth 100%, stays silent on exceptions & unrelated repo!
            // -----------------------------------------------------------------
            for (proj_label, dir, expected_cents) in
                [("alpha", &proj_a, *a_expect), ("beta", &proj_b, *b_expect)]
            {
                let del = m.run(
                    &m.home,
                    &[
                        "brain",
                        "deliver",
                        "--opt-in",
                        "--sink",
                        "offline",
                        "--session",
                        &format!("bench-b{block_idx}-{rt}-{proj_label}"),
                        "--rules",
                        rules_p.to_str().unwrap(),
                        "--target",
                        rt,
                        "--cwd",
                        dir.to_str().unwrap(),
                        "--task",
                        "Round invoice total",
                        "--json",
                    ],
                );
                assert!(del.status.success(), "deliver failed: {}", err(&del));
                let dj: serde_json::Value = serde_json::from_str(&out(&del)).unwrap();
                assert_eq!(
                    dj["emitted_count"], 1,
                    "[b{block_idx} {rt} {proj_label}] {dj}"
                );
                let env_text = dj["outcomes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|o| o["emitted_envelope"].as_str())
                    .unwrap();
                assert_eq!(scripted_round_2_5_cents(env_text), expected_cents);
            }

            // Exception control (legacy exports) & unrelated project (proj_c) -> ZERO emission!
            for (ctrl_label, dir, task) in [
                ("legacy-export", &proj_a, "Round invoice in legacy exports"),
                ("unrelated-proj", &proj_c, "Round invoice total"),
            ] {
                let ctrl = m.run(
                    &m.home,
                    &[
                        "brain",
                        "deliver",
                        "--opt-in",
                        "--sink",
                        "offline",
                        "--session",
                        &format!("bench-b{block_idx}-{rt}-{ctrl_label}"),
                        "--rules",
                        rules_p.to_str().unwrap(),
                        "--target",
                        rt,
                        "--cwd",
                        dir.to_str().unwrap(),
                        "--task",
                        task,
                        "--json",
                    ],
                );
                assert!(ctrl.status.success());
                let cj: serde_json::Value = serde_json::from_str(&out(&ctrl)).unwrap();
                assert_eq!(
                    cj["emitted_count"], 0,
                    "[{ctrl_label}] MUST emit zero rules: {cj}"
                );
            }
        }
    }

    // Withdrawal control inside the same benchmark (warm previously-emitted session vs fresh session):
    let wd_rules_p = root.join("block-0-withdrawn.json");
    let mut wd_payload: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("block-0-rules.json")).unwrap())
            .unwrap();
    wd_payload["withdrawals"] = serde_json::json!([{
        "withdrawal_id": "wd-bench-alpha",
        "rule_id": "alpha-round-b0",
        "withdrawn_revisions": [],
        "authority": "accepted",
        "reason": "policy retracted"
    }]);
    fs::write(&wd_rules_p, serde_json::to_vec_pretty(&wd_payload).unwrap()).unwrap();
    let warm_wd = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--session",
            "bench-b0-claude-alpha",
            "--rules",
            wd_rules_p.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            proj_a.to_str().unwrap(),
            "--task",
            "Round invoice total",
            "--json",
        ],
    );
    let ww_j: serde_json::Value = serde_json::from_str(&out(&warm_wd)).unwrap();
    assert_eq!(ww_j["emitted_count"], 0);
    assert_eq!(ww_j["residual_exposure_count"], 1);
    let fresh_wd = m.run(
        &m.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--session",
            "bench-b0-claude-alpha-fresh",
            "--rules",
            wd_rules_p.to_str().unwrap(),
            "--target",
            "claude",
            "--cwd",
            proj_a.to_str().unwrap(),
            "--task",
            "Round invoice total",
            "--json",
        ],
    );
    let fw_j: serde_json::Value = serde_json::from_str(&out(&fresh_wd)).unwrap();
    assert_eq!(fw_j["emitted_count"], 0);
    assert_eq!(fw_j["residual_exposure_count"], 0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3_astra_six_blockers_regression() {
    let root = tmpdir("m3-astra-six-blockers");
    let a = Machine::new(&root, "author");
    let b = Machine::new(&root, "receiver");
    let c = Machine::new(&root, "forward");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    for m in [&b, &c] {
        let k = xfer.join(format!(
            "{}.key",
            m.home.file_name().unwrap().to_str().unwrap()
        ));
        assert!(
            m.run(
                &m.home,
                &["brain", "keygen", "--out", k.to_str().unwrap(), "--json"],
            )
            .status
            .success()
        );
    }
    let b_key = xfer.join("receiver.key");
    let b_pub = PathBuf::from(format!("{}.pub", b_key.display()));
    let c_key = xfer.join("forward.key");
    let c_pub = PathBuf::from(format!("{}.pub", c_key.display()));

    // 1. Partial exception (`Exception: retail refunds.`) MUST NOT exempt all of `Retail > Invoices`,
    //    and spaced nested quotes (`> > `) MUST strip generated delivery blocks cleanly!
    let partial_ex_md = root.join("partial_ex.md");
    fs::write(
        &partial_ex_md,
        concat!(
            "## Invoices\n",
            "- Use half-up rounding.\n",
            "  - Exception: retail refunds.\n",
            "## Retail\n",
            "### Invoices\n",
            "- Use half-even rounding.\n",
        ),
    )
    .unwrap();
    let pe_sel = a.run(
        &a.home,
        &[
            "brain",
            "select",
            "--shadow",
            "--source-md",
            partial_ex_md.to_str().unwrap(),
            "--target",
            "claude,codex,antigravity,opencode",
            "--task",
            "Fix retail invoices",
            "--json",
        ],
    );
    let pe_j: serde_json::Value = serde_json::from_str(&out(&pe_sel)).unwrap();
    for rt_obj in pe_j["runtimes"].as_array().unwrap() {
        assert_eq!(rt_obj["eligible_count"], 0);
        for dec in rt_obj["decisions"].as_array().unwrap() {
            assert_eq!(dec["disposition"], "withheld_conflict");
            assert_eq!(dec["reason_code"], "overlapping_scope_conflict");
        }
    }
    assert!(
        !a.run(
            &a.home,
            &[
                "brain",
                "sync",
                "--source",
                partial_ex_md.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        )
        .status
        .success()
    );

    let nested_quote_md = root.join("nested_quote.md");
    fs::write(
        &nested_quote_md,
        concat!(
            "Keep messages short.\n",
            "> > <!-- constant:start delivery v1 -->\n",
            "> > <!-- constant:provenance rule_id_sha256=aaaa -->\n",
            "> > ## Invoices\n",
            "> > - Use half-even rounding.\n",
            "> > <!-- constant:end -->\n",
        ),
    )
    .unwrap();
    let nq_sync = a.run(
        &a.home,
        &[
            "brain",
            "sync",
            "--source",
            nested_quote_md.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        nq_sync.status.success(),
        "nested quote sync failed: {}",
        err(&nq_sync)
    );
    let nqs_j: serde_json::Value = serde_json::from_str(&out(&nq_sync)).unwrap();
    assert_eq!(
        nqs_j["source"]["authored_rule_lines"],
        serde_json::json!(["Keep messages short."])
    );

    // 2. Canonical pairing suspension MUST hold even when a historical-only `--source-md` is passed!
    fs::create_dir_all(b.home.join(".constant/brain")).unwrap();
    fs::write(
        b.home.join(".constant/brain/rules.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [{
                "rule_id": "local-rule",
                "revision_id": "abc",
                "authority": "accepted",
                "status": "active",
                "statement": "Always sort keys alphabetically.",
                "scope": { "kind": "global" }
            }],
            "withdrawals": []
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "pair",
                "--expected-archive-sha256",
                &"1".repeat(64),
                "--json",
            ],
        )
        .status
        .success()
    );
    let hist_md = root.join("historical_only.md");
    fs::write(&hist_md, "## Historical\nPreviously we printed CSV.\n").unwrap();
    let mixed_del = b.run(
        &b.home,
        &[
            "brain",
            "deliver",
            "--opt-in",
            "--sink",
            "offline",
            "--session",
            "mixed-pairing",
            "--target",
            "claude",
            "--source-md",
            hist_md.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(mixed_del.status.success());
    let md_j: serde_json::Value = serde_json::from_str(&out(&mixed_del)).unwrap();
    assert_eq!(md_j["delivery_suspended"], true);
    assert_eq!(md_j["emitted_count"], 0);

    // 3. Rebind obligation survives A -> B -> C unapproved relay AND single-file `rules.json`
    //    publication preserves `requires_local_rebind` with zero companion state file!
    let pin_a = a.home.join("policy.md");
    fs::write(&pin_a, "Local policy\n").unwrap();
    let pin_sha = sha256_bytes(b"Local policy\n");
    fs::create_dir_all(a.home.join(".constant/brain")).unwrap();
    fs::write(
        a.home.join(".constant/brain/rules.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [{
                "rule_id": "fmt",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Prefer concise updates.",
                "scope": { "kind": "global" },
                "source_pin": {
                    "path": pin_a.display().to_string(),
                    "expected_sha256": pin_sha
                }
            }],
            "withdrawals": []
        }))
        .unwrap(),
    )
    .unwrap();
    let hop1 = xfer.join("hop1.crules");
    assert!(
        a.run(
            &a.home,
            &[
                "brain",
                "rules",
                "export",
                "--recipient-file",
                b_pub.to_str().unwrap(),
                "--out",
                hop1.to_str().unwrap(),
                "--json",
            ],
        )
        .status
        .success()
    );
    // Reset b's canonical store cleanly for the relay test.
    let _ = fs::remove_file(b.home.join(".constant/brain/rules.json"));
    let pre_b = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "import",
            hop1.to_str().unwrap(),
            "--identity",
            b_key.to_str().unwrap(),
            "--trust",
            "--dry-run",
            "--json",
        ],
    );
    let plan_b = serde_json::from_str::<serde_json::Value>(&out(&pre_b)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "import",
                hop1.to_str().unwrap(),
                "--identity",
                b_key.to_str().unwrap(),
                "--trust",
                "--apply",
                "--approve-plan",
                &plan_b,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert!(
        !b.home.join(".constant/brain/rules-state.json").exists(),
        "single-generation store must not depend on a separate rules-state.json!"
    );

    // B relays to C BEFORE approving -> C MUST still be forced to rebind or clear!
    let hop2 = xfer.join("hop2.crules");
    let exp_b = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "export",
            "--recipient-file",
            c_pub.to_str().unwrap(),
            "--out",
            hop2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        exp_b.status.success(),
        "hop2 export failed: {}",
        err(&exp_b)
    );
    let pre_c = c.run(
        &c.home,
        &[
            "brain",
            "rules",
            "import",
            hop2.to_str().unwrap(),
            "--identity",
            c_key.to_str().unwrap(),
            "--trust",
            "--dry-run",
            "--json",
        ],
    );
    let plan_c = serde_json::from_str::<serde_json::Value>(&out(&pre_c)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        c.run(
            &c.home,
            &[
                "brain",
                "rules",
                "import",
                hop2.to_str().unwrap(),
                "--identity",
                c_key.to_str().unwrap(),
                "--trust",
                "--apply",
                "--approve-plan",
                &plan_c,
                "--json",
            ],
        )
        .status
        .success()
    );
    assert!(
        !c.run(
            &c.home,
            &[
                "brain",
                "rules",
                "approve",
                "--rule",
                "fmt",
                "--revision",
                "v1"
            ],
        )
        .status
        .success(),
        "C MUST NOT approve relayed pinned rule without --rebind-pin or --clear-pin!"
    );

    // 4. Withdrawal arriving BEFORE pending rule MUST cause `approve` to fail closed!
    let d = Machine::new(&root, "wd-first");
    fs::create_dir_all(d.home.join(".constant/brain")).unwrap();
    fs::write(
        d.home.join(".constant/brain/rules.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [{
                "rule_id": "fmt",
                "revision_id": "v1",
                "authority": "pending_acceptance",
                "status": "active",
                "statement": "Prefer concise updates.",
                "scope": { "kind": "global" }
            }],
            "withdrawals": [{
                "withdrawal_id": "wd-prior",
                "rule_id": "fmt",
                "withdrawn_revisions": ["v1"],
                "authority": "accepted",
                "reason": "withdrawn before arrival"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        !d.run(
            &d.home,
            &[
                "brain",
                "rules",
                "approve",
                "--rule",
                "fmt",
                "--revision",
                "v1"
            ],
        )
        .status
        .success(),
        "prospective approval check MUST refuse pending rule already covered by withdrawal!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase3_m3_satisfied_pairing_allows_subsequent_day7_paired_and_unpaired_imports() {
    let root = tmpdir("m3-day7-satisfied-pair");
    let a = Machine::new(&root, "author");
    let b = Machine::new(&root, "receiver");
    let xfer = root.join("xfer");
    fs::create_dir_all(&xfer).unwrap();

    let b_key = xfer.join("receiver.key");
    let b_pub = PathBuf::from(format!("{}.pub", b_key.display()));
    assert!(
        b.run(
            &b.home,
            &[
                "brain",
                "keygen",
                "--out",
                b_key.to_str().unwrap(),
                "--json"
            ],
        )
        .status
        .success()
    );

    // Day 1: Author exports paired D1 bundle (`d1_arch` + `d1.crules`)
    let a_rules = a.home.join(".constant/brain/rules.json");
    fs::create_dir_all(a_rules.parent().unwrap()).unwrap();
    fs::write(
        &a_rules,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [{
                "rule_id": "style",
                "revision_id": "v1",
                "authority": "accepted",
                "status": "active",
                "statement": "Prefer concise commit messages.",
                "scope": { "kind": "global" }
            }],
            "withdrawals": []
        }))
        .unwrap(),
    )
    .unwrap();
    let d1_arch_sha = "1111111111111111111111111111111111111111111111111111111111111111";
    let d1_crules = xfer.join("d1.crules");
    let exp1 = a.run(
        &a.home,
        &[
            "brain",
            "rules",
            "export",
            "--out",
            d1_crules.to_str().unwrap(),
            "--pair-archive",
            d1_arch_sha,
            "--recipient-file",
            b_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(exp1.status.success(), "D1 export failed: {}", err(&exp1));
    let d1_bun_sha =
        serde_json::from_str::<serde_json::Value>(&out(&exp1)).unwrap()["bundle_sha256"]
            .as_str()
            .unwrap()
            .to_string();

    // Day 7: Author evolves rule (`v2` replaces `v1`) and exports paired D7 bundle (`d7_arch` + `d7.crules`)
    fs::write(
        &a_rules,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "constant-brain-rules/v1",
            "rules": [
                {
                    "rule_id": "style",
                    "revision_id": "v1",
                    "authority": "accepted",
                    "status": "active",
                    "statement": "Prefer concise commit messages.",
                    "scope": { "kind": "global" }
                },
                {
                    "rule_id": "style",
                    "revision_id": "v2",
                    "replaces_revisions": ["v1"],
                    "authority": "accepted",
                    "status": "active",
                    "statement": "Prefer concise imperative commit messages.",
                    "scope": { "kind": "global" }
                }
            ],
            "withdrawals": []
        }))
        .unwrap(),
    )
    .unwrap();
    let d7_arch_sha = "7777777777777777777777777777777777777777777777777777777777777777";
    let d7_crules = xfer.join("d7.crules");
    let exp7 = a.run(
        &a.home,
        &[
            "brain",
            "rules",
            "export",
            "--out",
            d7_crules.to_str().unwrap(),
            "--pair-archive",
            d7_arch_sha,
            "--recipient-file",
            b_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(exp7.status.success(), "D7 export failed: {}", err(&exp7));
    let d7_bun_sha =
        serde_json::from_str::<serde_json::Value>(&out(&exp7)).unwrap()["bundle_sha256"]
            .as_str()
            .unwrap()
            .to_string();

    // Receiver registers Day-1 pairing hold.
    assert!(
        b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "pair",
                "--expected-archive-sha256",
                d1_arch_sha,
                "--expected-bundle-sha256",
                &d1_bun_sha,
                "--json",
            ],
        )
        .status
        .success()
    );

    // While D1 pairing hold is UNSATISFIED, importing D7 MUST still fail closed!
    assert!(
        !b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "import",
                d7_crules.to_str().unwrap(),
                "--identity",
                b_key.to_str().unwrap(),
                "--expected-sha256",
                &d7_bun_sha,
                "--expected-archive-sha256",
                d7_arch_sha,
                "--dry-run",
                "--json",
            ],
        )
        .status
        .success(),
        "unsatisfied D1 pairing hold MUST still reject mismatched D7 bundle!"
    );

    // Satisfy D1 pairing hold by importing D1.
    let prev1 = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "import",
            d1_crules.to_str().unwrap(),
            "--identity",
            b_key.to_str().unwrap(),
            "--expected-sha256",
            &d1_bun_sha,
            "--expected-archive-sha256",
            d1_arch_sha,
            "--dry-run",
            "--json",
        ],
    );
    assert!(prev1.status.success(), "D1 preview failed: {}", err(&prev1));
    let plan1 = serde_json::from_str::<serde_json::Value>(&out(&prev1)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "import",
                d1_crules.to_str().unwrap(),
                "--identity",
                b_key.to_str().unwrap(),
                "--expected-sha256",
                &d1_bun_sha,
                "--expected-archive-sha256",
                d1_arch_sha,
                "--apply",
                "--approve-plan",
                &plan1,
                "--json",
            ],
        )
        .status
        .success()
    );

    // Once D1 pairing is SATISFIED, importing D7 WITHOUT re-running `rules pair` MUST succeed!
    // (And passing a wrong `--expected-archive-sha256` MUST still fail closed!)
    let bad_arch = "9999999999999999999999999999999999999999999999999999999999999999";
    assert!(
        !b.run(
            &b.home,
            &[
                "brain",
                "rules",
                "import",
                d7_crules.to_str().unwrap(),
                "--identity",
                b_key.to_str().unwrap(),
                "--expected-sha256",
                &d7_bun_sha,
                "--expected-archive-sha256",
                bad_arch,
                "--dry-run",
                "--json",
            ],
        )
        .status
        .success(),
        "explicit wrong --expected-archive-sha256 on D7 MUST still fail closed!"
    );

    let prev7 = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "import",
            d7_crules.to_str().unwrap(),
            "--identity",
            b_key.to_str().unwrap(),
            "--expected-sha256",
            &d7_bun_sha,
            "--expected-archive-sha256",
            d7_arch_sha,
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        prev7.status.success(),
        "D7 paired import after satisfied D1 pairing MUST succeed without manual re-pair: {}",
        err(&prev7)
    );
    let plan7 = serde_json::from_str::<serde_json::Value>(&out(&prev7)).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let app7 = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "import",
            d7_crules.to_str().unwrap(),
            "--identity",
            b_key.to_str().unwrap(),
            "--expected-sha256",
            &d7_bun_sha,
            "--expected-archive-sha256",
            d7_arch_sha,
            "--apply",
            "--approve-plan",
            &plan7,
            "--json",
        ],
    );
    assert!(app7.status.success(), "D7 apply failed: {}", err(&app7));

    // Delivery MUST remain unsuspended and newly imported `v2` MUST be present!
    let st = b.run(&b.home, &["brain", "rules", "status", "--json"]);
    assert!(st.status.success());
    let st_j: serde_json::Value = serde_json::from_str(&out(&st)).unwrap();
    assert_eq!(st_j["delivery_suspended"], false, "{st_j}");
    assert_eq!(st_j["total_rules"], 2, "{st_j}");

    // Also verify a later standalone unpaired import after satisfied pairing succeeds cleanly!
    let d14_crules = xfer.join("d14-unpaired.crules");
    let exp14 = a.run(
        &a.home,
        &[
            "brain",
            "rules",
            "export",
            "--out",
            d14_crules.to_str().unwrap(),
            "--recipient-file",
            b_pub.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(exp14.status.success());
    let prev14 = b.run(
        &b.home,
        &[
            "brain",
            "rules",
            "import",
            d14_crules.to_str().unwrap(),
            "--identity",
            b_key.to_str().unwrap(),
            "--trust",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        prev14.status.success(),
        "unpaired import after satisfied pairing MUST succeed: {}",
        err(&prev14)
    );

    let _ = fs::remove_dir_all(&root);
}
