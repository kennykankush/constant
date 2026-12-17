//! Constant — unedited agent memory, portable across runtimes.
//!
//! Reusable library crate + CLI backing `constant ask`, `constant mcp`,
//! `constant replay`, `constant record`, `constant search`, `constant recall`,
//! `constant carry`, `constant purge`, and optional terminal `constant host`.

pub mod adapters;
pub mod alembic;
pub mod ask;
pub mod brain;
pub mod chip;
pub mod dream;
pub mod engram;
mod experiment;
mod experience;
mod explorer;
pub mod hook;
mod host;
pub mod index;
pub mod init;
pub mod integration;
mod live;
pub mod mcp;
mod picker;
pub mod purge;
pub mod replay;
pub mod runs;
pub mod runtime;
pub mod trail;
mod tui;
pub mod usage;

use anyhow::{Context, Result, bail};
use runtime::Runtime;
use std::path::{Path, PathBuf};

#[cfg(test)]
pub(crate) static TEST_HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Entrypoint invoked by the `constant` binary (`src/main.rs`).
pub fn run_cli() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        Some("init") => init::run(&args[1..]),
        Some("hook") | Some("hooks") => hook::run_hook(&args[1..]),
        Some("policy") => hook::run_policy(&args[1..]),
        Some("unlock") => hook::run_unlock(&args[1..]),
        Some("vow") => hook::run_vow(&args[1..]),
        Some("engrams") | Some("engram") => engram::run_engrams(&args[1..]),
        Some("dream") => dream::run(&args[1..]),
        Some("chip") | Some("chips") => chip::run(&args[1..]),
        Some("brain") => brain::run(&args[1..]),
        Some("host") => run_host(&args[1..]),
        Some("ask") => ask::run(&args[1..]),
        Some("mcp") => mcp::run(&args[1..]),
        Some("replay") => replay::run(&args[1..]),
        Some("rewind") => run_rewind(&args[1..]),
        Some("apply") => runs::run_apply(&args[1..]),
        Some("runs") => runs::run_list(&args[1..]),
        Some("purge") => purge::run(&args[1..]),
        Some("runtimes") | Some("adapters") | Some("harnesses") => run_runtimes(&args[1..]),
        Some("record") => run_record(&args[1..]),
        Some("search") => run_search(&args[1..]),
        Some("index") => index::run_index(&args[1..]),
        // `carry` is the headless verb; `distill` kept as an alias (alembic's
        // internal step is still called distillation).
        Some("carry") | Some("distill") => run_carry(&args[1..]),
        Some("relay") => run_relay(&args[1..]),
        Some("rescue") => run_rescue(&args[1..]),
        Some("sessions") | Some("ls") => run_sessions(&args[1..]),
        Some("resume") => run_resume_cmd(&args[1..]),
        Some("export") => run_export(&args[1..]),
        Some("doctor") => run_doctor(&args[1..]),
        Some("status") => run_status(&args[1..]),
        Some("trail") => run_trail(&args[1..]),
        Some("snapshots") | Some("records") => run_snapshots(&args[1..]),
        Some("recall") => run_recall(&args[1..]),
        Some("audit") => run_audit(&args[1..]),
        Some("ps") | Some("live") => run_ps(&args[1..]),
        Some("rename") => run_rename(&args[1..]),
        Some("pack") => run_pack(&args[1..]),
        Some("unpack") => run_unpack(&args[1..]),
        Some("restore") => run_restore(&args[1..]),
        Some("route") | Some("routes") => run_route(&args[1..]),
        Some("integration") | Some("integrations") => integration::run(&args[1..]),
        Some("keys") => host::debug_keys(),
        Some("-V") | Some("--version") => {
            println!("constant {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        // Agent-facing guide, built into the binary so it always matches the
        // installed version (`constant --skill > .../constant/SKILL.md`).
        Some("--skill") => {
            print!("{}", integration::SKILL);
            Ok(())
        }
        Some("-h") | Some("--help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => {
            eprintln!("constant: unknown command: {other}\n");
            print_help();
            std::process::exit(1);
        }
    }
}

/// Read the value following a flag at `rest[i]`, erroring if it's missing or is
/// itself another flag (so `--session --json` / `--from` with no value fail loudly
/// instead of silently swallowing the next token or falling through).
fn flag_value(rest: &[String], i: usize, flag: &str) -> Result<String> {
    match rest.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.clone()),
        _ => bail!("{flag} needs a value"),
    }
}

/// Neutralize control characters before printing transcript/metadata-derived text
/// to the terminal — a crafted session could embed ANSI/OSC bytes that manipulate
/// terminal state or spoof output. (JSON output is escaped by the serializer.)
pub(crate) fn term_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn run_host(rest: &[String]) -> Result<()> {
    let mut runtime_str = "codex".to_string();
    let mut prefix_str = std::env::var("CONSTANT_PREFIX").unwrap_or_else(|_| "C-b".to_string());
    let mut with_tools = false;
    let mut bar = true;
    // None = no flag: long-thread switches ask [v]erbatim · [c]ompact.
    let mut render: Option<bool> = None;
    let mut yolo = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--prefix" | "-p" => {
                prefix_str = rest
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("--prefix needs a value, e.g. --prefix C-t"))?;
                i += 2;
            }
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            // EXTREMELY DANGEROUS, explicit opt-in: spawn every child runtime
            // with its bypass-sandbox / skip-approvals flag, and keep it across
            // switches. Surfaced as a ⚠ yolo marker in the bar.
            "--yolo" => {
                yolo = true;
                i += 1;
            }
            "--render" => {
                render = match flag_value(rest, i, "--render")?.as_str() {
                    "paged" => Some(true),
                    "full" => Some(false),
                    other => bail!("unknown render mode: {other} (full|paged)"),
                };
                i += 2;
            }
            "--no-bar" => {
                bar = false;
                i += 1;
            }
            s if !s.starts_with('-') => {
                runtime_str = s.to_string();
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    let (prefix_byte, prefix_label) = host::parse_prefix(&prefix_str)?;
    maybe_offer_update();
    host::run(
        Runtime::parse(&runtime_str)?,
        None,
        with_tools,
        bar,
        render,
        prefix_byte,
        prefix_label,
        yolo,
    )
}

/// The claude-code-style startup offer: when a newer release is already known
/// (cache only — never a network call here) and we're on a real terminal, ask
/// once before hosting. `y` runs the right updater for how this binary was
/// installed and relaunches the NEW constant with the same arguments; anything
/// else continues with the current one. Quiet no-op otherwise.
fn maybe_offer_update() {
    use std::io::{IsTerminal, Write};
    let current = env!("CARGO_PKG_VERSION");
    let Some(latest) = alembic::cached_release_version() else {
        return;
    };
    if !alembic::version_newer(&latest, current)
        || !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal()
    {
        return;
    }
    print!("constant v{latest} is available (you have v{current}). update now? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return;
    }
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return;
    }

    let exe = std::env::current_exe().ok();
    let exe_str = exe
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let status = match install_channel(&exe_str) {
        InstallChannel::Brew => {
            println!("running: brew upgrade kennykankush/constant/constant");
            std::process::Command::new("brew")
                .args(["upgrade", "kennykankush/constant/constant"])
                .status()
        }
        InstallChannel::Cargo => {
            println!(
                "this constant was installed with cargo — update with:
  cargo install --git https://github.com/kennykankush/constant --locked"
            );
            return;
        }
        InstallChannel::Standalone => {
            println!("running the installer (downloads the latest release binary)…");
            std::process::Command::new("sh")
                .args([
                    "-c",
                    "curl -fsSL https://raw.githubusercontent.com/kennykankush/constant/main/scripts/install.sh | sh",
                ])
                .status()
        }
    };
    match status {
        Ok(st) if st.success() => {
            // Relaunch as the new binary with the same arguments (the path is
            // stable across both brew and installer upgrades).
            if let Some(exe) = exe {
                println!("updated — restarting constant");
                use std::os::unix::process::CommandExt;
                let err = std::process::Command::new(exe)
                    .args(std::env::args_os().skip(1))
                    .exec();
                eprintln!("couldn't restart automatically ({err}); continuing with v{current}");
            }
        }
        Ok(_) | Err(_) => {
            eprintln!("update didn't complete; continuing with v{current}");
        }
    }
}

#[derive(PartialEq, Debug)]
enum InstallChannel {
    Brew,
    Cargo,
    Standalone,
}

/// How this binary got onto the machine, judged from its own path.
fn install_channel(exe: &str) -> InstallChannel {
    if exe.contains("/Cellar/") || exe.contains("/homebrew/") || exe.contains("/linuxbrew/") {
        InstallChannel::Brew
    } else if exe.contains("/.cargo/") {
        InstallChannel::Cargo
    } else {
        InstallChannel::Standalone
    }
}

/// Resolve a `--session` argument the way a person types it. In order:
/// a path or native session id (exact, scriptable — unchanged), then a
/// conversation HANDLE from the trail (globally unambiguous by construction;
/// falls back to the conversation's latest record volume when no projection
/// lives), then a NAME. Names can be duplicated — claude and codex both
/// allow several sessions to share a title — so several matches open a
/// picker in a terminal, or list the candidates and bail in a script.
pub(crate) fn resolve_session_arg(q: &str) -> Result<PathBuf> {
    // 1. Path or native id — the exact, scriptable spelling. An AMBIGUOUS id
    // (one id in two runtimes' stores) is a refusal, not a miss: it must
    // propagate, never fall through to fuzzier matching.
    match alembic::resolve_session(Path::new(q)) {
        Ok(p) => return Ok(p),
        Err(e) if Path::new(q).is_file() || e.to_string().contains("more than one") => return Err(e),
        Err(_) => {}
    }

    // 2. Trail handle: cobalt-37 names exactly one conversation, ever.
    let convs = trail::conversations(None);
    if let Some(c) = convs.iter().find(|c| c.handle.eq_ignore_ascii_case(q)) {
        // Check for divergent vault heads BEFORE silently picking a live projection (P1-12)!
        if let Err(ambig) = resolve_record_volume_with_head(c, None, None)
            && ambig.to_string().contains("divergent lineage heads")
        {
            return Err(ambig);
        }
        if let Some(p) = c.projections.iter().max_by_key(|p| p.last_n)
            && let Ok(rt) = Runtime::parse(&p.runtime)
            && let Some((path, _)) = alembic::session_by_id(rt, &p.id)
        {
            return Ok(path);
        }
        // Every projection gone: the record volume is itself a valid carry
        // source (carry reads IR), so a packed/expired conversation still
        // carries by handle — while failing loudly if divergent lineage heads
        // require explicit `--head` disambiguation (P1-12).
        return resolve_record_volume_with_head(c, None, None).map(|(_, snap)| snap);
    }

    // 3. A name. Scan this folder first, widen to everywhere only when the
    // folder has no match (the near thing is almost always the meant thing).
    let here = std::env::current_dir().ok();
    let mut candidates = name_candidates(q, here.as_deref());
    if candidates.is_empty() {
        candidates = name_candidates(q, None);
    }
    match candidates.len() {
        0 => bail!(
            "could not resolve {} as a path, session id, handle, or name \
             (see `constant sessions`)",
            term_safe(q)
        ),
        1 => Ok(candidates.remove(0).path),
        _ => {
            // Several files, ONE conversation: projections of the same
            // conversation share its name by design (the codex copy, the
            // claude copy). The user means the conversation — its newest
            // projection wins. Real ambiguity is DIFFERENT conversations
            // (or unknown sessions) wearing one name.
            let handles: std::collections::HashSet<&str> =
                candidates.iter().filter_map(|c| c.handle()).collect();
            if handles.len() == 1 && candidates.iter().all(|c| c.handle().is_some()) {
                return Ok(candidates.remove(0).path); // newest-first order
            }
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                let heading = format!("several sessions are named \u{201c}{}\u{201d}", term_safe(q));
                match picker::pick_among(&heading, candidates)? {
                    Some(choice) => Ok(choice.path),
                    None => bail!("cancelled"),
                }
            } else {
                let a = trail::ansi();
                eprintln!("several sessions match \u{201c}{}\u{201d}:", term_safe(q));
                for c in &candidates {
                    let age = trail::ago(c.mtime_secs);
                    eprintln!(
                        "  {age:>8}  {:<9} {}  {}{}{}",
                        c.runtime.label(),
                        term_safe(&c.display()),
                        a.dim,
                        term_safe(&c.id),
                        a.reset
                    );
                }
                bail!("pick one by id: constant carry --session <id> ...");
            }
        }
    }
}

/// Sessions whose display name matches `q` (case-insensitive; exact-name
/// matches outrank contains-matches), newest first, names fully resolved
/// (this is a one-shot lookup — the per-file title reads are worth it).
fn name_candidates(q: &str, cwd: Option<&Path>) -> Vec<picker::PickEntry> {
    let ql = q.to_lowercase();
    let naming = trail::naming_index();
    let mut exact = Vec::new();
    let mut partial = Vec::new();
    for rt in [
        Runtime::Codex,
        Runtime::Claude,
        Runtime::OpenCode,
        Runtime::Antigravity,
        Runtime::Gemini,
    ] {
        for s in alembic::list_sessions(rt, cwd, false) {
            let mtime_secs = s
                .mtime
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let entry = picker::PickEntry {
                runtime: rt,
                trail: naming.get(&s.id).cloned(),
                lineage: None,
                runtime_title: s.title.filter(|t| !t.is_empty()),
                id: s.id,
                path: s.path,
                cwd: s.cwd,
                mtime_secs,
            };
            // Only REAL names participate — when display() falls back to the
            // raw id, "name matching" would just be a looser, more dangerous
            // version of the id resolution step 1 already does exactly.
            let name = entry.display();
            if name == entry.id {
                continue;
            }
            let name = name.to_lowercase();
            if name == ql {
                exact.push(entry);
            } else if name.contains(&ql) {
                partial.push(entry);
            }
        }
    }
    let mut out = if exact.is_empty() { partial } else { exact };
    out.sort_by_key(|e| std::cmp::Reverse(e.mtime_secs));
    out
}

fn run_carry(rest: &[String]) -> Result<()> {
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut session: Option<PathBuf> = None;
    let mut json = false;
    let mut dry_run = false;
    let mut debug = false;
    let mut new = false;
    let mut with_tools = false;
    let mut render_mode = alembic::render::RenderMode::Full;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut until_turn: Option<usize> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            "--render" => {
                render_mode =
                    alembic::render::RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail takes a character budget, e.g. --tail 8000")?;
                i += 2;
            }
            "--until-turn" => {
                let raw = flag_value(rest, i, "--until-turn")?;
                let k: usize = raw.parse().with_context(|| {
                    format!("--until-turn must be a positive integer, got `{raw}`")
                })?;
                if k == 0 {
                    bail!("--until-turn must be >= 1");
                }
                until_turn = Some(k);
                new = true;
                i += 2;
            }
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--to" => {
                to = Some(flag_value(rest, i, "--to")?);
                i += 2;
            }
            "--session" => {
                session = Some(PathBuf::from(flag_value(rest, i, "--session")?));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--debug" => {
                debug = true;
                i += 1;
            }
            "--new" => {
                new = true;
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    if session.is_some() && from.is_some() {
        bail!("--from cannot be combined with --session (--session selects the file directly)");
    }

    let to_raw = to.context("carry requires --to codex|claude|opencode|antigravity|<plugin>")?;
    let target_adapter = adapters::AdapterRegistry::load(false).resolve(&to_raw)?;
    let to = match target_adapter.kind {
        adapters::AdapterKind::Builtin(rt) => rt,
        adapters::AdapterKind::Acp(_) => {
            bail!(
                "`{}` is an ACP runtime (no local session store to write) — consult it with `constant ask --to {} ...`",
                target_adapter.id,
                target_adapter.id
            );
        }
        adapters::AdapterKind::Plugin(spec) => {
            if !target_adapter.capabilities.write_native {
                bail!(
                    "plugin `{}` does not advertise native write support (use `constant ask --to {}` if it supports direct ask)",
                    spec.id,
                    spec.id
                );
            }
            return run_carry_plugin(
                &spec,
                from.as_deref(),
                session.as_deref(),
                json,
                dry_run,
                with_tools,
                render_mode,
                tail_budget,
                until_turn,
            );
        }
    };

    let here = std::env::current_dir().ok();

    // Resolve the source: its path, native id, and which runtime it belongs to.
    let (src_path, src_id, from_rt) = match &session {
        Some(p) => {
            // Resolve a path, session id, handle, or name to the real file.
            let resolved = resolve_session_arg(&p.display().to_string())?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            (resolved, id, rt)
        }
        None => {
            let rt = Runtime::parse(
                from.as_deref()
                    .context("carry requires --from or --session")?,
            )?;
            let (p, id) = alembic::active_session(rt, here.as_deref(), None)
                .context("no conversation found here to carry")?;
            (p, id, rt)
        }
    };

    // Load + distill ONCE into Constant's Dry Master (full redacted messages +
    // tool traffic + receipt + source sha256 + subconscious stamp), then derive
    // the carry projection from it without thinning the record.
    // For `--render severed`, keep tool events in the intermediate projection so
    // `render_severed` can isolate genuine unresolved live errors from the Dry
    // Master even when `--with-tools` was not explicitly passed (F-014b).
    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    let keep_tools_for_proj =
        with_tools || render_mode == alembic::render::RenderMode::Severed;
    let mut distilled = alembic::project_from_dry(&dry, keep_tools_for_proj);
    if let Some(k) = until_turn {
        alembic::truncate_distilled(&mut distilled, k)?;
    }
    let root = distilled.root_name();

    // Trail: which conversation this source belongs to, the next hop number, and
    // any existing projection for the target — so repeated headless carries reuse
    // the stable pair (overwrite Constant's own projection) instead of minting a
    // new file every time, exactly like the interactive harness.
    let (conv_id, last_n, projs) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.clone().unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&distilled.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let n = last_n + 1;
    let title = trail::title(n, from_rt, &naming.name, &naming.handle);

    // Reuse the conversation's existing projection for the target (stable pair)
    // unless the caller explicitly asks for a fresh continuation or targets
    // Antigravity (which seeds a fresh resumable thread via `agy --input-format stream-json`).
    let reuse_owned = if new || to == Runtime::Antigravity {
        None
    } else {
        projs
            .iter()
            .find(|(rt, _, _)| *rt == to)
            .map(|(_, id, p)| (id.clone(), p.clone()))
            .filter(|(_, p)| !alembic::same_file(&src_path, p))
    };
    let reuse = reuse_owned
        .as_ref()
        .map(|(id, p)| (id.as_str(), p.as_path()));
    let mut mode = if to == Runtime::Antigravity {
        "direct-seed"
    } else if reuse_owned.is_some() {
        "refresh-existing"
    } else {
        "new-fork"
    };

    let receipt = distilled.receipt;
    let mut receipt_json = serde_json::to_value(receipt).unwrap_or(serde_json::Value::Null);

    if dry_run {
        if debug && !json {
            trail::print_carry_debug(&src_path, &src_id, &conv_id, &slug, from_rt, to, n, reuse);
        }
        if json {
            let mut out = serde_json::json!({
                "dry_run": true,
                "from": from_rt.label(),
                "to": to.label(),
                "render": render_mode.label(),
                "until_turn": until_turn,
                "messages": receipt.turns,
                "root": root,
                "source": src_path.display().to_string(),
                "receipt": receipt_json,
            });
            if debug {
                out["debug"] = serde_json::json!({
                    "conversation": conv_id,
                    "source_id": src_id,
                    "source_path": src_path.display().to_string(),
                    "target_runtime": to.label(),
                    "mode": mode,
                    "new": new,
                    "reuse_id": reuse_owned.as_ref().map(|(id, _)| id.as_str()),
                    "next_event": format!("t{n:02}"),
                });
            }
            println!("{out}");
        } else {
            let until_note = until_turn
                .map(|k| format!(" (rewound to turn {k})"))
                .unwrap_or_default();
            println!(
                "dry-run: would carry {} message(s) {} → {} [{}{until_note}] (root: {})",
                receipt.turns,
                from_rt.label(),
                to.label(),
                render_mode.label(),
                term_safe(root.as_deref().unwrap_or("?"))
            );
        }
        return Ok(());
    }

    if debug && !json {
        trail::print_carry_debug(&src_path, &src_id, &conv_id, &slug, from_rt, to, n, reuse);
    }
    // The record comes first: seal this hop's Dry Master (full redacted turns +
    // tools + receipt + source sha256 + subconscious stamp) BEFORE materializing
    // the native projection. A failed record never blocks the carry, but it is
    // announced — a silent gap is the one unforgivable thing.
    let snapshot = match alembic::write_snapshot_unique(&dry.session, &conv_id, n, from_rt) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("warning: record not written: {e}");
            None
        }
    };
    // Append-refresh: on a return-switch to a runtime whose projection we already
    // own, try to APPEND only the foreign segment (the turns added elsewhere while
    // it was away) to that projection, keeping its OWN turns byte-for-byte —
    // ONLY when `render_mode == Full` so explicit `--render triage|paged|severed`
    // is never silently ignored (F-017).
    let appended = if new || to == Runtime::Antigravity || render_mode != alembic::render::RenderMode::Full {
        None
    } else if let Some((rid, rpath)) = reuse_owned.as_ref() {
        let anchor = alembic::render::git_anchor(
            distilled.session.metadata.cwd.as_deref().map(Path::new),
        );
        // Propagate real errors (e.g. failed Codex SQLite registration or compensation)
        // loudly instead of silently swallowing them and falling through (`P1-18` & `R4-P1-02`)!
        alembic::append_refresh_with_codex_receipt(
            &distilled.session,
            to,
            rid,
            rpath,
            &title,
            &naming.handle,
            &naming.name,
            n,
            from_rt.label(),
            to.label(),
            anchor.as_deref(),
        )?
    } else {
        None
    };

    let (id, written, cwd, codex_receipt) = if let Some((id, written, codex_receipt)) = appended {
        mode = "append-refresh";
        let cwd = distilled.session.metadata.cwd.clone();
        (id, written, cwd, codex_receipt)
    } else {
        match render_mode {
            alembic::render::RenderMode::Full => {}
            alembic::render::RenderMode::Paged => {
                // The desk layout: the record above holds the FULL thread (the index's
                // addresses point into it); the projection gets head + index + tail.
                let anchor = alembic::render::git_anchor(
                    distilled.session.metadata.cwd.as_deref().map(Path::new),
                );
                let stats = alembic::render::render_paged(
                    &mut distilled.session,
                    &naming.handle,
                    &naming.name,
                    n,
                    from_rt.label(),
                    to.label(),
                    anchor.as_deref(),
                    tail_budget,
                );
                distilled.receipt.indexed = stats.indexed;
                receipt_json =
                    serde_json::to_value(distilled.receipt).unwrap_or(serde_json::Value::Null);
            }
            alembic::render::RenderMode::Triage => {
                // Anti-compaction desk layout: pins Turn 1 + constraint turns,
                // rescues earlier failing tool outputs, collapses bulky passing
                // tool outputs into recall pointers, and keeps the recent tail.
                let anchor = alembic::render::git_anchor(
                    distilled.session.metadata.cwd.as_deref().map(Path::new),
                );
                let stats = alembic::render::render_triage(
                    &mut distilled.session,
                    &naming.handle,
                    &naming.name,
                    n,
                    from_rt.label(),
                    to.label(),
                    anchor.as_deref(),
                    tail_budget,
                );
                distilled.receipt.indexed = stats.indexed;
                distilled.receipt.pinned = stats.pinned;
                distilled.receipt.triaged_tools = stats.triaged_tools;
                distilled.receipt.superseded_reads = stats.superseded_reads;
                distilled.receipt.resolved_errors = stats.resolved_errors;
                receipt_json =
                    serde_json::to_value(distilled.receipt).unwrap_or(serde_json::Value::Null);
            }
            alembic::render::RenderMode::Severed => {
                let anchor = alembic::render::git_anchor(
                    distilled.session.metadata.cwd.as_deref().map(Path::new),
                );
                let stats = alembic::render::render_severed(
                    &mut distilled.session,
                    &naming.handle,
                    &naming.name,
                    n,
                    from_rt.label(),
                    to.label(),
                    anchor.as_deref(),
                );
                distilled.receipt.indexed = stats.indexed;
                distilled.receipt.pinned = stats.pinned;
                distilled.receipt.triaged_tools = stats.triaged_tools;
                distilled.receipt.superseded_reads = stats.superseded_reads;
                distilled.receipt.resolved_errors = stats.resolved_errors;
                distilled.receipt.tools = 0;
                receipt_json =
                    serde_json::to_value(distilled.receipt).unwrap_or(serde_json::Value::Null);
            }
        }
        if to == Runtime::Antigravity {
            // First-class `constant carry --to antigravity` (F-016a):
            // seed a resumable `agy -r <id>` thread via stream-json in plan/sandbox
            // mode with a hard 140 KB prompt budget and zero-tool handover directive.
            let exec_dir = distilled
                .session
                .metadata
                .cwd
                .clone()
                .filter(|p| p.is_dir())
                .or_else(|| here.clone())
                .unwrap_or_else(|| PathBuf::from("."));
            let (agy_id, _resume, _ack) = ask::seed_antigravity_carry(
                &distilled.session,
                &exec_dir,
                with_tools,
                &naming.handle,
                n,
            )?;
            let agy_path = alembic::formats::antigravity::resolve_session_id(&agy_id)
                .unwrap_or_else(|_| PathBuf::from(&agy_id));
            mode = "direct-seed";
            (
                agy_id,
                agy_path,
                distilled.session.metadata.cwd.clone().or(here.clone()),
                None,
            )
        } else {
            let written = alembic::distill_write_with_codex_receipt(
                &mut distilled,
                &src_path,
                to,
                reuse,
                Some(&title),
            )?;
            // The target may refuse an in-place refresh (a live writer, codex's
            // paginated history, opencode's insert-only import) — then a fresh
            // projection was minted, and the receipt must say so.
            if reuse.is_some_and(|(rid, _)| rid != written.0) {
                mode = "new-fork";
            }
            written
        }
    };
    // Record the trail under the CONVERSATION's own cwd (carried from the source
    // session), not the directory `carry` happened to be invoked from — so
    // `constant trail` in that project shows its own threads. Fall back to the
    // invocation dir only if the session has no recorded cwd. A failed ledger
    // append is surfaced: pair-reuse depends on it.
    if let Err(e) = trail::record(&trail::CarryRow {
        n,
        conv_id: &conv_id,
        slug: &slug,
        cwd: cwd.as_deref().or(here.as_deref()),
        source_id: &src_id,
        source_path: &src_path,
        from: from_rt,
        to: to.label(),
        id: &id,
        path: &written,
        title: &title,
        mode,
        snapshot: snapshot.as_deref(),
        handle: &naming.handle,
        name: &naming.name,
        named: naming.named,
    }) {
        // Compensate ANY Codex projection (fresh, forced-fork, reused wholesale, or
        // append-refresh) back to its captured preimage on trail write failure (`R4-P1-02`)!
        if let Some(ref cr) = codex_receipt {
            if let Err(ce) = alembic::rollback_codex_materialization(cr) {
                return Err(e).context(format!(
                    "trail ledger write failed AND Codex projection rollback failed ({ce})"
                ));
            }
            return Err(e).context(
                "trail ledger write failed (Codex projection rolled back to exact preimage)",
            );
        }
        return Err(e).context("trail ledger write failed (refusing untracked carry)");
    }

    let resume = native_resume_cmd(to, &id);

    if json {
        let mut out = serde_json::json!({
            "id": &id,
            "from": from_rt.label(),
            "to": to.label(),
            "render": render_mode.label(),
            "until_turn": until_turn,
            "cwd": cwd.as_ref().map(|p| p.display().to_string()),
            "path": written.display().to_string(),
            "resume": &resume,
            "trail": &title,
            "handle": &naming.handle,
            "name": &naming.name,
            "receipt": receipt_json,
            "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
        });
        if debug {
            out["debug"] = serde_json::json!({
                "conversation": conv_id,
                "source_id": src_id,
                "source_path": src_path.display().to_string(),
                "target_runtime": to.label(),
                "mode": mode,
                "new": new,
                "target_id": &id,
                "target_path": written.display().to_string(),
                "next_event": format!("t{n:02}"),
            });
        }
        println!("{out}");
    } else {
        let a = trail::ansi();
        let color = if a.tty { trail::runtime_paint(to.label()) } else { "" };
        println!(
            "carried \u{2192} {color}{}{} session {id}  {}({title}){}",
            to.label(),
            a.reset,
            a.dim,
            a.reset
        );
        println!("{}", distilled.receipt.summary());
        if let Some(cwd) = cwd {
            println!("cwd: {}", term_safe(&cwd.display().to_string()));
        }
        println!("resume with: {resume}");
    }
    Ok(())
}

/// Auto-detect the most recently modified active session in `cwd` across all
/// readable built-in runtimes (excluding `exclude_target`), used by 1-command
/// `constant relay --to <target>`.
///
/// Compares real session `updated` timestamps via `list_sessions` BEFORE
/// touching OpenCode's export cache so stale OpenCode sessions never hijack
/// `relay`/`rescue` with `mtime = now()` (F-016).
fn auto_detect_relay_source(
    cwd: Option<&Path>,
    exclude_target: Option<Runtime>,
) -> Result<(PathBuf, String, Runtime)> {
    let candidates = [
        Runtime::Claude,
        Runtime::Codex,
        Runtime::OpenCode,
        Runtime::Antigravity,
        Runtime::Gemini,
    ];
    let mut best: Option<(std::time::SystemTime, Option<PathBuf>, String, Runtime)> = None;
    for rt in candidates {
        if Some(rt) == exclude_target {
            continue;
        }
        if rt == Runtime::OpenCode {
            let sessions = alembic::list_sessions(rt, cwd, false);
            let Some(newest) = sessions.into_iter().next() else {
                continue;
            };
            let replace = match &best {
                None => true,
                Some((best_mtime, _, _, _)) => newest.mtime > *best_mtime,
            };
            if replace {
                best = Some((newest.mtime, None, newest.id, rt));
            }
            continue;
        }
        let Some((path, id)) = alembic::active_session(rt, cwd, None) else {
            continue;
        };
        let mtime = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        let replace = match &best {
            None => true,
            Some((best_mtime, _, _, _)) => mtime > *best_mtime,
        };
        if replace {
            best = Some((mtime, Some(path), id, rt));
        }
    }
    let (_, maybe_path, id, rt) = best.context(
        "no active session found in this directory to relay from (pass `--from RT` or `--session PATH|HANDLE`)",
    )?;
    let path = match maybe_path {
        Some(p) => p,
        None => alembic::active_session(rt, cwd, None)
            .map(|(p, _)| p)
            .context("could not export newest OpenCode session")?,
    };
    Ok((path, id, rt))
}

/// `constant relay [--to] RT [--from RT | --session S] [--until-turn K]
/// [--render triage|paged|full] [--no-tools] [--tail CHARS] [--new]
/// [--exec] [--yolo] [--dry-run] [--json]`
///
/// One-command mid-task usage-cliff rescue: auto-detects your active session in
/// `cwd`, seals the unedited Dry Master, compiles a compiler-grade `--render
/// triage` projection (default) with live dirty git ground truth, and hands off
/// cleanly into the rival harness.
fn run_relay(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant relay \u{2014} 1-command mid-task quota rescue into a rival coding harness

USAGE
  constant relay [--to] RT [--from RT | --session PATH_OR_ID_OR_HANDLE]
                 [--until-turn K] [--render triage|paged|full]
                 [--no-tools] [--tail CHARS] [--new]
                 [--exec] [--yolo] [--dry-run] [--json]

WHAT IT DOES
  Hit a 5-hour usage cliff mid-refactor? `constant relay codex` auto-detects
  your most recently active session in this directory, seals the unedited Dry
  Master, runs compiler-grade `--render triage` v2 (pinning constraints,
  pruning dead-store duplicate file reads, folding resolved errors, keeping
  live failures verbatim), attaches redacted live `git status` / `diff --stat`
  ground truth, and materializes a resumable native session in the target CLI.

EXAMPLES
  constant relay codex
  constant relay claude --exec
  constant relay opencode --until-turn 18 --json
"
        );
        return Ok(());
    }

    let mut to_raw: Option<String> = None;
    let mut from: Option<String> = None;
    let mut session: Option<String> = None;
    let mut until_turn: Option<usize> = None;
    let mut render_mode = alembic::render::RenderMode::Triage;
    let mut with_tools = true;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut new = false;
    let mut exec_after = false;
    let mut yolo = false;
    let mut dry_run = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--to" => {
                to_raw = Some(flag_value(rest, i, "--to")?);
                i += 2;
            }
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--session" => {
                session = Some(flag_value(rest, i, "--session")?);
                i += 2;
            }
            "--until-turn" | "--turn" => {
                let flag = rest[i].as_str();
                let raw = flag_value(rest, i, flag)?;
                let k: usize = raw
                    .parse()
                    .with_context(|| format!("{flag} must be a positive integer, got `{raw}`"))?;
                if k == 0 {
                    bail!("{flag} must be >= 1");
                }
                until_turn = Some(k);
                new = true;
                i += 2;
            }
            "--render" => {
                render_mode =
                    alembic::render::RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--no-tools" => {
                with_tools = false;
                i += 1;
            }
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail takes a character budget, e.g. --tail 12000")?;
                i += 2;
            }
            "--new" => {
                new = true;
                i += 1;
            }
            "--exec" => {
                exec_after = true;
                i += 1;
            }
            "--yolo" => {
                yolo = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if other.starts_with('-') => bail!("unknown flag for `constant relay`: {other}"),
            other => {
                if to_raw.is_none() {
                    to_raw = Some(other.to_string());
                    i += 1;
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
    }

    if session.is_some() && from.is_some() {
        bail!("--from cannot be combined with --session");
    }
    let to_str = to_raw.context("relay requires a target runtime, e.g. `constant relay codex`")?;
    let target_adapter = adapters::AdapterRegistry::load(false).resolve(&to_str)?;
    let exclude_target = match target_adapter.kind {
        adapters::AdapterKind::Builtin(rt) => Some(rt),
        _ => None,
    };

    let here = std::env::current_dir().ok();
    let (src_path, src_id, from_rt) = match (&session, &from) {
        (Some(arg), _) => {
            let resolved = resolve_session_arg(arg)?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            (resolved, id, rt)
        }
        (None, Some(f)) => {
            let rt = Runtime::parse(f)?;
            let (p, id) = alembic::active_session(rt, here.as_deref(), None)
                .context("no active session found here for `--from` runtime")?;
            (p, id, rt)
        }
        (None, None) => auto_detect_relay_source(here.as_deref(), exclude_target)?,
    };

    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    let full_chars = alembic::render::rendered_char_size(&dry.session);
    let mut distilled = alembic::project_from_dry(&dry, with_tools);
    if let Some(k) = until_turn {
        alembic::truncate_distilled(&mut distilled, k)?;
    }

    let root = distilled.root_name();
    let (conv_id, last_n, projs) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&distilled.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let n = last_n + 1;
    let title = trail::title(n, from_rt, &naming.name, &naming.handle);
    let cwd = distilled.session.metadata.cwd.clone().or(here.clone());
    let ground_truth = alembic::render::git_live_ground_truth(cwd.as_deref());

    let anchor = alembic::render::git_anchor(cwd.as_deref());
    let to_label = target_adapter.id.as_str();
    match render_mode {
        alembic::render::RenderMode::Full => {}
        alembic::render::RenderMode::Paged => {
            let stats = alembic::render::render_paged(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                to_label,
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
        }
        alembic::render::RenderMode::Triage => {
            let stats = alembic::render::render_triage(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                to_label,
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
        }
        alembic::render::RenderMode::Severed => {
            let stats = alembic::render::render_severed(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                to_label,
                anchor.as_deref(),
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
        }
    }
    if let Some(ref gt) = ground_truth {
        alembic::render::append_live_ground_truth(&mut distilled.session, gt);
    }
    let projected_chars = alembic::render::rendered_char_size(&distilled.session);
    let saved_pct = if full_chars > 0 {
        ((full_chars.saturating_sub(projected_chars) as f64 / full_chars as f64) * 1000.0).round()
            / 10.0
    } else {
        0.0
    };

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "from": from_rt.label(),
                    "to": to_label,
                    "source_session": src_id,
                    "handle": naming.handle,
                    "render": render_mode.label(),
                    "with_tools": with_tools,
                    "until_turn": until_turn,
                    "full_chars": full_chars,
                    "projected_chars": projected_chars,
                    "saved_pct": saved_pct,
                    "live_git_attached": ground_truth.is_some(),
                    "receipt": distilled.receipt,
                }))?
            );
        } else {
            println!(
                "dry-run relay: {} \u{2192} {} ({} · render:{} · saves {:.1}% · live git: {})",
                from_rt.label(),
                to_label,
                naming.handle,
                render_mode.label(),
                saved_pct,
                if ground_truth.is_some() { "attached" } else { "none" },
            );
            println!("  {}", distilled.receipt.summary());
        }
        return Ok(());
    }

    // Seal the immutable Dry Master BEFORE materializing the target projection.
    let snapshot = match alembic::write_snapshot_unique(&dry.session, &conv_id, n, from_rt) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("warning: record not written: {e}");
            None
        }
    };

    let (target_id, target_path, resume_cmd, native_rt_for_exec) = match &target_adapter.kind {
        adapters::AdapterKind::Builtin(Runtime::Antigravity) => {
            let exec_dir = cwd
                .clone()
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| PathBuf::from("."));
            let (agy_id, resume, _ack) = ask::seed_antigravity_carry(
                &distilled.session,
                &exec_dir,
                with_tools,
                &naming.handle,
                n,
            )?;
            let agy_path = alembic::formats::antigravity::resolve_session_id(&agy_id)
                .unwrap_or_else(|_| PathBuf::from(&agy_id));
            let _ = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd.as_deref(),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: Runtime::Antigravity.label(),
                id: &agy_id,
                path: &agy_path,
                title: &title,
                mode: "direct-seed",
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            });
            (agy_id, Some(agy_path), resume, Some(Runtime::Antigravity))
        }
        adapters::AdapterKind::Acp(_) => {
            if let Some(snap) = snapshot.as_deref() {
                let _ = trail::record_snapshot(&trail::RecordRow {
                    n,
                    conv_id: &conv_id,
                    slug: &slug,
                    cwd: cwd.as_deref(),
                    source_id: &src_id,
                    source_path: &src_path,
                    from: from_rt,
                    snapshot: snap,
                    handle: &naming.handle,
                    name: &naming.name,
                    named: naming.named,
                });
            }
            let _ = index::sync_index(false);
            let ask_hint = format!(
                "constant ask --to {to_label} --session {} --render {} {} --question \"Continue from the current working tree\"",
                naming.handle,
                render_mode.label(),
                if with_tools { "--with-tools" } else { "" }
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "direct_only": true,
                        "from": from_rt.label(),
                        "to": to_label,
                        "handle": naming.handle,
                        "chapter": n,
                        "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
                        "render": render_mode.label(),
                        "full_chars": full_chars,
                        "projected_chars": projected_chars,
                        "saved_pct": saved_pct,
                        "live_git_attached": ground_truth.is_some(),
                        "receipt": distilled.receipt,
                        "resume": ask_hint,
                    }))?
                );
            } else {
                println!(
                    "sealed Dry Master {} ch{n:02} for direct target `{to_label}` (saves {:.1}%)",
                    naming.handle, saved_pct
                );
                println!("continue with: {ask_hint}");
            }
            return Ok(());
        }
        adapters::AdapterKind::Builtin(to) => {
            let reuse_owned = if new {
                None
            } else {
                projs
                    .iter()
                    .find(|(rt, _, _)| *rt == *to)
                    .map(|(_, id, path)| (id.clone(), path.clone()))
            };
            let reuse = reuse_owned
                .as_ref()
                .map(|(id, p)| (id.as_str(), p.as_path()));
            let mut mode = if reuse.is_some() { "reuse" } else { "new-fork" };
            let (id, written, _, codex_receipt) = alembic::distill_write_with_codex_receipt(
                &mut distilled,
                &src_path,
                *to,
                reuse,
                Some(&title),
            )?;
            if reuse.is_some_and(|(rid, _)| rid != id) {
                mode = "new-fork";
            }
            if let Err(e) = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd.as_deref(),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: to.label(),
                id: &id,
                path: &written,
                title: &title,
                mode,
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            }) {
                if let Some(ref cr) = codex_receipt {
                    if let Err(ce) = alembic::rollback_codex_materialization(cr) {
                        return Err(e).context(format!(
                            "trail ledger write failed AND Codex projection rollback failed ({ce})"
                        ));
                    }
                    return Err(e).context(
                        "trail ledger write failed (Codex projection rolled back to exact preimage)",
                    );
                }
                return Err(e).context("trail ledger write failed (refusing untracked carry)");
            }
            let _ = index::sync_index(false);
            let resume = native_resume_cmd(*to, &id);
            (id, Some(written), resume, Some(*to))
        }
        adapters::AdapterKind::Plugin(spec) => {
            if !target_adapter.capabilities.write_native {
                bail!(
                    "plugin `{}` does not advertise native write support (use `constant ask --to {}`)",
                    spec.id,
                    spec.id
                );
            }
            let outcome = adapters::plugin::write_session(
                spec,
                &distilled.session,
                Some(&title),
                cwd.as_deref(),
                std::time::Duration::from_secs(30),
            )?;
            let written_path = outcome
                .path
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_default();
            let _ = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd.as_deref(),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: spec.id.as_str(),
                id: &outcome.id,
                path: &written_path,
                title: &title,
                mode: "new-fork",
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            });
            let _ = index::sync_index(false);
            let resume = outcome
                .resume
                .unwrap_or_else(|| format!("{} {}", spec.id, outcome.id));
            (outcome.id, outcome.path.map(PathBuf::from), resume, None)
        }
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "id": target_id,
                "from": from_rt.label(),
                "to": to_label,
                "handle": naming.handle,
                "name": naming.name,
                "chapter": n,
                "render": render_mode.label(),
                "with_tools": with_tools,
                "until_turn": until_turn,
                "full_chars": full_chars,
                "projected_chars": projected_chars,
                "saved_pct": saved_pct,
                "live_git_attached": ground_truth.is_some(),
                "path": target_path.as_ref().map(|p| p.display().to_string()),
                "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
                "receipt": distilled.receipt,
                "resume": resume_cmd,
            }))?
        );
        return Ok(());
    }

    let a = trail::ansi();
    let color = if a.tty { trail::runtime_paint(to_label) } else { "" };
    println!(
        "relayed {} \u{2192} {color}{}{}{}  ({} · ch{n:02} · {} · saves {:.1}%)",
        from_rt.label(),
        a.bold,
        to_label,
        a.reset,
        naming.handle,
        render_mode.label(),
        saved_pct,
    );
    println!("  {}", distilled.receipt.summary());
    if ground_truth.is_some() {
        println!("  {}live git working-tree ground truth attached{}", a.dim, a.reset);
    }
    println!("resume with: {resume_cmd}");

    if exec_after && let Some(rt) = native_rt_for_exec {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let cb = rt.resume_command(&target_id, yolo);
            let argv = cb.get_argv();
            if let Some((bin, args)) = argv.split_first() {
                let mut cmd = std::process::Command::new(bin);
                cmd.args(args);
                if let Some(dir) = cwd.as_deref().filter(|d| d.is_dir()) {
                    cmd.current_dir(dir);
                }
                let err = cmd.exec();
                bail!("failed to exec `{}`: {err}", rt.bin());
            }
        }
    }
    Ok(())
}

/// `constant rescue [--to RT[:MODEL][,...]] [--from RT | --session S]
/// [--compare-severed] [--question TEXT] [--verify-cmd CMD]
/// [--no-protect-tests] [--isolate MODE] [--timeout SECS]
/// [--apply] [--dry-run] [--json]`
///
/// 1-command Severed Innie doom-loop rescue: auto-detects the freshest active
/// session in `cwd`, seals the Dry Master, strips 100% of prior assistant
/// rationalizations (`RenderMode::Severed`, or races full vs. Severed with
/// `--compare-severed`) inside an isolated git worktree behind `--protect-tests`
/// and `--verify-cmd`, and returns an apply-ready verified patch.
fn run_rescue(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "\
constant rescue \u{2014} 1-command Severed Innie doom-loop breaker (isolated worktree + tamper-proof tests)

USAGE
  constant rescue [--to RT[:MODEL][,...]] [--from RT | --session PATH_OR_ID_OR_HANDLE]
                  [--compare-severed] [--question TEXT] [--verify-cmd CMD]
                  [--no-protect-tests] [--isolate worktree|auto|readonly|none]
                  [--timeout SECS] [--apply] [--dry-run] [--json]

WHAT IT DOES
  Trapped in confirmation bias or a 3x retry loop? `constant rescue` auto-detects
  your freshest active session in `cwd`, seals the Dry Master, strips 100% of
  prior assistant rationalizations (`--render severed`, keeping only Turn 1 goal,
  constraints, live errors, and git diff), runs inside an ephemeral git worktree
  with `--protect-tests` ON by default, and hands back a verified, untampered
  patch landable via `constant apply latest --receipt` (or `--apply` immediately).

EXAMPLES
  constant rescue --verify-cmd \"cargo test\"
  constant rescue --to codex:gpt-5.4 --compare-severed --verify-cmd \"cargo test\" --json
  constant rescue --to claude:sonnet --verify-cmd \"pytest\" --apply
"
        );
        return Ok(());
    }

    let mut raw_targets: Vec<String> = Vec::new();
    let mut from: Option<String> = None;
    let mut session: Option<String> = None;
    let mut compare_severed = false;
    let mut question: Option<String> = None;
    let mut verify_cmd: Option<String> = None;
    let mut no_protect_tests = false;
    let mut isolate_override: Option<ask::IsolationMode> = None;
    let mut timeout_secs = 240u64;
    let mut apply_winner = false;
    let mut dry_run = false;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--to" | "--targets" => {
                raw_targets.push(flag_value(rest, i, &rest[i])?);
                i += 2;
            }
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--session" => {
                session = Some(flag_value(rest, i, "--session")?);
                i += 2;
            }
            "--compare-severed" => {
                compare_severed = true;
                i += 1;
            }
            "--question" | "-q" => {
                question = Some(flag_value(rest, i, &rest[i])?);
                i += 2;
            }
            "--verify-cmd" => {
                verify_cmd = Some(flag_value(rest, i, "--verify-cmd")?);
                i += 2;
            }
            "--no-protect-tests" => {
                no_protect_tests = true;
                i += 1;
            }
            "--isolate" => {
                let raw = flag_value(rest, i, "--isolate")?;
                isolate_override = Some(ask::IsolationMode::parse(&raw)?);
                i += 2;
            }
            "--timeout" => {
                timeout_secs = flag_value(rest, i, "--timeout")?.parse()?;
                i += 2;
            }
            "--apply" => {
                apply_winner = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && raw_targets.is_empty() => {
                raw_targets.push(other.to_string());
                i += 1;
            }
            other => bail!("unknown argument `{other}` for `constant rescue`"),
        }
    }

    let here = std::env::current_dir().ok();
    let (source, detected_rt, source_label) = if let Some(s) = session {
        let rt_hint = resolve_session_arg(&s)
            .ok()
            .and_then(|p| alembic::identify(&p).map(|(rt, _)| rt));
        (ask::AskSource::Session(s.clone()), rt_hint, s)
    } else if let Some(f) = from {
        let rt = Runtime::parse(&f)?;
        (ask::AskSource::From(rt), Some(rt), rt.label().to_string())
    } else {
        let (path, _id, rt) = auto_detect_relay_source(here.as_deref(), None)?;
        let p_str = path.display().to_string();
        (ask::AskSource::Session(p_str.clone()), Some(rt), p_str)
    };

    if raw_targets.is_empty() {
        let fallback_rt = match detected_rt {
            Some(Runtime::Claude) => "claude",
            Some(Runtime::Codex) => "codex",
            Some(Runtime::OpenCode) => "opencode",
            Some(Runtime::Antigravity) => "antigravity",
            _ => "claude",
        };
        raw_targets.push(fallback_rt.to_string());
    }
    let targets = ask::resolve_targets(&raw_targets)?;
    let in_git_repo = here
        .as_deref()
        .is_some_and(|cwd| engram::canonical_repo_root(cwd).join(".git").exists());
    let isolate = isolate_override.unwrap_or(if in_git_repo {
        ask::IsolationMode::Worktree
    } else {
        ask::IsolationMode::Auto
    });
    let render = if compare_severed {
        alembic::render::RenderMode::Triage
    } else {
        alembic::render::RenderMode::Severed
    };
    let protect = runs::ProtectConfig {
        protect_tests: !no_protect_tests,
        ..Default::default()
    };
    let prompt = question.unwrap_or_else(|| {
        "Solve the active blocker cleanly from ground truth without inheriting prior assumptions. Keep changes minimal and ensure verification passes.".to_string()
    });

    if dry_run {
        let target_labels: Vec<String> = targets.iter().map(|t| t.display_label()).collect();
        let preview = serde_json::json!({
            "ok": true,
            "dry_run": true,
            "source": source_label,
            "targets": target_labels,
            "render": render.label(),
            "compare_severed": compare_severed,
            "isolate": isolate.label(),
            "protect_tests": protect.protect_tests,
            "verify_cmd": verify_cmd,
            "apply": apply_winner,
            "question": prompt,
        });
        if json_out {
            println!("{}", serde_json::to_string_pretty(&preview)?);
        } else {
            println!(
                "dry-run rescue: {} -> [{}] (render:{} · compare_severed:{} · isolate:{} · protect_tests:{})",
                source_label,
                target_labels.join(", "),
                render.label(),
                compare_severed,
                isolate.label(),
                protect.protect_tests,
            );
        }
        return Ok(());
    }

    let report = ask::execute(&ask::AskRequest {
        targets,
        source,
        question: prompt,
        with_tools: true,
        render,
        compare_severed,
        tail_budget: alembic::render::TAIL_BUDGET_CHARS,
        until_turn: None,
        timeout_secs,
        isolate,
        base_commit: None,
        verify_cmd,
        verify_timeout_secs: 120,
        protect,
        ablate_files: Vec::new(),
        ephemeral_snapshot: false,
    })?;

    let applied_payload = if apply_winner {
        if let Some(run_id) = report.run_id.as_deref() {
            Some(runs::apply_run_programmatic(
                run_id,
                None,
                here.clone(),
                false,
                false,
            )?)
        } else {
            bail!("--apply requested, but rescue produced no persisted patch run");
        }
    } else {
        None
    };

    if json_out {
        let mut val = report.to_json();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("rescue".to_string(), serde_json::json!(true));
            if let Some(applied) = applied_payload {
                obj.insert("applied".to_string(), applied);
            }
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    println!(
        "severed rescue complete ({} · ch{:02} · {} arm(s))",
        report.handle,
        report.chapter,
        report.results.len()
    );
    for r in &report.results {
        let status = match &r.verify {
            Some(v) if v.tampered => "TAMPERED",
            Some(v) if v.passed => "PASS",
            Some(_) => "FAIL",
            None if r.ok => "OK",
            None => "ERR",
        };
        let files = r.files_touched.len();
        println!("  [{status:<8}] {} ({files} files touched)", r.to);
    }
    if let Some(applied) = applied_payload {
        println!(
            "applied verified rescue patch from `{}` ({})",
            applied["target"].as_str().unwrap_or(""),
            applied["run_id"].as_str().unwrap_or("")
        );
    } else if let Some(run_id) = &report.run_id {
        println!("land verified fix with: constant apply {run_id} --receipt");
    }
    Ok(())
}

/// `constant rewind` — time-travel a conversation back to Turn K (before a
/// hallucination, compaction cliff, or bad edit) and fork it fresh into one or
/// more runtimes, or consult headlessly from that exact checkpoint.
///
/// The full Dry Master is always sealed intact before any projection is sliced.
fn run_rewind(rest: &[String]) -> Result<()> {
    if rest
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        println!(
            "\
constant rewind \u{2014} time-travel a conversation back to Turn K and fork fresh

USAGE
  constant rewind <SESSION|HANDLE|PATH> --turn K
                  [--to RT[:MODEL][,RT[:MODEL]...]]
                  [--question TEXT | --question -]
                  [--with-tools] [--render full|paged|triage] [--tail CHARS]
                  [--isolate auto|worktree|readonly|none] [--pin-commit]
                  [--verify-cmd CMD] [--verify-timeout SECS]
                  [--timeout SECS] [--json] [--dry-run]

  constant rewind --from RT --turn K [--to ...] [options]

WHAT IT DOES
  Seals the full, unedited Dry Master first, then truncates the projection cleanly
  after 1-based conversational Turn K (keeping tool events attached to turns 1..=K
  and dropping everything after Turn K).

  - Without `--question` (single writable target): mints a fresh native session
    fork (never overwriting existing projections) and prints its resume command.
    When `--to` is omitted, forks into the source session's own runtime.
  - With `--question` (or multiple targets, `harness:model`, `--pin-commit`,
    `--verify-cmd`, or ask-only runtimes like `antigravity`/ACP): runs headless
    consultation from Turn K with optional worktree isolation & verification.

EXAMPLES
  constant rewind cobalt-37 --turn 6 --to claude
  constant rewind cobalt-37 --turn 6 --to codex --render triage --with-tools
  constant rewind cobalt-37 --turn 6 --to claude:opus,codex:gpt-5.4 \\
    --question \"Try a stateless approach instead\" --isolate worktree \\
    --verify-cmd \"cargo test\"
"
        );
        return Ok(());
    }

    let mut session: Option<String> = None;
    let mut from: Option<String> = None;
    let mut turn: Option<usize> = None;
    let mut raw_targets: Vec<String> = Vec::new();
    let mut question: Option<String> = None;
    let mut with_tools = false;
    let mut render = alembic::render::RenderMode::Full;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;
    let mut isolate = ask::IsolationMode::Auto;
    let mut pin_commit = false;
    let mut verify_cmd: Option<String> = None;
    let mut verify_timeout_secs = ask::DEFAULT_VERIFY_TIMEOUT_SECS;
    let mut protect = runs::ProtectConfig::default();
    let mut timeout_secs = ask::DEFAULT_TIMEOUT_SECS;
    let mut json = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--session" => {
                session = Some(flag_value(rest, i, "--session")?);
                i += 2;
            }
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--turn" | "--until-turn" => {
                let flag = rest[i].as_str();
                let raw = flag_value(rest, i, flag)?;
                let k: usize = raw
                    .parse()
                    .with_context(|| format!("{flag} must be a positive integer, got `{raw}`"))?;
                if k == 0 {
                    bail!("{flag} must be >= 1");
                }
                turn = Some(k);
                i += 2;
            }
            "--to" | "--targets" => {
                raw_targets.push(flag_value(rest, i, rest[i].as_str())?);
                i += 2;
            }
            "--question" => {
                question = Some(flag_value(rest, i, "--question")?);
                i += 2;
            }
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            "--render" => {
                render = alembic::render::RenderMode::parse(&flag_value(rest, i, "--render")?)?;
                i += 2;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail takes a character budget, e.g. --tail 8000")?;
                i += 2;
            }
            "--isolate" => {
                isolate = ask::IsolationMode::parse(&flag_value(rest, i, "--isolate")?)?;
                i += 2;
            }
            "--pin-commit" => {
                pin_commit = true;
                i += 1;
            }
            "--verify-cmd" => {
                let cmd = flag_value(rest, i, "--verify-cmd")?;
                if cmd.trim().is_empty() {
                    bail!("--verify-cmd cannot be empty");
                }
                verify_cmd = Some(cmd);
                i += 2;
            }
            "--verify-timeout" => {
                let raw = flag_value(rest, i, "--verify-timeout")?;
                verify_timeout_secs = raw.parse().with_context(|| {
                    format!("--verify-timeout must be a positive integer, got `{raw}`")
                })?;
                if verify_timeout_secs == 0 {
                    bail!("--verify-timeout must be greater than zero");
                }
                i += 2;
            }
            "--protect-tests" => {
                protect.protect_tests = true;
                i += 1;
            }
            "--protect-paths" => {
                let raw = flag_value(rest, i, "--protect-paths")?;
                for part in raw.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        protect.extra_paths.push(p.to_string());
                    }
                }
                i += 2;
            }
            "--restore-protected" => {
                protect.restore_before_verify = true;
                i += 1;
            }
            "--timeout" => {
                let raw = flag_value(rest, i, "--timeout")?;
                timeout_secs = raw
                    .parse()
                    .with_context(|| format!("--timeout must be a positive integer, got `{raw}`"))?;
                if timeout_secs == 0 {
                    bail!("--timeout must be greater than zero");
                }
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other if !other.starts_with('-') && session.is_none() => {
                session = Some(other.to_string());
                i += 1;
            }
            other => bail!("unknown flag for `constant rewind`: {other}"),
        }
    }

    if session.is_some() && from.is_some() {
        bail!("--from cannot be combined with a session argument");
    }
    if session.is_none() && from.is_none() {
        bail!("rewind requires a session/handle/path or `--from RT`");
    }
    let turn = turn.context("rewind requires `--turn K` (1-based turn to keep through)")?;

    // Resolve `--question -` from stdin when provided.
    let question = match question {
        Some(q) if q.trim() == "-" => {
            use std::io::Read;
            let mut stdin = String::new();
            std::io::stdin()
                .read_to_string(&mut stdin)
                .context("could not read --question from stdin")?;
            let trimmed = stdin.trim().to_string();
            if trimmed.is_empty() {
                bail!("--question from stdin was empty");
            }
            Some(trimmed)
        }
        Some(q) => {
            let trimmed = q.trim().to_string();
            if trimmed.is_empty() {
                bail!("--question cannot be empty");
            }
            Some(trimmed)
        }
        None => None,
    };

    // Resolve targets: when `--to` is omitted, default to the source's own runtime.
    let targets = if raw_targets.is_empty() {
        let here = std::env::current_dir().ok();
        let src_rt = if let Some(ref f) = from {
            Runtime::parse(f)?
        } else {
            let resolved = resolve_session_arg(session.as_deref().unwrap())?;
            alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?
                .0
        };
        if matches!(src_rt, Runtime::Gemini) {
            bail!(
                "gemini is a read-only legacy source — specify `--to codex|claude|opencode|antigravity`"
            );
        }
        let _ = here;
        ask::resolve_targets(&[src_rt.label().to_string()])?
    } else {
        ask::resolve_targets(&raw_targets)?
    };

    // Decide between native fork-carry mode and headless ask-rewind mode.
    let can_fork_carry = question.is_none()
        && !pin_commit
        && verify_cmd.is_none()
        && isolate == ask::IsolationMode::Auto
        && targets.len() == 1
        && targets[0].model_override.is_none()
        && targets[0].capabilities.write_native;

    if can_fork_carry {
        let mut carry_args = vec![
            "--to".to_string(),
            targets[0].id.as_str().to_string(),
            "--until-turn".to_string(),
            turn.to_string(),
            "--new".to_string(),
            "--render".to_string(),
            render.label().to_string(),
            "--tail".to_string(),
            tail_budget.to_string(),
        ];
        if let Some(s) = session {
            carry_args.push("--session".to_string());
            carry_args.push(s);
        } else if let Some(f) = from {
            carry_args.push("--from".to_string());
            carry_args.push(f);
        }
        if with_tools {
            carry_args.push("--with-tools".to_string());
        }
        if json {
            carry_args.push("--json".to_string());
        }
        if dry_run {
            carry_args.push("--dry-run".to_string());
        }
        return run_carry(&carry_args);
    }

    let question = question.context(
        "rewinding across multiple targets, with a model override, --pin-commit, --verify-cmd, or into an ask-only runtime (antigravity/ACP) requires `--question TEXT`",
    )?;

    let source = match (session, from) {
        (Some(s), None) => ask::AskSource::Session(s),
        (None, Some(f)) => ask::AskSource::From(Runtime::parse(&f)?),
        _ => unreachable!(),
    };

    // Resolve recorded git_commit when `--pin-commit` is requested.
    let (base_commit, effective_isolate) = if pin_commit {
        let here = std::env::current_dir().ok();
        let (src_path, from_rt) = match &source {
            ask::AskSource::Session(s) => {
                let resolved = resolve_session_arg(s)?;
                let (rt, _) = alembic::identify(&resolved)
                    .with_context(|| format!("could not identify session {}", resolved.display()))?;
                (resolved, rt)
            }
            ask::AskSource::From(rt) => {
                let (p, _) = alembic::active_session(*rt, here.as_deref(), None)
                    .context("no conversation found here to rewind")?;
                (p, *rt)
            }
        };
        let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
        let commit = alembic::dry_record_meta(&dry.session)
            .and_then(|m| m.subconscious.git_commit)
            .context("--pin-commit requested, but this session has no recorded `git_commit` in its Dry Master metadata")?;
        let iso = if isolate == ask::IsolationMode::Auto {
            ask::IsolationMode::Worktree
        } else {
            isolate
        };
        (Some(commit), iso)
    } else {
        (None, isolate)
    };

    let req = ask::AskRequest {
        targets,
        source,
        question,
        with_tools,
        render,
        compare_severed: false,
        tail_budget,
        until_turn: Some(turn),
        timeout_secs,
        isolate: effective_isolate,
        base_commit,
        verify_cmd,
        verify_timeout_secs,
        protect,
        ablate_files: Vec::new(),
        ephemeral_snapshot: false,
    };

    if dry_run {
        return ask::emit_dry_run(&req, json);
    }
    let report = ask::execute(&req)?;
    ask::emit_report(&report, json)
}

fn run_export(rest: &[String]) -> Result<()> {
    let mut from: Option<String> = None;
    let mut session: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--session" => {
                session = Some(PathBuf::from(flag_value(rest, i, "--session")?));
                i += 2;
            }
            "--out" => {
                out = Some(PathBuf::from(flag_value(rest, i, "--out")?));
                i += 2;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    if session.is_some() && from.is_some() {
        bail!("--from cannot be combined with --session (--session selects the file directly)");
    }

    let here = std::env::current_dir().ok();
    let src_path = match (&session, &from) {
        // Resolve --session (path OR session id) to the real file, so export_ir
        // and the same-file guard both operate on the actual path.
        (Some(p), _) => alembic::resolve_session(p)?,
        (None, Some(f)) => {
            let rt = Runtime::parse(f)?;
            alembic::active_session(rt, here.as_deref(), None)
                .context("no conversation found here to export")?
                .0
        }
        (None, None) => bail!("export requires --from or --session"),
    };

    let (ir, messages) = alembic::export_ir(&src_path)?;
    match out {
        Some(path) => {
            if alembic::same_file(&src_path, &path) {
                bail!(
                    "refusing to overwrite the source session at {}",
                    term_safe(&path.display().to_string())
                );
            }
            std::fs::write(&path, ir)
                .with_context(|| format!("failed to write {}", path.display()))?;
            println!(
                "exported {messages} message(s) → {}",
                term_safe(&path.display().to_string())
            );
        }
        // Raw IR to stdout — pipe/redirect-friendly.
        None => println!("{ir}"),
    }
    Ok(())
}

fn run_trail(rest: &[String]) -> Result<()> {
    let mut all = false;
    let mut events = false;
    let mut full = false;
    let mut plain = false;
    for arg in rest {
        match arg.as_str() {
            "--all" => all = true,
            "--events" => events = true,
            "--full" => full = true,
            "--plain" => plain = true,
            other => bail!("unknown flag: {other}"),
        }
    }
    let cwd = if all {
        None
    } else {
        std::env::current_dir().ok()
    };
    if events {
        return trail::print_events(cwd.as_deref());
    }
    if full {
        return trail::print_full(cwd.as_deref());
    }
    // In a terminal the trail is a place, not a printout: the explorer zooms
    // conversations → chapters → filed turns. Piped output (and --plain)
    // keeps the card view for scripts and quick glances.
    if !plain && tui::interactive() {
        return match explorer::explore(cwd)? {
            // Handles are globally unambiguous, and the explorer's everywhere
            // scope can pick a conversation from any folder — resume unscoped.
            Some(handle) => run_resume_cmd(&[handle, "--all".to_string()]),
            None => Ok(()),
        };
    }
    trail::print(cwd.as_deref())
}

/// `constant resume [QUERY]` — re-host a conversation from the trail: pick its
/// latest projection and open it live in the harness (identity declared from
/// birth, no filesystem detection). If every projection is gone, reprint one
/// from the latest record volume first. Without a TTY, prints the native
/// resume command instead so it stays scriptable.
fn run_resume_cmd(rest: &[String]) -> Result<()> {
    use std::io::IsTerminal;

    let mut query: Option<String> = None;
    let mut runtime_in: Option<Runtime> = None;
    let mut all = false;
    let mut list = false;
    let mut with_tools = false;
    let mut bar = true;
    let mut render: Option<bool> = None;
    let mut yolo = false;
    let mut prefix_str = std::env::var("CONSTANT_PREFIX").unwrap_or_else(|_| "C-b".to_string());

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--with-tools" => {
                with_tools = true;
                i += 1;
            }
            // EXTREMELY DANGEROUS, explicit opt-in — see run_host's --yolo.
            "--yolo" => {
                yolo = true;
                i += 1;
            }
            "--render" => {
                render = match flag_value(rest, i, "--render")?.as_str() {
                    "paged" => Some(true),
                    "full" => Some(false),
                    other => bail!("unknown render mode: {other} (full|paged)"),
                };
                i += 2;
            }
            "--no-bar" => {
                bar = false;
                i += 1;
            }
            "--in" => {
                runtime_in = Some(Runtime::parse(&flag_value(rest, i, "--in")?)?);
                i += 2;
            }
            "--all" => {
                all = true;
                i += 1;
            }
            "--list" => {
                list = true;
                i += 1;
            }
            "--prefix" | "-p" => {
                prefix_str = flag_value(rest, i, "--prefix")?;
                i += 2;
            }
            s if !s.starts_with('-') => {
                if query.is_some() {
                    bail!("resume takes one query (slug or conversation id)");
                }
                query = Some(s.to_string());
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    let cwd = if all {
        None
    } else {
        std::env::current_dir().ok()
    };
    // No query, interactive terminal → the picker: every session in scope,
    // type-to-search, Enter wakes it hosted. (Non-TTY and explicit queries
    // keep the scriptable paths below.)
    if query.is_none()
        && !list
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        let Some(choice) = picker::pick(cwd.clone())? else {
            return Ok(());
        };
        let (prefix_byte, prefix_label) = host::parse_prefix(&prefix_str)?;
        maybe_offer_update();
        return host::run(
            choice.runtime,
            Some(&choice.id),
            with_tools,
            bar,
            render,
            prefix_byte,
            prefix_label,
            yolo,
        );
    }

    let convs = trail::conversations(cwd.as_deref());
    if convs.is_empty() {
        let scope = if all {
            String::new()
        } else {
            " here (try --all)".to_string()
        };
        bail!("no conversations in the trail{scope} — start one with `constant host`");
    }

    if list {
        print_resume_list(&convs);
        return Ok(());
    }

    // Pick the conversation: newest when no query; else match slug substring
    // or conversation-id prefix.
    let matches: Vec<&trail::ConversationView> = match &query {
        None => vec![&convs[0]],
        Some(q) => {
            let ql = q.to_lowercase();
            // Exact handle match is unambiguous by construction — short-circuit.
            if let Some(exact) = convs.iter().find(|c| c.handle == ql) {
                vec![exact]
            } else {
                convs
                    .iter()
                    .filter(|c| {
                        c.slug.to_lowercase().contains(&ql)
                            || c.name.to_lowercase().contains(&ql)
                            || c.handle.starts_with(ql.as_str())
                            || c.conversation.starts_with(q.as_str())
                    })
                    .collect()
            }
        }
    };
    let conv = match matches.len() {
        0 => {
            print_resume_list(&convs);
            bail!(
                "no conversation matches `{}`",
                term_safe(query.as_deref().unwrap_or(""))
            );
        }
        1 => matches[0],
        _ => {
            println!("`{}` is ambiguous:", term_safe(query.as_deref().unwrap_or("")));
            for c in &matches {
                println!("  {}  {}", term_safe(&c.handle), term_safe(&c.name));
            }
            bail!("narrow the query (handles are always unambiguous)");
        }
    };

    // Even when a live projection exists, refuse ambiguous divergent peer heads (P1-12)!
    if let Err(ambig) = resolve_record_volume_with_head(conv, None, None)
        && ambig.to_string().contains("divergent lineage heads")
    {
        return Err(ambig);
    }

    // Pick the projection: the requested runtime, else the latest hop's target.
    let projection = match runtime_in {
        Some(rt) => conv.projections.iter().find(|p| p.runtime == rt.label()),
        None => conv.projections.iter().max_by_key(|p| p.last_n),
    };

    let (rt, id, note) = match projection {
        Some(p) => (Runtime::parse(&p.runtime)?, p.id.clone(), None),
        None => {
            // Lost-record doctrine: every live projection is gone — reprint a
            // fresh one from the conversation's unambiguous record volume head (P1-12).
            let (_, snap) = resolve_record_volume_with_head(conv, None, None).with_context(|| {
                format!(
                    "`{}` has no live projection and no unambiguous record volume to restore from",
                    conv.slug
                )
            })?;
            let restored = restore_session(&snap, runtime_in)?;
            let note = format!(
                "projection missing — restored from the record ({})",
                restored.receipt.summary()
            );
            (restored.to, restored.id, Some(note))
        }
    };

    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        if let Some(n) = &note {
            println!("{}", term_safe(n));
        }
        println!(
            "conversation: {}  {}",
            term_safe(&conv.handle),
            term_safe(&conv.name)
        );
        println!(
            "not a terminal — resume manually with: {}",
            native_resume_cmd(rt, &id)
        );
        return Ok(());
    }

    let (prefix_byte, prefix_label) = host::parse_prefix(&prefix_str)?;
    if let Some(n) = &note {
        println!("{n}");
    }
    maybe_offer_update();
    host::run(rt, Some(&id), with_tools, bar, render, prefix_byte, prefix_label, yolo)
}

fn print_resume_list(convs: &[trail::ConversationView]) {
    let a = trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    println!("{dim}resumable conversations (newest first){reset}");
    let handle_w = convs
        .iter()
        .map(|c| c.handle.chars().count())
        .max()
        .unwrap_or(8)
        .max(8);
    for c in convs {
        let lives_in = if c.projections.is_empty() {
            format!("{dim}record only{reset}")
        } else {
            c.projections
                .iter()
                .map(|p| {
                    let color = if a.tty { trail::runtime_paint(&p.runtime) } else { "" };
                    format!("{color}{}{reset}", term_safe(&p.runtime))
                })
                .collect::<Vec<_>>()
                .join(&format!("{dim}\u{b7}{reset}"))
        };
        println!(
            "  {bold}{:<42}{reset} {dim}{:<handle_w$}{reset} {}  {dim}{}{reset}",
            trail::clip(&term_safe(&c.name), 40),
            term_safe(&c.handle),
            lives_in,
            trail::ago(c.last_ts)
        );
        println!("  {dim}{:<handle_w$} \u{21b3} constant resume {}{reset}", "", term_safe(&c.handle));
    }
}

/// `constant ps` — every agent CLI process alive on this machine right now:
/// runtime, uptime, the conversation it holds (when the ledger knows it), and
/// how to get back in. Read-only.
/// `constant rename [--of HANDLE] NEW NAME…` — explicitly name a conversation.
/// An explicit rename locks the title (auto-naming stops). Native pickers are
/// re-stamped for claude/codex projections; opencode picks it up at the next
/// carry.
fn run_rename(rest: &[String]) -> Result<()> {
    let mut of: Option<String> = None;
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--of" => {
                of = Some(flag_value(rest, i, "--of")?);
                i += 2;
            }
            w => {
                words.push(w.to_string());
                i += 1;
            }
        }
    }
    let new_name = words.join(" ");
    if new_name.trim().is_empty() {
        bail!("rename needs the new name: constant rename [--of HANDLE] my new name");
    }

    let here = std::env::current_dir().ok();
    // Target: explicit handle, else the newest conversation here.
    let all = trail::conversations(None);
    let conv = match &of {
        Some(h) => all
            .iter()
            .find(|c| c.handle == *h)
            .with_context(|| format!("no conversation with handle {h}"))?,
        None => {
            let scoped = trail::conversations(here.as_deref());
            let Some(first) = scoped.first() else {
                bail!("no conversation here to rename (try --of HANDLE; see `constant trail --all`)");
            };
            all.iter()
                .find(|c| c.conversation == first.conversation)
                .with_context(|| format!("conversation {} missing from the ledger", first.handle))?
        }
    };

    trail::record_rename(&conv.conversation, &conv.handle, &new_name, here.as_deref())?;

    // Re-stamp the conversation's current projections in native pickers.
    let stamp = format!("{new_name} \u{b7} {}", conv.handle);
    for p in &conv.projections {
        if let Ok(rt) = Runtime::parse(&p.runtime)
            && let Some((path, _)) = alembic::session_by_id(rt, &p.id)
        {
            let _ = alembic::restamp_title(rt, &p.id, &path, &stamp);
        }
    }

    println!(
        "renamed: {}  \u{201c}{}\u{201d}",
        term_safe(&conv.handle),
        term_safe(&new_name)
    );
    println!("(the name is now locked to your words; auto-naming stops)");
    Ok(())
}

/// `constant pack HANDLE [--out FILE]` — bundle a conversation (its ledger
/// rows + every record volume) into one portable file. The conversation
/// crosses machines: `constant unpack` on the other side, then
/// `constant resume <handle>` reprints it from the record.
fn run_pack(rest: &[String]) -> Result<()> {
    let mut query: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--out" => {
                out_path = Some(PathBuf::from(flag_value(rest, i, "--out")?));
                i += 2;
            }
            s if !s.starts_with("--") => {
                if query.is_some() {
                    bail!("pack takes one conversation handle");
                }
                query = Some(s.to_string());
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }
    let q = query.context("pack needs a conversation handle (see `constant trail --all`)")?;

    let convs = trail::conversations(None);
    let conv = convs
        .iter()
        .find(|c| c.handle == q)
        .or_else(|| convs.iter().find(|c| c.conversation == q))
        .with_context(|| format!("no conversation with handle {q} (see `constant trail --all`)"))?;

    let rows = trail::raw_rows(&conv.conversation);
    if rows.is_empty() {
        bail!("nothing recorded for {q} yet — packs carry the ledger + record volumes");
    }

    // Volumes: every record file the rows reference that lives strictly inside
    // `~/.constant/snapshots/` and still exists (F-007 vault containment).
    let vault_root = trail::vault_dir_path("x")
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)));
    let mut volumes = serde_json::Map::new();
    for line in &rows {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(snap) = v.get("snapshot").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let path = Path::new(snap);
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if volumes.contains_key(fname) || !path.exists() {
            continue;
        }
        // Refuse to read arbitrary files outside `~/.constant/snapshots/`.
        let canon = std::fs::canonicalize(path)
            .with_context(|| format!("failed to resolve record volume {}", path.display()))?;
        if let Some(vr) = vault_root.as_deref()
            && !canon.starts_with(vr)
        {
            bail!(
                "refusing to pack snapshot outside record vault: {}",
                term_safe(&path.display().to_string())
            );
        }
        let text = std::fs::read_to_string(&canon)
            .with_context(|| format!("failed to read record volume {}", canon.display()))?;
        let vol: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("record volume {} is not valid JSON", canon.display()))?;
        volumes.insert(fname.to_string(), vol);
    }

    let doc = serde_json::json!({
        "constant_pack": 1,
        "packed_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "conversation": conv.conversation,
        "handle": conv.handle,
        "name": conv.name,
        "rows": rows,
        "volumes": volumes,
    });

    let safe_handle = trail::safe_dir_component(&conv.handle);
    let out_path =
        out_path.unwrap_or_else(|| PathBuf::from(format!("{safe_handle}.constant-pack.json")));
    if out_path.exists() {
        bail!(
            "refusing to overwrite {} — pick another --out",
            term_safe(&out_path.display().to_string())
        );
    }
    {
        use std::io::Write;
        let tmp = alembic::formats::tmp_sibling(&out_path);
        let mut guard = alembic::formats::TmpCleanup::new(&tmp);
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        f.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &out_path)
            .with_context(|| format!("failed to move {} into place", out_path.display()))?;
        guard.keep();
        alembic::formats::sync_parent_dir(&out_path);
    }

    let n_vols = doc["volumes"].as_object().map(|m| m.len()).unwrap_or(0);
    println!(
        "packed {} \u{b7} {}  ({} ledger rows, {} record volumes)",
        term_safe(&conv.handle),
        term_safe(&conv.name),
        doc["rows"].as_array().map(|a| a.len()).unwrap_or(0),
        n_vols,
    );
    println!("\u{2192} {}", term_safe(&out_path.display().to_string()));
    println!("on the other machine: constant unpack {}", term_safe(&out_path.display().to_string()));
    println!("                      constant resume {}", term_safe(&conv.handle));
    Ok(())
}

/// `constant unpack FILE` — import a packed conversation: volumes land in the
/// local vault (never overwriting existing ones — volumes are immutable),
/// ledger rows append idempotently with snapshot paths rewritten, and the
/// handle re-mints if the local registry already gave it to someone else.
fn run_unpack(rest: &[String]) -> Result<()> {
    let file = rest
        .iter()
        .find(|a| !a.starts_with("--"))
        .context("unpack needs a pack file: constant unpack <file>")?;
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("failed to read {file}"))?;
    let doc: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("{file} is not a pack file"))?;
    if doc.get("constant_pack").and_then(serde_json::Value::as_u64) != Some(1) {
        bail!("{file} is not a constant pack (or a newer pack version this build can't read)");
    }
    let conv_id = doc
        .get("conversation")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .context("pack missing conversation id")?;
    if let Some(pack_handle) = doc.get("handle").and_then(serde_json::Value::as_str)
        && !trail::is_valid_handle(pack_handle)
    {
        bail!(
            "pack contains hostile or invalid handle: {}",
            term_safe(pack_handle)
        );
    }

    // Require a valid `"rows"` array (reject malformed/empty packs or hostile
    // payloads using mismatched keys before writing anything into the vault, F-007).
    let raw_rows_arr = doc
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .context("pack missing required `rows` array")?;
    if raw_rows_arr.is_empty() {
        bail!("pack contains zero ledger rows");
    }
    let rows: Vec<String> = raw_rows_arr
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .context("pack `rows` must contain JSONL strings")
        })
        .collect::<Result<Vec<_>>>()?;

    // Pre-validate every volume filename and verify all row snapshot references
    // exist inside the pack's `volumes` map BEFORE writing any file to disk!
    let vols_map = doc
        .get("volumes")
        .and_then(serde_json::Value::as_object)
        .context("pack missing required `volumes` object")?;
    let mut parsed_vols: Vec<(String, alembic::ir::UniversalSession)> = Vec::new();
    for (fname, vol) in vols_map {
        if fname.is_empty()
            || fname.starts_with('.')
            || !fname.ends_with(".json")
            || fname.contains('/')
            || fname.contains('\\')
            || fname.contains("..")
            || fname.contains('\0')
        {
            bail!("pack volume has a hostile filename: {}", term_safe(fname));
        }
        // A volume must BE a neutral IR session — validated by parsing.
        let session: alembic::ir::UniversalSession = serde_json::from_value(vol.clone())
            .with_context(|| format!("pack volume {fname} is not valid IR"))?;
        parsed_vols.push((fname.clone(), session));
    }
    for line in &rows {
        let v: serde_json::Value = serde_json::from_str(line)
            .with_context(|| "pack contains invalid JSON ledger row")?;
        if let Some(h) = v.get("handle").and_then(serde_json::Value::as_str)
            && !trail::is_valid_handle(h)
        {
            bail!("pack row contains hostile handle: {}", term_safe(h));
        }
        if let Some(old_snap) = v.get("snapshot").and_then(serde_json::Value::as_str)
            && !old_snap.trim().is_empty()
        {
            let fname = Path::new(old_snap)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if !vols_map.contains_key(fname) {
                bail!(
                    "pack row references snapshot `{}` missing from `volumes`",
                    term_safe(old_snap)
                );
            }
        }
    }

    // Check durable purge tombstones before importing any volumes or rows so
    // previously purged conversations never resurrect from stale pack files!
    let pack_handle = doc.get("handle").and_then(serde_json::Value::as_str);
    let tomb = brain::tombstone::TombstoneIndex::load()?;
    if tomb.is_volume_suppressed(None, None, Some(conv_id), pack_handle) {
        bail!(
            "pack `{}` ({}) is suppressed by a durable purge tombstone on this machine",
            term_safe(pack_handle.unwrap_or(conv_id)),
            term_safe(conv_id),
        );
    }

    // Volumes first (record before ledger — same law as carries).
    let vault = trail::vault_dir(conv_id).context("HOME is not set")?;
    let mut volume_paths: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    let mut vols_written = 0usize;
    let mut vols_kept = 0usize;
    for (fname, session) in parsed_vols {
        let incoming_bytes = serde_json::to_vec_pretty(&session)?;
        let incoming_sha = alembic::sha256::hex_bytes(&incoming_bytes);
        let mut target = vault.join(&fname);
        if target.exists() {
            let local_sha = alembic::sha256::hex_file(&target).unwrap_or_default();
            if local_sha == incoming_sha {
                vols_kept += 1;
            } else {
                // Divergent same-named volume from another machine: preserve BOTH heads!
                let stem = fname.strip_suffix(".json").unwrap_or(&fname);
                let short: String = incoming_sha.chars().take(8).collect();
                target = vault.join(format!("{stem}-{short}.json"));
                if !target.exists() {
                    alembic::write_snapshot(&session, &target)?;
                    vols_written += 1;
                } else {
                    vols_kept += 1;
                }
            }
        } else {
            alembic::write_snapshot(&session, &target)?;
            vols_written += 1;
        }
        volume_paths.insert(fname, target);
    }

    let summary = trail::import_rows(conv_id, &rows, &volume_paths)?;

    println!(
        "unpacked {} \u{b7} {}",
        term_safe(&summary.handle),
        term_safe(doc.get("name").and_then(serde_json::Value::as_str).unwrap_or("conversation")),
    );
    println!(
        "  ledger: {} rows added, {} already present \u{b7} volumes: {} written, {} kept",
        summary.rows_added, summary.rows_skipped, vols_written, vols_kept
    );
    if summary.rehandled {
        println!(
            "  note: the packed handle was taken here \u{2192} re-minted as {}",
            term_safe(&summary.handle)
        );
    }
    println!("wake it: constant resume {}", term_safe(&summary.handle));
    Ok(())
}

fn run_ps(rest: &[String]) -> Result<()> {
    let mut json = false;
    let mut deep = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            "--deep" => deep = true,
            other => bail!("unknown flag: {other}"),
        }
    }

    let agents = live::census();

    // --deep joins each live process to the trail: which chapter of the thread
    // it holds, and whether two live agents are unknowingly on the SAME
    // conversation (a silent double-booking). Indexes built once, only on --deep.
    let naming = deep.then(trail::naming_index).unwrap_or_default();
    let lineage = deep.then(trail::lineage_index).unwrap_or_default();
    let mut live_by_handle: std::collections::HashMap<String, Vec<i32>> =
        std::collections::HashMap::new();
    if deep {
        for a in &agents {
            if let Some((_, handle, _)) = a.session_id.as_deref().and_then(|id| naming.get(id)) {
                live_by_handle.entry(handle.clone()).or_default().push(a.pid);
            }
        }
    }
    let chapter_of = |id: Option<&str>| -> Option<String> { id.and_then(|id| lineage.get(id)).cloned() };
    let shared_with = |id: Option<&str>, pid: i32| -> Vec<i32> {
        id.and_then(|id| naming.get(id))
            .and_then(|(_, h, _)| live_by_handle.get(h))
            .map(|pids| pids.iter().copied().filter(|p| *p != pid).collect())
            .unwrap_or_default()
    };

    if json {
        let arr: Vec<_> = agents
            .iter()
            .map(|a| {
                let conversation = a.session_id.as_deref().and_then(trail::label_for_session);
                let mut obj = serde_json::json!({
                    "runtime": a.runtime.label(),
                    "pid": a.pid,
                    "up": a.up,
                    "session": a.session_id,
                    "conversation": conversation,
                    "cwd": a.cwd,
                    "resume": a.session_id.as_deref().map(|id| native_resume_cmd(a.runtime, id)),
                });
                if deep {
                    obj["chapter"] = serde_json::json!(chapter_of(a.session_id.as_deref()));
                    obj["shared_with"] =
                        serde_json::json!(shared_with(a.session_id.as_deref(), a.pid));
                }
                obj
            })
            .collect();
        println!("{}", serde_json::Value::Array(arr));
        return Ok(());
    }

    if agents.is_empty() {
        println!("no live agent sessions");
        return Ok(());
    }

    let a_style = trail::ansi();
    let (dim, bold, reset) = (a_style.dim, a_style.bold, a_style.reset);
    println!("{dim}{} live agent session{}{reset}", agents.len(), if agents.len() == 1 { "" } else { "s" });
    println!();
    let home = std::env::var("HOME").unwrap_or_default();
    for a in &agents {
        let color = if a_style.tty {
            trail::runtime_paint(a.runtime.label())
        } else {
            ""
        };
        // Pad BEFORE styling: escape codes inside a width spec break columns.
        let raw_label = a
            .session_id
            .as_deref()
            .and_then(trail::naming_parts_for_session)
            .map(|(n, h, _)| term_safe(&trail::clip(&format!("{n} \u{b7} {h}"), 44)));
        let conversation = match &raw_label {
            Some(l) => format!("{bold}{:<44}{reset}", l),
            None => format!("{dim}{:<44}{reset}", "\u{2014}"),
        };
        let session = a
            .session_id
            .as_deref()
            .map(|id| {
                let head: String = id.chars().take(8).collect();
                format!("{head}\u{2026}")
            })
            .unwrap_or_else(|| "fresh".to_string());
        let cwd = a
            .cwd
            .as_deref()
            .map(|c| {
                if !home.is_empty() && c.starts_with(&home) {
                    format!("~{}", &c[home.len()..])
                } else {
                    c.to_string()
                }
            })
            .unwrap_or_default();
        let mut extra = String::new();
        if deep {
            if let Some(ch) = chapter_of(a.session_id.as_deref()) {
                extra.push_str(&format!("  {dim}{}{reset}", term_safe(&ch)));
            }
            let shared = shared_with(a.session_id.as_deref(), a.pid);
            if !shared.is_empty() {
                let pids = shared.iter().map(i32::to_string).collect::<Vec<_>>().join(",");
                extra.push_str(&format!("  {bold}\u{26a0} shared w/ pid {pids}{reset}"));
            }
        }
        println!(
            "  {color}{:<9}{reset} {dim}{:>12}{reset}  {dim}{:<10}{reset} {conversation} {dim}{}{reset}{extra}",
            a.runtime.label(),
            term_safe(&a.up),
            term_safe(&session),
            term_safe(&cwd),
        );
    }
    println!();
    if deep {
        let booked = live_by_handle.values().filter(|p| p.len() > 1).count();
        if booked > 0 {
            println!(
                "{dim}\u{26a0} {booked} conversation{} held by more than one live agent \u{2014} \
                 they ping-pong the same projections silently{reset}",
                if booked == 1 { "" } else { "s" }
            );
            println!();
        }
    }
    println!(
        "resume any of them: constant resume <conversation>, or the native command via `constant ps --json`"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_carry_plugin(
    spec: &adapters::PluginSpec,
    from: Option<&str>,
    session: Option<&Path>,
    json: bool,
    dry_run: bool,
    with_tools: bool,
    render_mode: alembic::render::RenderMode,
    tail_budget: usize,
    until_turn: Option<usize>,
) -> Result<()> {
    let here = std::env::current_dir().ok();
    let (src_path, src_id, from_rt) = match session {
        Some(p) => {
            let resolved = resolve_session_arg(&p.display().to_string())?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            (resolved, id, rt)
        }
        None => {
            let rt = Runtime::parse(from.context("carry requires --from or --session")?)?;
            let (p, id) = alembic::active_session(rt, here.as_deref(), None)
                .context("no conversation found here to carry")?;
            (p, id, rt)
        }
    };

    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    let mut distilled = alembic::project_from_dry(&dry, with_tools);
    if let Some(k) = until_turn {
        alembic::truncate_distilled(&mut distilled, k)?;
    }
    let root = distilled.root_name();

    let (conv_id, last_n, _) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.clone().unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&distilled.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let n = last_n + 1;
    let title = trail::title(n, from_rt, &naming.name, &naming.handle);

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "from": from_rt.label(),
                    "to": spec.id.as_str(),
                    "adapter_kind": "plugin",
                    "render": render_mode.label(),
                    "until_turn": until_turn,
                    "messages": distilled.receipt.turns,
                    "root": root,
                    "source": src_path.display().to_string(),
                    "receipt": distilled.receipt,
                })
            );
        } else {
            println!(
                "dry-run: would carry {} message(s) {} \u{2192} {} via plugin {} [{}] (root: {})",
                distilled.receipt.turns,
                from_rt.label(),
                spec.id,
                spec.executable.display(),
                render_mode.label(),
                term_safe(root.as_deref().unwrap_or("?")),
            );
        }
        return Ok(());
    }

    let snapshot = match alembic::write_snapshot_unique(&dry.session, &conv_id, n, from_rt) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("warning: record not written: {e}");
            None
        }
    };

    match render_mode {
        alembic::render::RenderMode::Full => {}
        alembic::render::RenderMode::Paged => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_paged(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                spec.id.as_str(),
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
        }
        alembic::render::RenderMode::Triage => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_triage(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                spec.id.as_str(),
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
        }
        alembic::render::RenderMode::Severed => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_severed(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                spec.id.as_str(),
                anchor.as_deref(),
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
        }
    }

    let cwd = distilled.session.metadata.cwd.clone().or(here.clone());
    let outcome = adapters::plugin::write_session(
        spec,
        &distilled.session,
        Some(&title),
        cwd.as_deref(),
        std::time::Duration::from_secs(60),
    )?;
    let written_path = outcome.path.clone().unwrap_or_default();
    let resume = outcome
        .resume
        .clone()
        .unwrap_or_else(|| format!("{} resume {}", spec.id, outcome.id));

    if let Err(e) = trail::record(&trail::CarryRow {
        n,
        conv_id: &conv_id,
        slug: &slug,
        cwd: cwd.as_deref(),
        source_id: &src_id,
        source_path: &src_path,
        from: from_rt,
        to: spec.id.as_str(),
        id: &outcome.id,
        path: Path::new(&written_path),
        title: &title,
        mode: "plugin-write",
        snapshot: snapshot.as_deref(),
        handle: &naming.handle,
        name: &naming.name,
        named: naming.named,
    }) {
        eprintln!("warning: trail ledger write failed: {e}");
    }

    if json {
        println!(
            "{}",
            serde_json::json!({
                "id": outcome.id,
                "from": from_rt.label(),
                "to": spec.id.as_str(),
                "adapter_kind": "plugin",
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "path": written_path,
                "resume": resume,
                "trail": title,
                "handle": naming.handle,
                "name": naming.name,
                "receipt": distilled.receipt,
                "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
            })
        );
    } else {
        let a = trail::ansi();
        println!(
            "carried \u{2192} {} session {}  {}({} \u{b7} ch{n:02}){}",
            spec.id,
            term_safe(&outcome.id),
            a.dim,
            term_safe(&naming.handle),
            a.reset,
        );
        println!("  {}{}{}", a.dim, distilled.receipt.summary(), a.reset);
        println!("  resume with: {}", term_safe(&resume));
    }
    Ok(())
}

/// `constant runtimes [--json]` — list every runtime adapter available to
/// Constant across all three tiers: built-ins, configured ACP agents
/// (`~/.constant/runtimes.json`), and external `constant-adapter-*` plugins.
fn run_runtimes(rest: &[String]) -> Result<()> {
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            other => bail!("unknown flag: {other}"),
        }
    }

    let registry = adapters::AdapterRegistry::load(true);
    if json {
        let rows: Vec<_> = registry
            .all()
            .iter()
            .map(|e| {
                serde_json::json!({
                    "name": e.id.as_str(),
                    "kind": e.kind.label(),
                    "version": e.version,
                    "capabilities": e.capabilities,
                    "detail": e.detail,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "config": adapters::runtimes_config_path().map(|p| p.display().to_string()),
                "runtimes": rows,
            })
        );
        return Ok(());
    }

    let a = trail::ansi();
    println!("{}constant runtimes{}\n", a.bold, a.reset);
    for e in registry.all() {
        let caps = e.capabilities.labels().join(", ");
        let ver = e
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        println!(
            "  {:<14} {:<8} {:<30} {}{}{}{}",
            term_safe(e.id.as_str()),
            e.kind.label(),
            caps,
            a.dim,
            term_safe(&e.detail),
            term_safe(&ver),
            a.reset,
        );
    }
    if let Some(cfg) = adapters::runtimes_config_path() {
        println!(
            "\n{}add ACP runtimes in {} or drop constant-adapter-<name> on PATH / ~/.constant/adapters/{}",
            a.dim,
            cfg.display(),
            a.reset,
        );
    }
    Ok(())
}

/// Resolve a conversation from the trail by exact handle (never ambiguous),
/// then unique name/slug substring or conversation-id prefix.
pub(crate) fn resolve_trail_conversation(q: &str) -> Result<trail::ConversationView> {
    let convs = trail::conversations(None);
    let ql = q.to_lowercase();
    convs
        .iter()
        .find(|c| c.handle.to_lowercase() == ql)
        .or_else(|| {
            let hits: Vec<_> = convs
                .iter()
                .filter(|c| {
                    c.name.to_lowercase().contains(&ql)
                        || c.slug.to_lowercase().contains(&ql)
                        || c.conversation.starts_with(q)
                })
                .collect();
            match hits.len() {
                1 => Some(hits[0]),
                0 => None,
                _ => {
                    eprintln!("\"{q}\" matches several conversations \u{2014} use the handle:");
                    for c in &hits {
                        eprintln!("  {}  {}", c.handle, c.name);
                    }
                    None
                }
            }
        })
        .cloned()
        .with_context(|| format!("no conversation matches \"{q}\""))
}

/// A read never seals or silently follows a changing native transcript.
/// An explicitly requested chapter does not even open the source.
#[derive(serde::Serialize)]
struct Freshness {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

fn record_freshness(
    conv: &trail::ConversationView,
    chapter: u32,
    volume: &Path,
    session: &alembic::ir::UniversalSession,
    pinned: bool,
) -> Freshness {
    if pinned {
        return Freshness {
            status: "pinned",
            hint: None,
        };
    }
    let check = || -> Option<bool> {
        let expected = alembic::dry_record_meta(session)?.source_sha256?;
        let path = trail::source_for_volume(&conv.conversation, chapter, volume)?;
        let before = std::fs::symlink_metadata(&path).ok()?;
        if !before.is_file() {
            return None;
        }
        let actual = alembic::sha256::hex_file(&path).ok()?;
        let after = std::fs::symlink_metadata(&path).ok()?;
        if before.len() != after.len() || before.modified().ok()? != after.modified().ok()? {
            return None;
        }
        Some(actual == expected)
    };
    match check() {
        Some(true) => Freshness {
            status: "current",
            hint: None,
        },
        Some(false) => Freshness {
            status: "changed",
            hint: Some(
                "Source changed since this chapter. For current history, locate the original session with sessions and record it by native ID or path.",
            ),
        },
        None => Freshness {
            status: "unknown",
            hint: Some("Source freshness unavailable. Only the sealed chapter was read."),
        },
    }
}

/// Resolve a conversation's record volume path and chapter number (opening the
/// exact path recorded in the ledger, falling back to reconstruction only for
/// legacy pre-`snapshot` rows).
pub(crate) fn resolve_record_volume(
    conv: &trail::ConversationView,
    chapter: Option<u32>,
) -> Result<(u32, PathBuf)> {
    resolve_record_volume_with_head(conv, chapter, None)
}

/// Resolve a conversation's record volume path and chapter number with
/// multi-head ambiguity protection (Phase 1C):
/// - If `--head <digest-prefix>` is given, selects the unique matching surviving head.
/// - If multiple distinct volumes exist at the selected chapter (e.g., two machines
///   independently minted `ch08`), fails loudly listing each `--head <sha8>` candidate
///   instead of silently guessing by timestamp.
pub(crate) fn resolve_record_volume_with_head(
    conv: &trail::ConversationView,
    chapter: Option<u32>,
    head_prefix: Option<&str>,
) -> Result<(u32, PathBuf)> {
    let heads = trail::snapshot_heads_for_conversation(&conv.conversation);
    if let Some(prefix_raw) = head_prefix {
        let prefix = prefix_raw.trim().to_ascii_lowercase();
        if prefix.len() < 4 {
            bail!("--head prefix must be at least 4 hex characters, got `{prefix_raw}`");
        }
        let mut matched: Vec<(u32, PathBuf, String)> = Vec::new();
        for h in &heads {
            if let Some(ch_want) = chapter
                && h.chapter != ch_want
            {
                continue;
            }
            let sha = h
                .volume_sha256
                .clone()
                .or_else(|| alembic::sha256::hex_file(&h.path).ok())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let fname_hit = h
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().contains(&prefix));
            if sha.starts_with(&prefix) || fname_hit {
                matched.push((h.chapter, h.path.clone(), sha));
            }
        }
        if matched.is_empty() {
            bail!(
                "no surviving record head for {} matches `--head {}`",
                term_safe(&conv.handle),
                term_safe(prefix_raw)
            );
        }
        if matched.len() > 1 {
            let list: Vec<String> = matched
                .iter()
                .map(|(n, _, sha)| format!("ch{n:02} --head {}", &sha[..12.min(sha.len())]))
                .collect();
            bail!(
                "ambiguous `--head {}` for {} matches multiple heads: {}",
                term_safe(prefix_raw),
                term_safe(&conv.handle),
                list.join(", ")
            );
        }
        return Ok((matched[0].0, matched[0].1.clone()));
    }

    match chapter {
        Some(n) => {
            let ch_heads: Vec<&trail::SnapshotHead> =
                heads.iter().filter(|h| h.chapter == n).collect();
            if ch_heads.len() > 1 {
                let choices: Vec<String> = ch_heads
                    .iter()
                    .map(|h| {
                        let sha = h
                            .volume_sha256
                            .clone()
                            .or_else(|| alembic::sha256::hex_file(&h.path).ok())
                            .unwrap_or_default();
                        format!("--head {}", &sha[..8.min(sha.len())])
                    })
                    .collect();
                bail!(
                    "{} has {} divergent volumes at chapter {n}; disambiguate with {}",
                    term_safe(&conv.handle),
                    ch_heads.len(),
                    choices.join(" or ")
                );
            }
            let row = trail::chapters(&conv.conversation)
                .into_iter()
                .find(|c| c.n == n)
                .with_context(|| format!("{} has no chapter {n}", conv.handle))?;
            let path = match row.snapshot.as_deref() {
                Some(s) => trail::resolve_snapshot_path(s),
                None => trail::snapshot_path(&conv.conversation, n, Runtime::parse(&row.from)?)
                    .context("record vault unavailable")?,
            };
            if !path.exists() {
                bail!(
                    "chapter {n}'s record volume is missing on this machine \
                     (see `constant snapshots`)"
                );
            }
            Ok((n, path))
        }
        None => {
            if heads.len() > 1 {
                // Only treat as ambiguous when multiple distinct lineage leaf volumes exist!
                let distinct_paths: std::collections::BTreeSet<&Path> =
                    heads.iter().map(|h| h.path.as_path()).collect();
                if distinct_paths.len() > 1 {
                    let choices: Vec<String> = heads
                        .iter()
                        .map(|h| {
                            let sha = h
                                .volume_sha256
                                .clone()
                                .or_else(|| alembic::sha256::hex_file(&h.path).ok())
                                .unwrap_or_default();
                            format!("ch{:02} --head {}", h.chapter, &sha[..8.min(sha.len())])
                        })
                        .collect();
                    bail!(
                        "{} has {} divergent lineage heads; disambiguate with {}",
                        term_safe(&conv.handle),
                        distinct_paths.len(),
                        choices.join(" or ")
                    );
                }
            }
            let (n, path) = trail::latest_snapshot_entry(&conv.conversation).with_context(|| {
                format!("{} has no record volumes on this machine", conv.handle)
            })?;
            Ok((n, path))
        }
    }
}

/// `constant record (--from RT | --session PATH_OR_ID) [--force] [--quiet] [--json]`
///
/// Seal a Dry Master snapshot of a session (messages + redacted tool calls/
/// outputs + persisted receipt + source SHA-256 + subconscious stamp) into
/// `~/.constant/snapshots/` without materializing any target projection.
/// Idempotent by `source_sha256` unless `--force` is passed — safe to call
/// from passive runtime hooks (`PreCompact`, `SessionEnd`).
fn run_record(rest: &[String]) -> Result<()> {
    let mut from: Option<String> = None;
    let mut session: Option<PathBuf> = None;
    let mut force = false;
    let mut sync = false;
    let mut dry_run = false;
    let mut include_archived = false;
    let mut limit: Option<usize> = None;
    let mut quiet = false;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--session" => {
                session = Some(PathBuf::from(flag_value(rest, i, "--session")?));
                i += 2;
            }
            "--sync" => {
                sync = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--include-archived" => {
                include_archived = true;
                i += 1;
            }
            "--limit" => {
                let raw = flag_value(rest, i, "--limit")?;
                limit = Some(
                    raw.parse::<usize>()
                        .with_context(|| format!("invalid --limit `{raw}`"))?,
                );
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--quiet" | "-q" => {
                quiet = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            s if !s.starts_with('-') && session.is_none() => {
                session = Some(PathBuf::from(s));
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    if sync {
        if session.is_some() {
            bail!("--sync cannot be combined with --session");
        }
        if force {
            bail!("--sync does not accept --force (historical sync is strictly idempotent and respects purge tombstones)");
        }
        let runtimes = match from.as_deref() {
            Some(f) => vec![Runtime::parse(f)?],
            None => vec![
                Runtime::Claude,
                Runtime::Codex,
                Runtime::Antigravity,
                Runtime::Gemini,
            ],
        };
        let report = brain::capture::run_sync(&brain::capture::SyncOptions {
            dry_run,
            runtimes,
            include_archived,
            limit,
            json,
            quiet,
        })?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if !quiet {
            let c = &report.counts;
            if report.dry_run {
                println!(
                    "record --sync --dry-run: examined {} · would_record {} · unchanged {} · suppressed {} · skipped_projection {} · empty {} · unstable {} · errors {}",
                    c.examined,
                    c.would_record,
                    c.unchanged,
                    c.suppressed,
                    c.skipped_projection,
                    c.empty,
                    c.unstable,
                    c.errors,
                );
            } else {
                println!(
                    "record --sync: examined {} · recorded {} · unchanged {} · suppressed {} · skipped_projection {} · empty {} · unstable {} · errors {} · fts_synced={}",
                    c.examined,
                    c.recorded,
                    c.unchanged,
                    c.suppressed,
                    c.skipped_projection,
                    c.empty,
                    c.unstable,
                    c.errors,
                    report.fts_synced,
                );
            }
            for note in &report.notes {
                println!("  note: {}", term_safe(note));
            }
        }
        return Ok(());
    }

    if dry_run || include_archived || limit.is_some() {
        bail!("--dry-run, --include-archived, and --limit require --sync");
    }

    if session.is_some() && from.is_some() {
        bail!("--from cannot be combined with --session (--session selects the file directly)");
    }

    let here = std::env::current_dir().ok();
    let (src_path, src_id, from_rt) = match &session {
        Some(p) => {
            let resolved = resolve_session_arg(&p.display().to_string())?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            (resolved, id, rt)
        }
        None => {
            let rt = Runtime::parse(
                from.as_deref()
                    .context("record requires --from RT, --session PATH_OR_ID, or --sync")?,
            )?;
            let (p, id) = alembic::active_session(rt, here.as_deref(), None)
                .context("no conversation found here to record")?;
            (p, id, rt)
        }
    };

    let cap_opts = brain::capture::CaptureOptions::live(force, here);
    let outcome = brain::capture::capture_source(&src_path, &src_id, from_rt, &cap_opts)?;
    let rev = brain::capture::expect_single_revision(outcome)?;

    if json {
        println!("{}", brain::capture::revision_to_json(&rev));
    } else if !quiet {
        if rev.unchanged {
            let short_sha: String = rev
                .source_sha256
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(8)
                .collect();
            println!(
                "unchanged {} \u{b7} {} \u{b7} ch{:02} \u{b7} sha {short_sha}",
                term_safe(&rev.handle),
                term_safe(&rev.name),
                rev.chapter,
            );
        } else {
            let short_sha = rev
                .source_sha256
                .as_deref()
                .map(|s| format!(" \u{b7} sha {}", s.chars().take(8).collect::<String>()))
                .unwrap_or_default();
            println!(
                "recorded {} \u{b7} {} \u{b7} ch{:02} \u{2190} {} \u{b7} {}{short_sha}",
                term_safe(&rev.handle),
                term_safe(&rev.name),
                rev.chapter,
                from_rt.label(),
                rev.receipt.summary(),
            );
        }
    }
    Ok(())
}

/// `constant search (HANDLE | --all) QUERY [--ch N | chNN] [--tools] [--role user|assistant] [--limit N] [--json]`
///
/// Deterministic, zero-LLM lexical & SQLite FTS5 search across either one
/// conversation's Dry Master record OR across ALL recorded Dry Masters (`--all`).
/// Returns exact `chNN·turn` addresses compatible with `constant recall`.
fn search_hint(include_tools: bool) -> &'static str {
    if include_tools {
        "To check native sessions, run constant sessions --all --contains QUERY --coverage --json and follow next_cursor."
    } else {
        "Try --tools for calls and outputs. For unrecorded history, run constant sessions --all --contains QUERY --coverage --json and follow next_cursor."
    }
}

fn run_search(rest: &[String]) -> Result<()> {
    let mut handle_q: Option<String> = None;
    let mut search_all = false;
    let mut query_words: Vec<String> = Vec::new();
    let mut chapter: Option<u32> = None;
    let mut head: Option<String> = None;
    let mut include_tools = false;
    let mut role_filter: Option<String> = None;
    let mut limit: usize = 20;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--all" => {
                search_all = true;
                i += 1;
            }
            "--ch" | "--chapter" => {
                let raw = flag_value(rest, i, rest[i].as_str())?;
                let num = raw.strip_prefix("ch").unwrap_or(&raw);
                chapter = Some(
                    num.parse::<u32>()
                        .with_context(|| format!("invalid chapter number: {raw}"))?,
                );
                i += 2;
            }
            "--head" => {
                head = Some(flag_value(rest, i, "--head")?);
                i += 2;
            }
            "--tools" => {
                include_tools = true;
                i += 1;
            }
            "--role" => {
                role_filter = Some(flag_value(rest, i, "--role")?);
                i += 2;
            }
            "--limit" => {
                let raw = flag_value(rest, i, "--limit")?;
                limit = raw
                    .parse::<usize>()
                    .with_context(|| format!("--limit must be a positive integer, got {raw}"))?;
                if limit == 0 {
                    bail!("--limit must be greater than zero");
                }
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            s if s.starts_with("--") => bail!("unknown flag: {s}"),
            s => {
                if search_all {
                    query_words.push(s.to_string());
                } else if handle_q.is_none() {
                    if s == "*" {
                        search_all = true;
                    } else {
                        handle_q = Some(s.to_string());
                    }
                } else if chapter.is_none()
                    && query_words.is_empty()
                    && let Some(n) = s.strip_prefix("ch").and_then(|x| x.parse::<u32>().ok())
                {
                    chapter = Some(n);
                } else {
                    query_words.push(s.to_string());
                }
                i += 1;
            }
        }
    }

    if search_all {
        let query = query_words.join(" ");
        if query.trim().is_empty() {
            bail!("search --all needs a query, e.g. `constant search --all auth timeout`");
        }
        let (hits, total, query_us, match_mode) = index::search_fts_with_mode(
            &query,
            None,
            chapter,
            include_tools,
            role_filter.as_deref(),
            limit,
        )?;
        let query_ms = (query_us as f64 / 1000.0 * 100.0).round() / 100.0;
        if json {
            let hit_rows: Vec<_> = hits
                .iter()
                .map(|h| {
                    let (kind, is_error) = match h.kind {
                        alembic::render::RecordItemKind::Turn => ("turn", false),
                        alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                        alembic::render::RecordItemKind::ToolResult { is_error } => {
                            ("tool_result", is_error)
                        }
                    };
                    let recall = if h.turn > 0
                        && matches!(h.kind, alembic::render::RecordItemKind::Turn)
                    {
                        format!("constant recall {} ch{:02} {}", h.handle, h.chapter, h.turn)
                    } else {
                        format!(
                            "constant recall {} ch{:02} {} --tools",
                            h.handle,
                            h.chapter,
                            h.turn.max(1)
                        )
                    };
                    serde_json::json!({
                        "handle": h.handle,
                        "name": h.conv_name,
                        "chapter": h.chapter,
                        "snapshot": h.snapshot_path,
                        "kind": kind,
                        "turn": h.turn,
                        "tool_seq": h.tool_seq,
                        "label": h.label,
                        "is_error": is_error,
                        "snippet": h.snippet,
                        "recall": recall,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "all": true,
                    "scope": "latest_sealed_chapters",
                    "query": query,
                    "match_mode": match_mode.as_str(),
                    "include_tools": include_tools,
                    "next_step": (total == 0).then(|| search_hint(include_tools)),
                    "query_ms": query_ms,
                    "total_hits": total,
                    "shown": hit_rows.len(),
                    "hits": hit_rows,
                })
            );
            return Ok(());
        }

        let a = trail::ansi();
        let mode_note = if match_mode == alembic::render::SearchMatchMode::RelaxedAny {
            " · relaxed partial match"
        } else {
            ""
        };
        println!(
            "{}search --all{} {}\u{b7} {} match{} for \u{201c}{}\u{201d} ({:.2}ms FTS5{mode_note}){}",
            a.bold,
            a.reset,
            a.dim,
            total,
            if total == 1 { "" } else { "es" },
            term_safe(&query),
            query_ms,
            a.reset,
        );
        if hits.is_empty() {
            println!("  {}no matches in the selected record scope. {}{}", a.dim, search_hint(include_tools), a.reset);
            return Ok(());
        }
        for h in &hits {
            let addr = match h.kind {
                alembic::render::RecordItemKind::Turn => format!(
                    "[{} ch{:02}\u{b7}{}] {}:",
                    term_safe(&h.handle),
                    h.chapter,
                    h.turn,
                    term_safe(&h.label)
                ),
                alembic::render::RecordItemKind::ToolCall => format!(
                    "[{} ch{:02}\u{b7}{}+t{}] call {}:",
                    term_safe(&h.handle),
                    h.chapter,
                    h.turn,
                    h.tool_seq,
                    term_safe(&h.label)
                ),
                alembic::render::RecordItemKind::ToolResult { is_error } => {
                    let err = if is_error { " err" } else { "" };
                    format!(
                        "[{} ch{:02}\u{b7}{}+t{}] result {}{err}:",
                        term_safe(&h.handle),
                        h.chapter,
                        h.turn,
                        h.tool_seq,
                        term_safe(&h.label)
                    )
                }
            };
            println!("  {}{addr}{} {}", a.dim, a.reset, term_safe(&h.snippet));
        }
        if total > hits.len() {
            println!(
                "  {}({} more matches \u{2014} pass `--limit {}`){}",
                a.dim,
                total - hits.len(),
                total,
                a.reset
            );
        }
        return Ok(());
    }

    let handle_arg = handle_q.context(
        "search needs a handle and query, e.g. `constant search cobalt-37 yaml` or `constant search --all yaml`",
    )?;
    let query = query_words.join(" ");
    if query.trim().is_empty() {
        bail!("search needs a query, e.g. `constant search {handle_arg} <terms>`");
    }

    let conv = resolve_trail_conversation(&handle_arg)?;
    let (ch, volume) = resolve_record_volume_with_head(&conv, chapter, head.as_deref())?;
    let text = std::fs::read_to_string(&volume)
        .with_context(|| format!("could not read {}", volume.display()))?;
    let session: alembic::ir::UniversalSession =
        serde_json::from_str(&text).context("record volume is not a valid IR volume")?;

    let freshness = record_freshness(&conv, ch, &volume, &session, chapter.is_some());
    let (hits, total, match_mode) = alembic::render::search_session_with_mode(
        &session,
        &query,
        include_tools,
        role_filter.as_deref(),
        limit,
    );

    if json {
        let hit_rows: Vec<_> = hits
            .iter()
            .map(|h| {
                let (kind, is_error) = match h.kind {
                    alembic::render::RecordItemKind::Turn => ("turn", false),
                    alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                    alembic::render::RecordItemKind::ToolResult { is_error } => {
                        ("tool_result", is_error)
                    }
                };
                let recall = if h.turn > 0 {
                    if matches!(h.kind, alembic::render::RecordItemKind::Turn) {
                        format!("constant recall {} ch{ch:02} {}", conv.handle, h.turn)
                    } else {
                        format!(
                            "constant recall {} ch{ch:02} {} --tools",
                            conv.handle, h.turn
                        )
                    }
                } else {
                    format!("constant recall {} ch{ch:02} 1 --tools", conv.handle)
                };
                serde_json::json!({
                    "kind": kind,
                    "turn": h.turn,
                    "tool_seq": h.tool_seq,
                    "label": h.label,
                    "is_error": is_error,
                    "snippet": h.snippet,
                    "recall": recall,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "handle": conv.handle,
                "name": conv.name,
                "chapter": ch,
                "snapshot": volume.display().to_string(),
                "freshness": freshness,
                "query": query,
                "match_mode": match_mode.as_str(),
                "include_tools": include_tools,
                "next_step": (total == 0).then(|| search_hint(include_tools)),
                "total_hits": total,
                "shown": hit_rows.len(),
                "hits": hit_rows,
            })
        );
        return Ok(());
    }

    if let Some(hint) = freshness.hint {
        eprintln!("{hint}");
    }
    let a = trail::ansi();
    let mode_note = if match_mode == alembic::render::SearchMatchMode::RelaxedAny {
        " \u{b7} relaxed partial match"
    } else {
        ""
    };
    println!(
        "{}{}{} {}({}) \u{b7} ch{ch:02} \u{b7} {} match{} for \u{201c}{}\u{201d}{mode_note}{}",
        a.bold,
        trail::clip(&term_safe(&conv.name), 52),
        a.reset,
        a.dim,
        term_safe(&conv.handle),
        total,
        if total == 1 { "" } else { "es" },
        term_safe(&query),
        a.reset,
    );
    if hits.is_empty() {
        println!("  {}no matches in the selected record scope. {}{}", a.dim, search_hint(include_tools), a.reset);
        return Ok(());
    }
    for h in &hits {
        let addr = match h.kind {
            alembic::render::RecordItemKind::Turn => {
                format!("[ch{ch:02}\u{b7}{}] {}:", h.turn, term_safe(&h.label))
            }
            alembic::render::RecordItemKind::ToolCall => format!(
                "[ch{ch:02}\u{b7}{}+t{}] call {}:",
                h.turn,
                h.tool_seq,
                term_safe(&h.label)
            ),
            alembic::render::RecordItemKind::ToolResult { is_error } => {
                let err = if is_error { " err" } else { "" };
                format!(
                    "[ch{ch:02}\u{b7}{}+t{}] result {}{err}:",
                    h.turn,
                    h.tool_seq,
                    term_safe(&h.label)
                )
            }
        };
        println!("  {}{addr}{} {}", a.dim, a.reset, term_safe(&h.snippet));
    }
    if total > hits.len() {
        println!(
            "  {}({} more matches \u{2014} pass `--limit {}`){}",
            a.dim,
            total - hits.len(),
            total,
            a.reset
        );
    }
    if let Some(first) = hits.first()
        && first.turn > 0
    {
        let tools_flag = if matches!(first.kind, alembic::render::RecordItemKind::Turn) {
            ""
        } else {
            " --tools"
        };
        println!(
            "\n{}recall: constant recall {} ch{ch:02} {}{tools_flag}{}",
            a.dim,
            term_safe(&conv.handle),
            first.turn,
            a.reset
        );
    }
    Ok(())
}

/// `constant recall HANDLE [chNN] [TURN | A-B] [--tools] [--json]` — read filed
/// turns back from the record, verbatim. The pager's other half: rendered
/// projections file older turns under addresses like `ch04·12`; this command
/// resolves them. With `--tools`, also prints the redacted tool calls and
/// outputs attached to each recalled turn in the dry master. Read-only.
fn run_recall(rest: &[String]) -> Result<()> {
    const MAX_TURNS: usize = 40;
    const MAX_CHARS: usize = 20_000;

    let mut query: Option<String> = None;
    let mut chapter: Option<u32> = None;
    let mut head: Option<String> = None;
    let mut range: Option<(usize, usize)> = None;
    let mut include_tools = false;
    let mut json = false;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "--tools" {
            include_tools = true;
            i += 1;
        } else if a == "--json" {
            json = true;
            i += 1;
        } else if a == "--head" {
            head = Some(flag_value(rest, i, "--head")?);
            i += 2;
        } else if let Some(n) = a.strip_prefix("ch").and_then(|x| x.parse::<u32>().ok()) {
            chapter = Some(n);
            i += 1;
        } else if let Some((lo, hi)) = parse_turn_range(a) {
            range = Some((lo, hi));
            i += 1;
        } else if a.starts_with("--") {
            bail!("unknown flag: {a}");
        } else if query.is_none() {
            query = Some(a.to_string());
            i += 1;
        } else {
            bail!("recall takes one conversation, e.g. `constant recall cobalt-37 ch04 12-18`");
        }
    }
    let q = query.context("recall needs a conversation handle (see `constant trail --all`)")?;

    let conv = resolve_trail_conversation(&q)?;
    let (ch, volume) = resolve_record_volume_with_head(&conv, chapter, head.as_deref())?;

    let text = std::fs::read_to_string(&volume)
        .with_context(|| format!("could not read {}", volume.display()))?;
    let session: alembic::ir::UniversalSession =
        serde_json::from_str(&text).context("record volume is not a valid IR volume")?;
    let freshness = record_freshness(&conv, ch, &volume, &session, chapter.is_some());
    let turns = alembic::render::message_turns(&session);
    if turns.is_empty() {
        bail!("that volume holds no conversational turns");
    }

    let (lo, hi) = range.unwrap_or((1, turns.len()));
    let lo = lo.max(1);
    let hi = hi.min(turns.len());
    if lo > hi {
        bail!(
            "turn range {lo}-{hi} is out of bounds (1-{}). {}",
            turns.len(),
            freshness.hint.unwrap_or_default()
        );
    }

    let all_items = if include_tools {
        alembic::render::record_items(&session, true)
    } else {
        Vec::new()
    };

    if json {
        let mut out_turns = Vec::new();
        for (n, role, body) in turns.iter().skip(lo - 1).take(hi - lo + 1) {
            let mut row = serde_json::json!({
                "turn": n,
                "role": role,
                "text": body,
            });
            if include_tools {
                let tools: Vec<_> = all_items
                    .iter()
                    .filter(|it| {
                        it.turn == *n && !matches!(it.kind, alembic::render::RecordItemKind::Turn)
                    })
                    .map(|it| {
                        let (kind, is_error) = match it.kind {
                            alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                            alembic::render::RecordItemKind::ToolResult { is_error } => {
                                ("tool_result", is_error)
                            }
                            alembic::render::RecordItemKind::Turn => ("turn", false),
                        };
                        serde_json::json!({
                            "kind": kind,
                            "tool_seq": it.tool_seq,
                            "tool": it.label,
                            "is_error": is_error,
                            "text": it.text,
                        })
                    })
                    .collect();
                row["tools"] = serde_json::Value::Array(tools);
            }
            out_turns.push(row);
        }
        println!(
            "{}",
            serde_json::json!({
                "handle": conv.handle,
                "name": conv.name,
                "chapter": ch,
                "snapshot": volume.display().to_string(),
                "freshness": freshness,
                "total_turns": turns.len(),
                "range": [lo, hi],
                "meta": alembic::dry_record_meta(&session),
                "turns": out_turns,
            })
        );
        return Ok(());
    }

    if let Some(hint) = freshness.hint {
        eprintln!("{hint}");
    }
    let a = trail::ansi();
    println!(
        "{}{}{} {}({}) \u{b7} ch{ch:02} \u{b7} turns {lo}-{hi} of {}{}",
        a.bold,
        trail::clip(&term_safe(&conv.name), 56),
        a.reset,
        a.dim,
        term_safe(&conv.handle),
        turns.len(),
        a.reset
    );

    let mut chars = 0usize;
    let mut last = lo;
    for (shown, (n, role, text)) in turns.iter().skip(lo - 1).take(hi - lo + 1).enumerate() {
        if shown >= MAX_TURNS || chars >= MAX_CHARS {
            println!(
                "\u{2026} output capped \u{b7} next: constant recall {} ch{ch:02} {}-{hi}",
                conv.handle, last
            );
            break;
        }
        let safe = term_safe(text);
        println!("\n[ch{ch:02}\u{b7}{n}] {role}:\n{safe}");
        chars += safe.chars().count();
        if include_tools {
            for it in all_items.iter().filter(|it| {
                it.turn == *n && !matches!(it.kind, alembic::render::RecordItemKind::Turn)
            }) {
                let safe_tool = term_safe(&it.text);
                match it.kind {
                    alembic::render::RecordItemKind::ToolCall => {
                        println!(
                            "\n[ch{ch:02}\u{b7}{n}+t{}] tool_call {}:\n{safe_tool}",
                            it.tool_seq,
                            term_safe(&it.label)
                        );
                    }
                    alembic::render::RecordItemKind::ToolResult { is_error } => {
                        let tag = if is_error { "tool_error" } else { "tool_result" };
                        println!(
                            "\n[ch{ch:02}\u{b7}{n}+t{}] {tag} {}:\n{safe_tool}",
                            it.tool_seq,
                            term_safe(&it.label)
                        );
                    }
                    alembic::render::RecordItemKind::Turn => {}
                }
                chars += safe_tool.chars().count();
            }
        }
        last = n + 1;
    }
    Ok(())
}

/// `"14"` → (14,14) · `"12-18"` → (12,18) · anything else → None.
pub(crate) fn parse_turn_range(s: &str) -> Option<(usize, usize)> {
    if let Ok(n) = s.parse::<usize>() {
        return Some((n, n));
    }
    let (a, b) = s.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// `constant audit [HANDLE] [--all] [--json] [--tail CHARS]` — turn on the
/// renderer's instruments. For each recorded chapter it reads the record volume
/// and reports, READ-ONLY, what a paged render would keep on the desk (the
/// verbatim tail) vs file in the cabinet (the recallable index) — the
/// measurement substrate the continuation-fidelity work needs, on real
/// conversations, today. Zero model calls, zero writes.
fn run_audit(rest: &[String]) -> Result<()> {
    let mut query: Option<String> = None;
    let mut all = false;
    let mut json = false;
    let mut tail_budget = alembic::render::TAIL_BUDGET_CHARS;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--all" => {
                all = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--tail" => {
                tail_budget = flag_value(rest, i, "--tail")?
                    .parse()
                    .context("--tail wants a character count, e.g. --tail 24000")?;
                i += 2;
            }
            a if a.starts_with("--") => bail!("unknown flag: {a}"),
            a if query.is_none() => {
                query = Some(a.to_string());
                i += 1;
            }
            _ => bail!("audit takes one conversation, e.g. `constant audit iris-19`"),
        }
    }

    // Pick the conversations: one when a handle/name is given, else cwd-scoped.
    let scope = if all || query.is_some() {
        None
    } else {
        std::env::current_dir().ok()
    };
    let mut convs = trail::conversations(scope.as_deref());
    if let Some(q) = &query {
        let ql = q.to_lowercase();
        let chosen = convs
            .iter()
            .find(|c| c.handle.to_lowercase() == ql)
            .cloned()
            .or_else(|| {
                let hits: Vec<_> = convs
                    .iter()
                    .filter(|c| {
                        c.name.to_lowercase().contains(&ql)
                            || c.slug.to_lowercase().contains(&ql)
                            || c.conversation.starts_with(q.as_str())
                    })
                    .cloned()
                    .collect();
                (hits.len() == 1).then(|| hits[0].clone())
            })
            .with_context(|| {
                format!("no conversation matches \"{q}\" (see `constant trail --all`)")
            })?;
        convs = vec![chosen];
    }

    enum Vol {
        Ok {
            turns: usize,
            verbatim: usize,
            filed: usize,
            tail_chars: usize,
            full_chars: usize,
            triage_chars: usize,
            triage_stats: alembic::render::RenderStats,
            frenzy: alembic::render::SessionFrenzyMetrics,
        },
        Missing,
        Corrupt,
    }
    struct ChapterAudit {
        n: u32,
        from: String,
        to: String,
        vol: Vol,
    }
    struct ConvAudit<'a> {
        conv: &'a trail::ConversationView,
        chapters: Vec<ChapterAudit>,
    }

    let mut audited: Vec<ConvAudit> = Vec::new();
    for conv in &convs {
        let mut chapters = Vec::new();
        for row in trail::chapters(&conv.conversation) {
            // Open the volume the LEDGER recorded — never reconstruct the path
            // (that would miss restored/imported/legacy volumes AND, via the
            // write-side `snapshot_path` helper, create vault dirs from a
            // read-only command). A hop with no record is skipped; a recorded
            // volume that is gone or corrupt is SURFACED, never hidden — the
            // record integrity is exactly what an audit must declare (no silent
            // loss).
            let Some(snapshot) = row.snapshot.as_deref() else {
                continue;
            };
            // A read-only audit must not block or exhaust memory on a malformed
            // or hostile ledger/pack pointing a snapshot at a FIFO, device, or a
            // very large file — only ever read a regular, in-bounds file.
            const MAX_VOLUME_BYTES: u64 = 64 * 1024 * 1024;
            let vol = match std::fs::metadata(snapshot) {
                Err(_) => Vol::Missing,
                Ok(m) if !m.is_file() || m.len() > MAX_VOLUME_BYTES => Vol::Corrupt,
                Ok(_) => match std::fs::read_to_string(snapshot) {
                    Err(_) => Vol::Missing,
                    Ok(text) => match serde_json::from_str::<alembic::ir::UniversalSession>(&text) {
                        Err(_) => Vol::Corrupt,
                        Ok(session) => {
                            let turns = alembic::render::message_turns(&session);
                            let stats = alembic::render::render_stats(&session, tail_budget);
                            let tail_start = turns.len().saturating_sub(stats.verbatim);
                            let tail_chars: usize = turns[tail_start..]
                                .iter()
                                .map(|(_, _, t)| t.chars().count())
                                .sum();
                            let (full_chars, triage_chars, triage_stats) =
                                alembic::render::triage_preview(&session, tail_budget);
                            let frenzy = alembic::render::session_frenzy_metrics(&session);
                            Vol::Ok {
                                turns: turns.len(),
                                verbatim: stats.verbatim,
                                filed: stats.indexed,
                                tail_chars,
                                full_chars,
                                triage_chars,
                                triage_stats,
                                frenzy,
                            }
                        }
                    },
                },
            };
            chapters.push(ChapterAudit {
                n: row.n,
                from: row.from.clone(),
                to: row.to.clone(),
                vol,
            });
        }
        if !chapters.is_empty() {
            audited.push(ConvAudit { conv, chapters });
        }
    }

    if json {
        let arr: Vec<_> = audited
            .iter()
            .map(|ca| {
                serde_json::json!({
                    "handle": ca.conv.handle,
                    "name": ca.conv.name,
                    "conversation": ca.conv.conversation,
                    "tail_budget": tail_budget,
                    "chapters": ca.chapters.iter().map(|c| {
                        let mut obj = serde_json::json!({
                            "n": c.n,
                            "from": c.from,
                            "to": c.to,
                        });
                        match &c.vol {
                            Vol::Ok {
                                turns,
                                verbatim,
                                filed,
                                tail_chars,
                                full_chars,
                                triage_chars,
                                triage_stats,
                                frenzy,
                            } => {
                                obj["status"] = serde_json::json!("ok");
                                obj["turns"] = serde_json::json!(turns);
                                obj["verbatim"] = serde_json::json!(verbatim);
                                obj["filed"] = serde_json::json!(filed);
                                obj["tail_chars"] = serde_json::json!(tail_chars);
                                obj["frenzy"] = serde_json::json!(frenzy);
                                let saved_pct = if *full_chars > 0 {
                                    ((full_chars.saturating_sub(*triage_chars) as f64
                                        / *full_chars as f64)
                                        * 1000.0)
                                        .round()
                                        / 10.0
                                } else {
                                    0.0
                                };
                                obj["triage_preview"] = serde_json::json!({
                                    "full_chars": full_chars,
                                    "triage_chars": triage_chars,
                                    "saved_pct": saved_pct,
                                    "pinned": triage_stats.pinned,
                                    "superseded_reads": triage_stats.superseded_reads,
                                    "resolved_errors": triage_stats.resolved_errors,
                                    "triaged_tools": triage_stats.triaged_tools,
                                });
                            }
                            Vol::Missing => obj["status"] = serde_json::json!("record volume missing"),
                            Vol::Corrupt => obj["status"] = serde_json::json!("record volume unreadable"),
                        }
                        obj
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!("{}", serde_json::Value::Array(arr));
        return Ok(());
    }

    if audited.is_empty() {
        let scope_note = query
            .as_deref()
            .map(|q| format!(" for \"{q}\""))
            .unwrap_or_default();
        println!(
            "no recorded chapters to audit{scope_note} \
             (records are written at every carry; try `constant audit --all`)"
        );
        return Ok(());
    }

    let a = trail::ansi();
    for ca in &audited {
        println!(
            "{}{}{} {}({}){} \u{b7} tail budget {}k chars",
            a.bold,
            trail::clip(&term_safe(&ca.conv.name), 56),
            a.reset,
            a.dim,
            term_safe(&ca.conv.handle),
            a.reset,
            tail_budget / 1000,
        );
        for c in &ca.chapters {
            let (dim, bold, reset) = (a.dim, a.bold, a.reset);
            let (from, to) = (term_safe(&c.from), term_safe(&c.to));
            match &c.vol {
                Vol::Ok {
                    turns,
                    verbatim,
                    filed,
                    tail_chars,
                    full_chars,
                    triage_chars,
                    triage_stats,
                    frenzy,
                } => {
                    let triage_note = if *full_chars > *triage_chars && *full_chars > 0 {
                        let pct = (full_chars.saturating_sub(*triage_chars) as f64
                            / *full_chars as f64)
                            * 100.0;
                        format!(
                            " \u{b7} triage saves {pct:.0}% ({} pinned, {} dead-store, {} resolved)",
                            triage_stats.pinned,
                            triage_stats.superseded_reads,
                            triage_stats.resolved_errors,
                        )
                    } else {
                        String::new()
                    };
                    let frenzy_note = if frenzy.score > 0 {
                        format!(
                            " \u{b7} frenzy {}/100 (sever strips {}%)",
                            frenzy.score, frenzy.severed_strip_pct
                        )
                    } else {
                        String::new()
                    };
                    println!(
                        "  {dim}ch{n:02}{reset}  {from}\u{2192}{to}   {turns} turns \u{b7} \
                         keep {verbatim} verbatim \u{b7} file {filed} \u{b7} ~{tail}k tail{triage_note}{frenzy_note}",
                        n = c.n,
                        tail = tail_chars.div_ceil(1000),
                    );
                }
                Vol::Missing => println!(
                    "  {dim}ch{n:02}{reset}  {from}\u{2192}{to}   {bold}\u{26a0} record volume missing{reset}",
                    n = c.n,
                ),
                Vol::Corrupt => println!(
                    "  {dim}ch{n:02}{reset}  {from}\u{2192}{to}   {bold}\u{26a0} record volume unreadable{reset}",
                    n = c.n,
                ),
            }
        }
        println!();
    }
    println!(
        "{}filed turns are never lost \u{2014} read any back with \
         `constant recall <handle> chNN <turn>`{}",
        a.dim, a.reset
    );
    Ok(())
}

fn run_snapshots(rest: &[String]) -> Result<()> {
    let mut all = false;
    let mut full = false;
    for arg in rest {
        match arg.as_str() {
            "--all" => all = true,
            "--full" => full = true,
            other => bail!("unknown flag: {other}"),
        }
    }
    let cwd = if all {
        None
    } else {
        std::env::current_dir().ok()
    };
    trail::print_snapshots(cwd.as_deref(), full)
}

/// A restore's outcome: the freshly minted projection and where it came from.
struct Restored {
    to: Runtime,
    id: String,
    path: PathBuf,
    title: String,
    receipt: alembic::CarryReceipt,
    cwd: Option<PathBuf>,
    source: PathBuf,
}

/// Resolve an optional repo-relative subdirectory inside a validated bound checkout root.
/// Rejects path traversal, absolute/Windows-separator components, missing directories, and
/// symlink escapes outside `bound_root`, falling back safely to `bound_root`.
fn resolve_calibrated_repo_cwd(
    bound_root: &Path,
    binding_workspace_subdir: &str,
    repo_subdir: Option<&str>,
) -> PathBuf {
    let bound_canon =
        std::fs::canonicalize(bound_root).unwrap_or_else(|_| bound_root.to_path_buf());
    if !binding_workspace_subdir.is_empty() {
        return bound_canon;
    }
    let Some(sub) = repo_subdir.map(str::trim).filter(|s| !s.is_empty()) else {
        return bound_canon;
    };
    if sub.contains('\0') || sub.contains('\\') || sub.starts_with('/') {
        return bound_canon;
    }
    let sub_path = Path::new(sub);
    if !sub_path
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return bound_canon;
    }
    let candidate = bound_canon.join(sub_path);
    if !candidate.is_dir() {
        return bound_canon;
    }
    match std::fs::canonicalize(&candidate) {
        Ok(cand_canon) if cand_canon.starts_with(&bound_canon) => cand_canon,
        _ => bound_canon,
    }
}

/// Reprint a fresh native session from a record volume (or any session file or handle).
/// Always MINTS a new projection: certified copies circulate, the record never
/// gets written on. The restore is logged to the trail so lineage stays joined.
fn restore_session(source: &Path, to_override: Option<Runtime>) -> Result<Restored> {
    let resolved = match alembic::resolve_session(source) {
        Ok(p) => p,
        Err(orig_err) => {
            if let Some(q) = source.to_str() {
                let ql = q.to_lowercase();
                let convs = trail::conversations(None);
                if let Some(conv) = convs
                    .iter()
                    .find(|c| c.handle == ql || c.conversation == q)
                {
                    let (_ch, snap) = resolve_record_volume_with_head(conv, None, None)?;
                    snap
                } else {
                    return Err(orig_err);
                }
            } else {
                return Err(orig_err);
            }
        }
    };
    let (src_rt, src_id) = alembic::identify(&resolved)
        .with_context(|| format!("could not identify {}", resolved.display()))?;
    // Default target: the runtime the recorded conversation came from.
    let to = to_override.unwrap_or(src_rt);

    // Fidelity to the record: a restore reprints what the volume holds — if
    // tools were carried into it, they come back out (already redacted/capped).
    let mut distilled = alembic::distill_source(&resolved, true)?;
    let root = distilled.root_name();
    let (conv_id, last_n, _) = trail::resume(&resolved, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&distilled.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let n = last_n + 1;
    let title = trail::title(n, src_rt, &naming.name, &naming.handle);

    let here = std::env::current_dir().ok();
    // Projection-time CWD calibration (Phase 1C/1D/2):
    // 1. Prefer an explicitly approved local checkout binding for the conversation's `repo_key`.
    // 2. Otherwise, if the source machine's absolute `cwd` does not exist here, fall back
    //    to the caller's live working directory so the reprinted projection opens cleanly.
    let mut calibrated = false;
    let mut binding_failed_revalidation = false;
    if let Some((repo_key, repo_subdir)) =
        trail::repo_binding_and_subdir_for_snapshot(&conv_id, &resolved)
    {
        if let Ok(brain_paths) = brain::pack::RuntimePaths::discover()
            && let Ok(bindings) = brain::bindings::BindingsStore::load()
            && let Some(binding) = bindings.find_by_repo_key(&repo_key)
            && brain::unpack::validate_binding_live(&brain_paths, &bindings, binding)
        {
            let bound_path = PathBuf::from(&binding.checkout);
            if bound_path.is_dir() {
                let target_cwd = resolve_calibrated_repo_cwd(
                    &bound_path,
                    &binding.workspace_subdir,
                    repo_subdir.as_deref(),
                );
                distilled.session.metadata.cwd = Some(target_cwd);
                calibrated = true;
            } else {
                binding_failed_revalidation = true;
            }
        } else {
            // Conversation carries a `repo_key` hint, but no live-validated local binding
            // exists (missing, unloadable, or swapped checkout — P1-10): NEVER retain the
            // unverified source-machine `cwd`!
            binding_failed_revalidation = true;
        }
    } else if let Some(recorded_cwd) = distilled.session.metadata.cwd.as_deref()
        && recorded_cwd.is_dir()
    {
        // Even without a `repo_key` hint on this volume, revalidate any matching binding
        // for `recorded_cwd` AND require verified local origin for ANY existing recorded
        // directory (Git OR non-Git — `P1-10`) so a foreign or unverified snapshot never
        // routes onto an unrelated directory on this machine!
        let stale_bound_checkout = brain::pack::RuntimePaths::discover()
            .ok()
            .zip(brain::bindings::BindingsStore::load().ok())
            .is_some_and(|(bp, bstore)| {
                bstore
                    .find_by_checkout(recorded_cwd)
                    .is_some_and(|b| !brain::unpack::validate_binding_live(&bp, &bstore, b))
            });
        let unverified_origin = !trail::snapshot_origin_verified_local(&conv_id, &resolved);
        if stale_bound_checkout || unverified_origin {
            binding_failed_revalidation = true;
        }
    }
    if !calibrated
        && (binding_failed_revalidation
            || distilled
                .session
                .metadata
                .cwd
                .as_deref()
                .is_some_and(|p| !p.is_dir()))
        && let Some(ref cur) = here
    {
        distilled.session.metadata.cwd = Some(cur.clone());
    }

    let (id, written, cwd, codex_receipt) = if to == Runtime::Antigravity {
        // Antigravity restore parity (Phase 1D): route through the direct-seed path
        // instead of failing in `distill_write`!
        let exec_dir = distilled
            .session
            .metadata
            .cwd
            .clone()
            .filter(|p| p.is_dir())
            .or_else(|| here.clone())
            .unwrap_or_else(|| PathBuf::from("."));
        let (agy_id, _resume, _ack) =
            ask::seed_antigravity_carry(&distilled.session, &exec_dir, true, &naming.handle, n)?;
        let agy_path = alembic::formats::antigravity::resolve_session_id(&agy_id)
            .unwrap_or_else(|_| PathBuf::from(&agy_id));
        (
            agy_id,
            agy_path,
            distilled.session.metadata.cwd.clone().or(here.clone()),
            None,
        )
    } else {
        alembic::distill_write_with_codex_receipt(&mut distilled, &resolved, to, None, Some(&title))?
    };
    if let Err(e) = trail::record(&trail::CarryRow {
        n,
        conv_id: &conv_id,
        slug: &slug,
        cwd: cwd.as_deref().or(here.as_deref()),
        source_id: &src_id,
        source_path: &resolved,
        from: src_rt,
        to: to.label(),
        id: &id,
        path: &written,
        title: &title,
        mode: "restore",
        snapshot: Some(&resolved),
        handle: &naming.handle,
        name: &naming.name,
        named: naming.named,
    }) {
        if let Some(ref cr) = codex_receipt {
            if let Err(ce) = alembic::rollback_codex_materialization(cr) {
                return Err(e).context(format!(
                    "trail ledger write failed during restore AND Codex projection rollback failed ({ce})"
                ));
            }
            return Err(e).context(
                "trail ledger write failed during restore (Codex projection rolled back to exact preimage)",
            );
        }
        return Err(e).context("trail ledger write failed during restore");
    }

    Ok(Restored {
        to,
        id,
        path: written,
        title,
        receipt: distilled.receipt,
        cwd,
        source: resolved,
    })
}

pub(crate) fn native_resume_cmd(rt: Runtime, id: &str) -> String {
    rt.resume_hint(id)
}

/// `constant restore <snapshot> [--to codex|claude|opencode]`.
fn run_restore(rest: &[String]) -> Result<()> {
    let mut source: Option<PathBuf> = None;
    let mut to: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--to" => {
                to = Some(flag_value(rest, i, "--to")?);
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            s if !s.starts_with("--") => {
                source = Some(PathBuf::from(s));
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    let source = source.context(
        "restore needs a snapshot path or session id (see `constant snapshots`)",
    )?;
    let to = to.map(|s| Runtime::parse(&s)).transpose()?;
    let Restored {
        to,
        id,
        path: written_path,
        title,
        receipt,
        cwd,
        source: resolved,
    } = restore_session(&source, to)?;

    let resume = native_resume_cmd(to, &id);

    if json {
        println!(
            "{}",
            serde_json::json!({
                "restored": true,
                "id": &id,
                "path": written_path.display().to_string(),
                "to": to.label(),
                "from_record": resolved.display().to_string(),
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "resume": &resume,
                "trail": &title,
                "receipt": {
                    "turns": receipt.turns,
                    "tools": receipt.tools,
                    "dropped_tools": receipt.dropped_tools,
                    "dropped_reasoning": receipt.dropped_reasoning,
                    "dropped_scaffold": receipt.dropped_scaffold,
                    "redactions": receipt.redactions,
                },
            })
        );
    } else {
        println!("restored → {} session {id}  ({title})", to.label());
        println!("{}", receipt.summary());
        println!(
            "from record: {}",
            term_safe(&resolved.display().to_string())
        );
        if let Some(cwd) = cwd {
            println!("cwd: {}", term_safe(&cwd.display().to_string()));
        }
        println!("resume with: {resume}");
    }
    Ok(())
}

fn run_route(rest: &[String]) -> Result<()> {
    let mut all = false;
    let mut json = false;
    let mut session: Option<PathBuf> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--all" => {
                all = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--session" => {
                session = Some(PathBuf::from(flag_value(rest, i, "--session")?));
                i += 2;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    // Resolve a single-conversation filter when --session is given.
    let conv_id = match &session {
        Some(session) => {
            let resolved = alembic::resolve_session(session)?;
            let (_, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            Some(trail::resume(&resolved, &id).0)
        }
        None => None,
    };

    // --json: emit the fork-DAG the trail already reconstructs, so external
    // tools read lineage without screen-scraping the debug view.
    if json {
        let cwd = if all || conv_id.is_some() {
            None
        } else {
            std::env::current_dir().ok()
        };
        let mut views = trail::route_views(cwd.as_deref());
        if let Some(cid) = &conv_id {
            views.retain(|v| &v.conversation == cid);
        }
        let arr: Vec<_> = views
            .iter()
            .map(|v| {
                let nodes: Vec<_> = v
                    .nodes
                    .iter()
                    .map(|n| {
                        let resume = Runtime::parse(&n.runtime)
                            .ok()
                            .map(|rt| native_resume_cmd(rt, &n.id));
                        serde_json::json!({
                            "alias": n.alias,
                            "runtime": n.runtime,
                            "id": n.id,
                            "path": n.path,
                            "title": n.title,
                            "parent": n.parent_alias,
                            "mode": n.mode,
                            "last_from": n.last_from,
                            "last_n": n.last_n,
                            "refreshes": n.refreshes,
                            "active": n.active,
                            "resume": resume,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "conversation": v.conversation,
                    "slug": v.slug,
                    "cwd": v.cwd,
                    "root": v.root_alias,
                    "root_runtime": v.root_runtime,
                    "entries": v.entries,
                    "last_ts": v.last_ts,
                    "nodes": nodes,
                })
            })
            .collect();
        println!("{}", serde_json::Value::Array(arr));
        return Ok(());
    }

    if let Some(cid) = conv_id {
        return trail::print_routes(None, Some(&cid));
    }

    let cwd = if all {
        None
    } else {
        std::env::current_dir().ok()
    };
    trail::print_routes(cwd.as_deref(), None)
}

fn run_status(rest: &[String]) -> Result<()> {
    let mut all = false;
    for arg in rest {
        match arg.as_str() {
            "--all" => all = true,
            other => bail!("unknown flag: {other}"),
        }
    }

    let cwd = if all {
        None
    } else {
        std::env::current_dir().ok()
    };

    println!("constant status");
    match &cwd {
        Some(cwd) => println!("project: {}", term_safe(&cwd.display().to_string())),
        None => println!("scope: all projects"),
    }

    let d = alembic::doctor();
    let mark = |b: bool| if b { "ok" } else { "missing" };
    println!("\nruntimes:");
    println!(
        "  codex    : {} (cli {}, sessions {}, db {})",
        d.codex_version.as_deref().unwrap_or("not found"),
        mark(d.codex_version.is_some()),
        mark(d.codex_store),
        mark(d.codex_db),
    );
    println!(
        "  claude   : {} (cli {}, projects {})",
        d.claude_version.as_deref().unwrap_or("not found"),
        mark(d.claude_version.is_some()),
        mark(d.claude_store),
    );
    println!(
        "  opencode    : {} (cli {}, db {})",
        d.opencode_version.as_deref().unwrap_or("not found"),
        mark(d.opencode_version.is_some()),
        mark(d.opencode_db),
    );
    println!(
        "  antigravity : {} (cli {}, brain {}) — source + headless ask (`agy`)",
        d.antigravity_version.as_deref().unwrap_or("not found"),
        mark(d.antigravity_version.is_some()),
        mark(d.antigravity_store),
    );
    println!(
        "  gemini      : {} (cli {}, store {}) — legacy carry source only",
        d.gemini_version.as_deref().unwrap_or("not found"),
        mark(d.gemini_version.is_some()),
        mark(d.gemini_store),
    );

    println!();
    trail::print_status(cwd.as_deref())?;

    let a = trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    println!("\nlatest sessions:");
    for rt in [
        Runtime::Codex,
        Runtime::Claude,
        Runtime::OpenCode,
        Runtime::Antigravity,
        Runtime::Gemini,
    ] {
        // Keep `status` cheap and privacy-minimal: no transcript reads here.
        // Use `constant sessions --titles` when the prompt-derived title is wanted.
        let sessions = alembic::list_sessions(rt, cwd.as_deref(), false);
        let color = if a.tty { trail::runtime_paint(rt.label()) } else { "" };
        if let Some(s) = sessions.first() {
            let age = s
                .mtime
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| trail::ago(d.as_secs()))
                .unwrap_or_default();
            let known = trail::naming_parts_for_session(&s.id)
                .map(|(n, h, _)| {
                    format!(
                        "  {bold}{}{reset} {dim}\u{b7} {}{reset}",
                        term_safe(&trail::clip(&n, 44)),
                        term_safe(&h)
                    )
                })
                .unwrap_or_default();
            println!(
                "  {color}{:<8}{reset} {dim}{}{reset}  {dim}{age}{reset}{known}",
                s.runtime,
                term_safe(&s.id)
            );
        } else {
            println!("  {color}{:<8}{reset} {dim}none{reset}", rt.label());
        }
    }
    Ok(())
}

fn run_sessions(rest: &[String]) -> Result<()> {
    let mut from: Option<String> = None;
    let mut all = false;
    let mut json = false;
    let mut titles = false;
    let mut plain = false;
    let mut cwd_override: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;
    let mut contains: Option<String> = None;
    let mut scan_limit: usize = 150;
    let mut coverage = false;
    let mut cursor = None;
    let mut include_archived = false;
    let mut budget_ms = 12_000u64;
    let mut query: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--from" => {
                from = Some(flag_value(rest, i, "--from")?);
                i += 2;
            }
            "--cwd" => {
                cwd_override = Some(PathBuf::from(flag_value(rest, i, "--cwd")?));
                i += 2;
            }
            "--limit" => {
                let raw = flag_value(rest, i, "--limit")?;
                let n: usize = raw
                    .parse()
                    .with_context(|| format!("--limit expects a positive integer, got `{raw}`"))?;
                if n == 0 {
                    bail!("--limit must be >= 1");
                }
                limit = Some(n);
                i += 2;
            }
            "--contains" => {
                contains = Some(flag_value(rest, i, "--contains")?);
                i += 2;
            }
            "--coverage" => {
                coverage = true;
                i += 1;
            }
            "--include-archived" => {
                include_archived = true;
                i += 1;
            }
            "--cursor" => {
                cursor = Some(flag_value(rest, i, "--cursor")?);
                coverage = true;
                i += 2;
            }
            "--budget-ms" => {
                budget_ms = flag_value(rest, i, "--budget-ms")?
                    .parse::<u64>()?
                    .clamp(1, 12_000);
                i += 2;
            }
            "--help" | "-h" => {
                println!("constant sessions [QUERY] [--from RUNTIME] [--cwd PATH | --all] [--include-archived]
    [--titles] [--contains TEXT] [--limit N] [--scan-limit N] [--budget-ms N]
    [--coverage] [--cursor TOKEN] [--plain | --json]

--coverage --json returns sessions, coverage, and next_cursor. Repeat the same
filters with --cursor until exhausted. Check read errors before inferring absence.
--contains scouts native session bodies including tool output. --include-archived
adds the separate Codex archived_sessions directory.");
                return Ok(());
            }
            "--scan-limit" => {
                let raw = flag_value(rest, i, "--scan-limit")?;
                let n: usize = raw.parse().with_context(|| {
                    format!("--scan-limit expects a positive integer, got `{raw}`")
                })?;
                scan_limit = n.clamp(1, 2000);
                i += 2;
            }
            "--all" => {
                all = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--titles" => {
                titles = true;
                i += 1;
            }
            "--plain" => {
                plain = true;
                i += 1;
            }
            q if !q.starts_with('-') => {
                if query.is_some() {
                    bail!("sessions takes one search query, e.g. `constant sessions market`");
                }
                query = Some(q.to_lowercase());
                i += 1;
            }
            other => bail!("unknown flag: {other}"),
        }
    }

    // Bare `constant sessions` in a terminal opens the same picker as
    // `constant resume`: the sessions ARE its rows, Enter wakes one hosted.
    // Any query/flag (or a pipe) keeps the scriptable printout below.
    if !plain
        && !coverage
        && !include_archived
        && !json
        && !titles
        && from.is_none()
        && cwd_override.is_none()
        && limit.is_none()
        && contains.is_none()
        && query.is_none()
        && tui::interactive()
    {
        let fwd: Vec<String> = if all {
            vec!["--all".to_string()]
        } else {
            Vec::new()
        };
        return run_resume_cmd(&fwd);
    }

    let cwd = if all {
        None
    } else if let Some(c) = cwd_override {
        Some(c)
    } else {
        std::env::current_dir().ok()
    };
    let runtimes = match from {
        Some(s) => vec![Runtime::parse(&s)?],
        None => vec![
            Runtime::Codex,
            Runtime::Claude,
            Runtime::OpenCode,
            Runtime::Antigravity,
            Runtime::Gemini,
        ],
    };
    let page = alembic::discovery::Request {
        runtimes: &runtimes,
        cwd: cwd.as_deref(),
        query: query.as_deref(),
        contains: contains.as_deref(),
        titles,
        include_archived,
        cursor: cursor.as_deref(),
        limit: limit.unwrap_or(usize::MAX),
        scan_limit,
        budget_ms,
        max_chars: 0,
    }
    .run()?;
    let stats = &page["coverage"];
    let rows = page["sessions"]
        .as_array()
        .expect("discovery returns an array");
    if json {
        if coverage {
            println!("{page}");
            return Ok(());
        }
        // Keep the original array shape for existing scripts.
        println!("{}", page["sessions"]);
    } else {
        let a = trail::ansi();
        let (dim, bold, reset) = (a.dim, a.bold, a.reset);
        for row in rows {
            let field = |key: &str| row[key].as_str().unwrap_or("");
            let mark = if row["has_conversation"] == false {
                "·"
            } else {
                " "
            };
            let runtime = field("runtime");
            let color = if a.tty {
                trail::runtime_paint(runtime)
            } else {
                ""
            };
            let age = trail::ago(row["mtime"].as_u64().unwrap_or_default());
            let label = if field("handle").is_empty() {
                String::new()
            } else {
                format!(
                    "  {bold}{}{reset} {dim}· {}{reset}",
                    term_safe(&trail::clip(field("name"), 44)),
                    term_safe(field("handle"))
                )
            };
            let title = term_safe(&trail::clip(field("title"), 56));
            println!(
                "{mark} {color}{runtime:<8}{reset} {} {dim}{age:>8}{reset}{label}  {title}",
                term_safe(field("id"))
            );
        }
        if rows.is_empty() {
            println!(
                "no sessions matched on this page{}",
                if all {
                    ""
                } else {
                    " in this directory (try --all)"
                }
            );
        }
    }
    if coverage || stats["complete"] != true {
        eprintln!("coverage {stats}");
        if let Some(next) = page["next_cursor"].as_str() {
            eprintln!("Continue with the same filters and --cursor {next}");
        } else if stats["complete"] != true {
            eprintln!(
                "Coverage incomplete. Check the reported read errors before inferring absence."
            );
        }
    }
    Ok(())
}

fn run_doctor(rest: &[String]) -> Result<()> {
    let mut json = false;
    let mut substrate = false;
    let mut workspace_root: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            "--substrate" => {
                substrate = true;
                i += 1;
            }
            "--workspace-root" => {
                workspace_root = Some(PathBuf::from(flag_value(rest, i, "--workspace-root")?));
                i += 2;
            }
            other => bail!("unknown flag: {other}"),
        }
    }
    if substrate {
        return brain::run_doctor_substrate(workspace_root, json);
    }
    if workspace_root.is_some() {
        bail!("--workspace-root requires --substrate");
    }
    let r = alembic::doctor();
    // The one diagnostic that checks for a newer Constant (a single GitHub
    // API GET; quietly skipped offline). Drift fixes ship as releases — this
    // is how an existing install learns one exists.
    let current = env!("CARGO_PKG_VERSION");
    let latest = alembic::latest_release_version();
    let update = latest
        .as_deref()
        .filter(|l| alembic::version_newer(l, current))
        .map(str::to_string);
    let wiring = init::inspect_wiring();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "constant": {
                    "version": current,
                    "latest": latest,
                    "update_available": update.is_some(),
                },
                "autonomic": wiring,
                "codex": {
                    "version": r.codex_version,
                    "supported": alembic::SUPPORTED_CODEX,
                    "store": r.codex_store,
                    "db": r.codex_db,
                },
                "claude": {
                    "version": r.claude_version,
                    "supported": alembic::SUPPORTED_CLAUDE,
                    "store": r.claude_store,
                },
                "opencode": {
                    "version": r.opencode_version,
                    "supported": alembic::SUPPORTED_OPENCODE,
                    "db": r.opencode_db,
                },
                "antigravity": {
                    "version": r.antigravity_version,
                    "supported": alembic::SUPPORTED_ANTIGRAVITY,
                    "store": r.antigravity_store,
                    "ask": true,
                    "carry": true,
                    "target": true,
                    "target_mode": "direct-seed",
                },
                "gemini": {
                    "version": r.gemini_version,
                    "supported": alembic::SUPPORTED_GEMINI,
                    "store": r.gemini_store,
                    "target": false,
                },
            })
        );
    } else {
        let a = trail::ansi();
        let (dim, bold, reset) = (a.dim, a.bold, a.reset);
        let amber = if a.tty { "\x1b[38;5;214m" } else { "" };
        let mark = |b: bool| if b { "ok" } else { "MISSING" };
        println!("{bold}constant doctor{reset}");
        match (&update, &latest) {
            (Some(u), _) => println!(
                "  {bold}constant{reset} : {current} {amber}\u{2014} v{u} AVAILABLE{reset} {dim}\u{b7} brew upgrade kennykankush/constant/constant{reset}"
            ),
            (None, Some(_)) => println!("  {bold}constant{reset} : {current} {dim}(latest){reset}"),
            (None, None) => println!("  {bold}constant{reset} : {current} {dim}(release check skipped \u{2014} offline?){reset}"),
        }
        let rt_line = |rt: &str| -> String {
            if a.tty {
                format!("{}{rt:<11}{reset}", trail::runtime_paint(rt))
            } else {
                format!("{rt:<11}")
            }
        };
        println!(
            "  {} : {} {dim}(cli {}, sessions {}, db {}) \u{2014} validated against {}.x{reset}",
            rt_line("codex"),
            r.codex_version.as_deref().unwrap_or("not found"),
            mark(r.codex_version.is_some()),
            mark(r.codex_store),
            mark(r.codex_db),
            alembic::SUPPORTED_CODEX,
        );
        println!(
            "  {} : {} {dim}(cli {}, projects {}) \u{2014} validated against {}.x{reset}",
            rt_line("claude"),
            r.claude_version.as_deref().unwrap_or("not found"),
            mark(r.claude_version.is_some()),
            mark(r.claude_store),
            alembic::SUPPORTED_CLAUDE,
        );
        println!(
            "  {} : {} {dim}(cli {}, db {}) \u{2014} validated against {}.x{reset}",
            rt_line("opencode"),
            r.opencode_version.as_deref().unwrap_or("not found"),
            mark(r.opencode_version.is_some()),
            mark(r.opencode_db),
            alembic::SUPPORTED_OPENCODE,
        );
        println!(
            "  {} : {} {dim}(cli {}, brain {}) \u{2014} validated against {}.x; source + carry/ask (`agy`){reset}",
            rt_line("antigravity"),
            r.antigravity_version.as_deref().unwrap_or("not found"),
            mark(r.antigravity_version.is_some()),
            mark(r.antigravity_store),
            alembic::SUPPORTED_ANTIGRAVITY,
        );
        println!(
            "  {} : {} {dim}(cli {}, store {}) \u{2014} validated against {}.x; legacy source only{reset}",
            rt_line("gemini"),
            r.gemini_version.as_deref().unwrap_or("not found"),
            mark(r.gemini_version.is_some()),
            mark(r.gemini_store),
            alembic::SUPPORTED_GEMINI,
        );
        println!("\n{bold}autonomic wiring{reset}");
        println!(
            "  {bold}policy{reset}      : {} {dim}(compaction={}, protect_tests={}, loop_breaker={}, live_blocks={}){reset}",
            if wiring.policy_exists { "configured" } else { "default" },
            if wiring.compaction_shield { "ON" } else { "off" },
            if wiring.protect_tests { "ON" } else { "off" },
            if wiring.doom_loop_breaker { "ON" } else { "off" },
            wiring.live_tamper_blocks_logged,
        );
        println!(
            "  {bold}fts5 index{reset}  : {} {dim}({} bytes){reset}",
            if wiring.fts_index_exists { "ok" } else { "uninitialized" },
            wiring.fts_index_bytes,
        );
        let mut any_unwired = false;
        for w in &wiring.runtimes {
            if !w.mcp_wired || !w.skill_installed || w.skill_outdated {
                any_unwired = true;
            }
            let skill_label = if w.skill_outdated {
                "OUTDATED"
            } else {
                mark(w.skill_installed)
            };
            println!(
                "  {} : {dim}skill={}, mcp={}, hooks={}, fail_closed={}{reset}",
                rt_line(&w.runtime),
                skill_label,
                mark(w.mcp_wired),
                if w.runtime == "opencode" {
                    "n/a"
                } else {
                    mark(w.hooks_wired)
                },
                if w.runtime == "opencode" {
                    "n/a"
                } else {
                    mark(w.fail_closed_guard)
                },
            );
        }
        if any_unwired {
            println!("  {dim}hint: run `constant init` to wire MCP, skills, fail-closed hooks, and FTS5 in one command{reset}");
        }
    }
    Ok(())
}

fn print_help() {
    let a = trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    println!(
        "\
{bold}constant{reset} \u{2014} portable agent cognition. Seal, rewind, triage, and verify across harnesses.

{dim}AUTONOMIC IGNITION (ZERO-COMMAND REFLEXES){reset}
  {bold}constant init{reset} {dim}[--runtimes claude,codex,antigravity,opencode|all] [--guard-tests]
        [--dry-run] [--uninstall] [--json]{reset}
        {dim}One-command ignition: wires lean `constant mcp`, installs SKILL.md,
        registers hash-stable fail-closed hooks (`PreCompact`, `SessionStart[compact]`,
        `PreToolUse`, `PostToolUseFailure`, `Stop`), and syncs SQLite FTS5.{reset}

  {bold}constant hook{reset} <EVENT> {dim}[--harness claude|codex|agy]{reset}
        {dim}Stateless sub-20ms hook handler powering compaction immunity, live
        fail-closed test-integrity guards, and doom-loop circuit breaking.{reset}

  {bold}constant policy{reset} {dim}[--protect-tests on|off] [--compaction on|off] [--doom-loop on|off]
                  [--anchor-every N] [--frenzy-threshold N] [--whispers on|off] [--observe off|shadow|audit] [--json]{reset}
  {bold}constant unlock{reset} <PATH|--tests> {dim}[--once] [--ttl SECS] [--json]{reset}
  {bold}constant vow{reset} (set|show|clear) {dim}[--only GLOB] [--forbid GLOB] [--anchor-every N] [--max-edits N] [--json]{reset}
        {dim}Configure subconscious hooks without invalidating Codex /hooks hashes,
        lock task-scoped Nen Vow focus contracts, or grant audited unlocks.{reset}

{dim}SUBCONSCIOUS COGNITION (ENGRAMS · DREAM GATE · PLUTO CHIPS){reset}
  {bold}constant engrams{reset} [list|episodes|diagnostics|observations|add|overrule|shepardize|harvest] {dim}[--repo PATH] [--status ...] [--json]{reset}
        {dim}True-Name Shepardized scars, Talmudic dissents, priors, and reflexes.
        Incompatible dependencies go dormant. Exact restoration can reactivate them.{reset}

  {bold}constant dream{reset} {dim}[--harvest] [--audit-rules FILE] [--verify-engrams] --corpus ... --verify-cmd ... [--dry-run] [--json]{reset}
        {dim}Thymic Dream Gate: zero-LLM scar harvest + counterfactual pinned-worktree
        trials. Preview the complete budget with --dry-run --json.{reset}

  {bold}constant chip{reset} (sync|check|export|inspect|diff|graft) {dim}[--repo PATH] [--out FILE] [--strict] [--prune] [--verified-only] [--json]{reset}
        {dim}Git Cognitive Lockfile (`.constant/chip.json`) & Portable Pluto Chips: sync

  {bold}constant brain{reset} (scan|keygen|pack|unpack|calibrate|status) {dim}[--out FILE.cbrain] [--dry-run] [--trust] [--apply-wiring --approve-plan SHA] [--json]{reset}
        {dim}Encrypted Portable Brain transport (age v1 + zstd), Day-7 conflict reconciliation,
        two-step sanitized wiring activation, and Day-14 repo address calibration.{reset}
        verified scars across teammates/CI (`check --strict --prune`) and auto-whisper on `git pull`.{reset}

  {bold}constant rescue{reset} {dim}[--to RT[:MODEL]] [--from RT | --session S] [--compare-severed]
        [--verify-cmd CMD] [--no-protect-tests] [--apply] [--dry-run] [--json]{reset}
        {dim}1-command Severed Innie doom-loop breaker: strips 100% of prior assistant
        excuses, runs in an isolated git worktree behind `--protect-tests`, and returns an apply-ready patch.{reset}

{dim}AGENT & CONSULT{reset}
  {bold}constant ask{reset} --to RT[:MODEL][,RT[:MODEL]...] {dim}(--from RT | --session PATH_OR_ID){reset}
        {dim}--question TEXT [--with-tools] [--render full|paged|triage|severed] [--sever] [--compare-severed]
        [--until-turn K] [--isolate auto|worktree|readonly|none] [--verify-cmd CMD]
        [--protect-tests] [--protect-paths PATH[,...]] [--restore-protected]
        [--timeout SECS] [--json] [--dry-run]{reset}
        {dim}Agent-native consultation: seal one frozen Dry Master and re-amp it
        headlessly across one or multiple runtimes/models in parallel
        (`--to claude:sonnet,claude:opus,codex:gpt-5.4,antigravity`). Supports
        `--render triage`, `--sever` / `--compare-severed` (Severed Innie vs. full mind),
        `--until-turn K` rewind, `--protect-tests`, `--verify-cmd`, exact token/cache
        receipts, and persisted patches landable via `constant apply`.{reset}

  {bold}constant apply{reset} <RUN_ID|latest> {dim}[TARGET] [--dir PATH] [--dry-run] [--force] [--receipt] [--json]{reset}
        {dim}Land a verified, untampered worktree patch from `~/.constant/runs/`
        after checking its SHA-256 and `git apply --check`, and emit a PR-ready
        Cognitive Receipt. Use `constant runs` to list recent saved runs.{reset}

  {bold}constant relay{reset} [--to] RT {dim}[--from RT | --session S] [--until-turn K] [--render triage|paged|full]
        [--no-tools] [--exec] [--yolo] [--dry-run] [--json]{reset}
        {dim}1-command mid-task usage-cliff rescue: auto-detects the freshest active
        session in `cwd`, seals the Dry Master, applies compiler-grade triage,
        attaches redacted live `git status` / `diff --stat` ground truth, and
        materializes a resumable session in the rival harness (`--exec` jumps in).{reset}

  {bold}constant rewind{reset} <SESSION|HANDLE|PATH> --turn K {dim}[--to RT[:MODEL][,...]]
        [--question TEXT] [--with-tools] [--render full|paged|triage]
        [--isolate MODE] [--pin-commit] [--verify-cmd CMD] [--protect-tests] [--json] [--dry-run]{reset}
        {dim}Time-travel a thread back to Turn K (before a hallucination or compaction
        cliff) and fork fresh into a native session or consult headlessly.
        Never thins the sealed Dry Master.{reset}

  {bold}constant mcp{reset}
        {dim}Run Constant as a native stdio MCP server exposing 12 token-budgeted agent
        tools (runtimes, sessions, record, FTS5 search, recall, carry, rewind,
        parallel/severed ask, runs/receipts, vow, engrams/chips, dream) with self-recovering AX errors.{reset}

  {bold}constant replay{reset} --corpus HANDLE|PATH|DIR --targets RT[:MODEL][,...]
        {dim}[--turn auto|K] [--question TEXT] [--with-tools] [--render full|paged|triage]
        [--compare-renders full,triage] [--ablate-file CLAUDE.md]
        [--isolate MODE] [--pin-commit | --decision-commit SHA] [--verify-cmd CMD] [--protect-tests]
        [--trials N] [--max-runs N] [--out REPORT.json] [--json] [--dry-run]{reset}
        {dim}Counterfactual differential replay, blinded instruction ablation
        (`--ablate-file`), and side-by-side render comparison (`--compare-renders`)
        across archived Dry Masters with tamper-proof verification & token receipts.{reset}

  {bold}constant runtimes{reset} {dim}[--json]{reset}
        {dim}List all available runtimes across built-ins, configured ACP agents,
        and discovered constant-adapter-<name> plugins with capability flags.{reset}

  {bold}constant carry{reset} --to codex|claude|opencode|<plugin> {dim}[--from RT | --session PATH_OR_ID]
        [--json] [--dry-run] [--debug] [--new] [--with-tools]
        [--render full|paged|triage] [--tail CHARS] [--until-turn K]{reset}
        {dim}Carry a conversation into the target's native session and print the
        receipt + resume command. --render triage pins constraints, prunes
        dead-store duplicate reads, folds resolved errors, keeps live failures.{reset}

  {bold}constant integration{reset} {dim}[install|uninstall|mcp-config] [claude|codex|opencode|all] [--json]{reset}
        {dim}Install Constant's agent skill per runtime, or emit MCP client config.{reset}

{dim}THE DRY MASTER RECORD{reset}  {dim}\u{2014} full redacted turns + tool traffic + receipt + sha256{reset}
  {bold}constant record{reset} {dim}(--from RT | --session PATH_OR_ID) [--force] [--quiet] [--json]{reset}
        {dim}Seal a dry master snapshot without writing any target projection.
        Idempotent by source SHA-256 (safe for PreCompact / SessionEnd hooks).{reset}

  {bold}constant search{reset} (HANDLE | --all) QUERY {dim}[--ch N | chNN] [--tools] [--role user|assistant] [--limit N] [--json]{reset}
        {dim}Deterministic zero-LLM lexical & BM25 SQLite FTS5 search across one
        Dry Master or ALL recorded sessions (`--all`) in <5ms; prints `recall` cmds.{reset}

  {bold}constant index{reset} {dim}[--rebuild] [--json]{reset}
        {dim}Sync or rebuild the derived `~/.constant/index.sqlite` FTS5 search view.{reset}

  {bold}constant recall{reset} HANDLE {dim}[chNN] [TURN | A-B] [--tools] [--json]{reset}
        {dim}Read filed turns (and with --tools, redacted tool calls/outputs) back
        from the record verbatim by address (ch04\u{b7}12). Read-only.{reset}

  {bold}constant snapshots{reset} {dim}[--all] [--full]{reset}
        {dim}List the record volumes per conversation (--full shows paths).{reset}

  {bold}constant audit{reset} {dim}[HANDLE] [--all] [--json] [--tail CHARS]{reset}
        {dim}Per chapter, what a paged render keeps verbatim vs files (recallable).{reset}

  {bold}constant restore{reset} SNAPSHOT {dim}[--to codex|claude|opencode] [--json]{reset}
        {dim}Reprint a fresh native session from any volume. Never overwrites.{reset}

  {bold}constant purge{reset} {dim}(HANDLE | --match-sha PREFIX | --older-than DAYS) [--dry-run] [--json]{reset}
        {dim}Atomically expunge matching Dry Master snapshots and ledger entries
        strictly under ~/.constant/ (never touches native runtime stores).{reset}

{dim}EXPLORE, NAME & MOVE{reset}
  {bold}constant trail{reset} {dim}[--all] [--plain] [--full] [--events]{reset}
        {dim}In a terminal: interactive explorer \u{2014} search conversations, inspect dry
        master metadata, toggle tool events with `t`, read turns verbatim.
        --plain prints cards instead.{reset}
  {bold}constant sessions{reset} {dim}[QUERY] [--from RT] [--all] [--include-archived] [--titles]
        [--contains TEXT] [--scan-limit N] [--coverage] [--cursor TOKEN] [--plain] [--json]{reset}
        {dim}Discover sessions on disk, newest first, linked to their handles.{reset}
  {bold}constant ps{reset} {dim}[--deep] [--json]{reset}
        {dim}Every live agent process right now (alias: `live`). Read-only.{reset}
  {bold}constant status{reset} {dim}[--all]{reset}    {bold}constant doctor{reset} {dim}[--substrate] [--json]{reset}    {bold}constant route{reset} {dim}[--all] [--json]{reset}
        {dim}Orientation \u{b7} runtime/codec preflight + substrate X-ray \u{b7} fork-graph.{reset}
  {bold}constant brain{reset} {dim}scan [--workspace-root PATH] [--json]{reset}
        {dim}Read-only offline audit of native memories, configs, vault & secrets.{reset}
  {bold}constant export{reset} {dim}(--from RT | --session PATH) [--out FILE]{reset}
        {dim}The distilled, redacted neutral IR of a thread (stdout or FILE).{reset}
  {bold}constant rename{reset} {dim}[--of HANDLE]{reset} NEW NAME...
        {dim}Lock a human title on a conversation (native pickers re-stamped).{reset}
  {bold}constant pack{reset} HANDLE {dim}[--out FILE]{reset}   {bold}constant unpack{reset} FILE
        {dim}Bundle a conversation (ledger + record volumes) to move across machines.{reset}

{dim}INTERACTIVE HOST (OPTIONAL TERMINAL MODE){reset}
  {bold}constant host{reset} [codex|claude|opencode] {dim}[--prefix C-t] [--with-tools] [--no-bar] [--render full|paged]{reset}
        {dim}Host an agent CLI in a PTY with live prefix switching (default Ctrl-B:
        c/x/o switch, H handover, t trail graph, : command line, d quit).{reset}
  {bold}constant resume{reset} [QUERY] {dim}[--in RT] [--list] [--all] [--prefix C-t] [--with-tools] [--no-bar] [--render paged]{reset}
        {dim}Interactive session picker or re-host a conversation from the trail.{reset}

{dim}CLAUDE MODEL{reset}
  {dim}Carried Claude sessions follow your default model; pin one with:{reset}
      CONSTANT_CLAUDE_MODEL=sonnet constant carry --from codex --to claude

{dim}AGENTS{reset}
  {dim}Are you an AI? Use these only if your task involves Constant:{reset}
    {dim}How to use Constant (ask, record, search, recall, carry):{reset} constant --skill
    {dim}SKIP that if a Constant skill is already in your context.{reset}
"
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn install_channel_judges_paths() {
        use super::{install_channel, InstallChannel};
        assert_eq!(
            install_channel("/opt/homebrew/Cellar/constant/0.3.1/bin/constant"),
            InstallChannel::Brew
        );
        assert_eq!(
            install_channel("/home/linuxbrew/.linuxbrew/bin/constant"),
            InstallChannel::Brew
        );
        assert_eq!(
            install_channel("/Users/x/.cargo/bin/constant"),
            InstallChannel::Cargo
        );
        assert_eq!(
            install_channel("/Users/x/.local/bin/constant"),
            InstallChannel::Standalone
        );
    }
}
