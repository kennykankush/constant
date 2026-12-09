//! External adapter plugin protocol (`constant-adapter-<name>`).
//!
//! Any executable named `constant-adapter-<slug>` in `~/.constant/adapters/` or
//! on `$PATH` plugs a new coding runtime into Constant without modifying
//! Constant's Rust binary.
//!
//! Four-verb JSON-over-stdio contract:
//! - `manifest`             -> stdout JSON `{ name, version?, capabilities }`
//! - `read <path-or-id>`    -> stdout `UniversalSession` JSON (`transession/v1`)
//! - `write`                -> stdin `{ session, title? }` -> stdout `{ id, path?, resume? }`
//! - `ask`                  -> stdin `{ session, question, cwd, with_tools }` -> stdout `{ answer, model?, session?, resume? }`

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::adapters::{Capabilities, DirectAskOutcome, PluginSpec, RuntimeId};
use crate::alembic::ir::UniversalSession;

const PREFIX: &str = "constant-adapter-";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub capabilities: Capabilities,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PluginWriteOutcome {
    pub id: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub resume: Option<String>,
}

#[derive(Deserialize)]
struct PluginAskResponse {
    answer: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    resume: Option<String>,
    #[serde(default)]
    usage: Option<serde_json::Value>,
}

/// Discover executable `constant-adapter-<name>` plugins in
/// `~/.constant/adapters/` first, then across `$PATH`. First match per slug wins.
pub fn discover_plugins() -> Vec<PluginSpec> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".constant").join("adapters"));
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }

    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        for path in names {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(raw_slug) = file_name.strip_prefix(PREFIX) else {
                continue;
            };
            let Ok(id) = RuntimeId::parse(raw_slug) else {
                continue;
            };
            if !is_executable_file(&path) {
                continue;
            }
            if seen.insert(id.clone()) {
                found.push(PluginSpec {
                    id,
                    executable: path,
                });
            }
        }
    }
    found
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Query a plugin's `manifest`.
pub fn manifest(spec: &PluginSpec, timeout: Duration) -> Result<PluginManifest> {
    let stdout = run_plugin(&spec.executable, &["manifest"], None, None, Instant::now() + timeout)?;
    serde_json::from_str(&stdout).with_context(|| {
        format!(
            "plugin `{}` returned invalid manifest JSON",
            spec.id
        )
    })
}

/// Ask a plugin to read a native session reference into Constant's neutral IR.
#[allow(dead_code)]
pub fn read_session(
    spec: &PluginSpec,
    session_ref: &str,
    timeout: Duration,
) -> Result<UniversalSession> {
    let stdout = run_plugin(
        &spec.executable,
        &["read", session_ref],
        None,
        None,
        Instant::now() + timeout,
    )?;
    serde_json::from_str(&stdout).with_context(|| {
        format!(
            "plugin `{}` `read` did not return valid UniversalSession JSON",
            spec.id
        )
    })
}

/// Ask a plugin to materialize a Constant Dry Master into its own native store.
pub fn write_session(
    spec: &PluginSpec,
    session: &UniversalSession,
    title: Option<&str>,
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<PluginWriteOutcome> {
    let payload = serde_json::to_string(&serde_json::json!({
        "session": session,
        "title": title,
    }))?;
    let stdout = run_plugin(
        &spec.executable,
        &["write"],
        Some(&payload),
        cwd,
        Instant::now() + timeout,
    )?;
    let out: PluginWriteOutcome = serde_json::from_str(&stdout).with_context(|| {
        format!(
            "plugin `{}` `write` did not return valid JSON (`id` required)",
            spec.id
        )
    })?;
    if out.id.trim().is_empty() {
        bail!("plugin `{}` `write` returned an empty session id", spec.id);
    }
    Ok(out)
}

/// Ask a plugin to answer `question` from a sealed Dry Master headlessly.
pub fn ask_plugin(
    spec: &PluginSpec,
    session: &UniversalSession,
    question: &str,
    cwd: &Path,
    with_tools: bool,
    readonly: bool,
    deadline: Instant,
) -> Result<DirectAskOutcome> {
    let payload = serde_json::to_string(&serde_json::json!({
        "session": session,
        "question": question,
        "cwd": cwd.display().to_string(),
        "with_tools": with_tools,
        "readonly": readonly,
    }))?;
    let stdout = run_plugin(&spec.executable, &["ask"], Some(&payload), Some(cwd), deadline)?;
    let resp: PluginAskResponse = serde_json::from_str(&stdout).with_context(|| {
        format!(
            "plugin `{}` `ask` did not return valid JSON (`answer` required)",
            spec.id
        )
    })?;
    let answer = resp.answer.trim().to_string();
    if answer.is_empty() {
        bail!("plugin `{}` returned an empty answer", spec.id);
    }
    let usage = resp
        .usage
        .as_ref()
        .and_then(crate::usage::extract_from_json_value);
    Ok(DirectAskOutcome {
        answer,
        model: resp.model,
        session: resp.session,
        resume: resp.resume,
        usage,
    })
}

fn run_plugin(
    executable: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
    cwd: Option<&Path>,
    deadline: Instant,
) -> Result<String> {
    let mut cmd = Command::new(executable);
    cmd.args(args)
        .env(crate::hook::HOOK_DEPTH_ENV, "1")
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd.filter(|d| d.is_dir()) {
        cmd.current_dir(dir);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("could not execute plugin {}", executable.display()))?;
    let child_pid = child.id();
    let stdout = child.stdout.take().context("plugin stdout unavailable")?;
    let stderr = child.stderr.take().context("plugin stderr unavailable")?;
    let out_reader = std::thread::spawn(move || read_all(stdout));
    let err_reader = std::thread::spawn(move || read_all(stderr));

    let stdin_writer = if let Some(payload) = stdin_payload {
        let mut stdin = child.stdin.take().context("plugin stdin unavailable")?;
        let owned = payload.to_string();
        Some(std::thread::spawn(move || {
            let _ = stdin.write_all(owned.as_bytes());
        }))
    } else {
        None
    };

    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    if let Some(writer) = stdin_writer {
        let _ = writer.join();
    }

    // Drain readers briefly; kill lingering background grandchildren holding
    // stdout/stderr open so plugin invocations never hang past deadline.
    let drain_limit = (Instant::now() + Duration::from_millis(200)).min(deadline);
    while (!out_reader.is_finished() || !err_reader.is_finished()) && Instant::now() < drain_limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !out_reader.is_finished() || !err_reader.is_finished() {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
        }
    }

    let out_bytes = out_reader
        .join()
        .map_err(|_| anyhow::anyhow!("plugin stdout reader panicked"))?;
    let err_bytes = err_reader
        .join()
        .map_err(|_| anyhow::anyhow!("plugin stderr reader panicked"))?;
    let out_str = String::from_utf8_lossy(&out_bytes).into_owned();
    let err_str = String::from_utf8_lossy(&err_bytes).into_owned();

    if timed_out {
        bail!("plugin {} timed out", executable.display());
    }
    if !status.success() {
        let detail = err_str.trim();
        if detail.is_empty() {
            bail!("plugin {} exited with {status}", executable.display());
        } else {
            let clipped: String = detail.chars().take(4096).collect();
            bail!("plugin {} exited with {status}\nstderr: {clipped}", executable.display());
        }
    }
    Ok(out_str)
}

fn read_all(mut stream: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    buf
}
