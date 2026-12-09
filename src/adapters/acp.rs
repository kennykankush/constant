//! Agent Client Protocol (ACP) client over JSON-RPC 2.0 stdio.
//!
//! ACP ("LSP for AI coding agents", Zed + JetBrains) standardizes talking to
//! coding agents (`initialize` -> `session/new` -> `session/prompt`), while
//! leaving cross-agent session portability out of scope. Constant bridges that
//! exact seam: Constant holds the unedited Dry Master and drives any
//! ACP-speaking agent uniformly through this lean, zero-dependency client.
//!
//! Safety posture: any `session/request_permission` prompt sent by the agent
//! during headless consultation is answered with `outcome: "cancelled"` so an
//! ACP agent cannot hang waiting for interactive approval or silently mutate
//! workspace files.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::adapters::{AcpConfig, DirectAskOutcome, compile_dry_replay_prompt};
use crate::alembic::ir::UniversalSession;

/// Invoke an ACP-speaking coding agent headlessly with the unedited Dry Master
/// and `question`, collecting streamed `session/update` text chunks until
/// `session/prompt` completes.
pub fn ask_acp(
    cfg: &AcpConfig,
    session: &UniversalSession,
    question: &str,
    cwd: &Path,
    with_tools: bool,
    handle: Option<&str>,
    deadline: Instant,
) -> Result<DirectAskOutcome> {
    let prompt_text = compile_dry_replay_prompt(session, question, with_tools, handle, Some(cwd));

    let mut cmd = Command::new(&cfg.command);
    cmd.args(&cfg.args)
        .env(crate::hook::HOOK_DEPTH_ENV, "1")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &cfg.env {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("could not start ACP agent `{}` ({})", cfg.name, cfg.command))?;
    let child_pid = child.id();
    let mut stdin = child.stdin.take().context("ACP child stdin unavailable")?;
    let stdout = child.stdout.take().context("ACP child stdout unavailable")?;
    let stderr = child.stderr.take().context("ACP child stderr unavailable")?;

    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    let reader_handle = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(Ok(line.clone())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        let mut reader = BufReader::new(stderr);
        let _ = std::io::Read::read_to_string(&mut reader, &mut buf);
        buf
    });

    let result = run_acp_session(
        &cfg.name,
        &mut stdin,
        &rx,
        cwd,
        &prompt_text,
        deadline,
    );

    // Tear down cleanly: drop stdin (EOF), wait briefly, then kill entire process group before reaping.
    drop(stdin);
    reap_child(&mut child, child_pid, Duration::from_millis(500));
    let _ = reader_handle.join();
    let stderr_text = stderr_handle.join().unwrap_or_default();

    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            let trimmed = stderr_text.trim();
            if trimmed.is_empty() {
                Err(err)
            } else {
                let clipped: String = trimmed.chars().take(4096).collect();
                Err(anyhow::anyhow!("{err:#}\nstderr: {clipped}"))
            }
        }
    }
}

fn run_acp_session(
    name: &str,
    stdin: &mut ChildStdin,
    rx: &Receiver<Result<String, String>>,
    cwd: &Path,
    prompt_text: &str,
    deadline: Instant,
) -> Result<DirectAskOutcome> {
    // 1. initialize
    send_rpc(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientCapabilities": {},
                "clientInfo": {
                    "name": "constant",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        }),
    )?;
    let (init_res, _) = wait_for_response(name, stdin, rx, 1, deadline)?;
    let agent_model = init_res
        .get("agentInfo")
        .and_then(|i| i.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // 2. session/new
    send_rpc(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": cwd.display().to_string(),
                "mcpServers": [],
            }
        }),
    )?;
    let (new_res, _) = wait_for_response(name, stdin, rx, 2, deadline)?;
    let session_id = new_res
        .get("sessionId")
        .and_then(Value::as_str)
        .context("ACP `session/new` response omitted `sessionId`")?
        .to_string();

    // 3. session/prompt — stream chunks until response id == 3 arrives.
    send_rpc(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "text",
                        "text": prompt_text,
                    }
                ]
            }
        }),
    )?;
    let (prompt_res, mut collected) = wait_for_response(name, stdin, rx, 3, deadline)?;
    if collected.trim().is_empty()
        && let Some(fallback) = extract_prompt_result_text(&prompt_res)
    {
        collected = fallback;
    }

    let answer = collected.trim().to_string();
    if answer.is_empty() {
        bail!("ACP agent `{name}` finished `session/prompt` without emitting any text");
    }

    let usage = prompt_res
        .get("usage")
        .and_then(crate::usage::extract_from_json_value);
    Ok(DirectAskOutcome {
        answer,
        model: agent_model,
        session: Some(session_id),
        resume: None,
        usage,
    })
}

fn send_rpc(stdin: &mut ChildStdin, payload: &Value) -> Result<()> {
    let line = serde_json::to_string(payload)?;
    stdin.write_all(line.as_bytes())?;
    stdin.write_all(b"\n")?;
    stdin.flush()?;
    Ok(())
}

/// Read JSON-RPC frames until the response matching `want_id` arrives,
/// accumulating any `session/update` agent text chunks and safely cancelling
/// interactive permission requests.
fn wait_for_response(
    name: &str,
    stdin: &mut ChildStdin,
    rx: &Receiver<Result<String, String>>,
    want_id: i64,
    deadline: Instant,
) -> Result<(Value, String)> {
    let mut text = String::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            bail!("ACP agent `{name}` timed out waiting for response id {want_id}");
        }
        let line = match rx.recv_timeout(deadline - now) {
            Ok(Ok(line)) => line,
            Ok(Err(e)) => bail!("failed reading stdout from ACP agent `{name}`: {e}"),
            Err(RecvTimeoutError::Timeout) => {
                bail!("ACP agent `{name}` timed out waiting for response id {want_id}");
            }
            Err(RecvTimeoutError::Disconnected) => {
                bail!("ACP agent `{name}` closed stdout before answering request {want_id}");
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Tolerate stray non-JSON startup banner lines on stdout rather than
        // aborting mid-handshake; real RPC frames are JSON objects.
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(obj) = msg.as_object() else {
            continue;
        };

        // Incoming response matching our request id.
        if obj.get("id").and_then(Value::as_i64) == Some(want_id) && !obj.contains_key("method") {
            if let Some(err) = obj.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown ACP error");
                bail!("ACP agent `{name}` returned error {code}: {message}");
            }
            let res = obj.get("result").cloned().unwrap_or(Value::Null);
            return Ok((res, text));
        }

        // Server -> client notification or request.
        match obj.get("method").and_then(Value::as_str) {
            Some("session/update") => {
                if let Some(params) = obj.get("params") {
                    collect_update_text(params, &mut text);
                }
            }
            Some("session/request_permission") => {
                if let Some(req_id) = obj.get("id") {
                    let _ = send_rpc(
                        stdin,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "outcome": {
                                    "outcome": "cancelled"
                                }
                            }
                        }),
                    );
                }
            }
            Some(_) => {
                // Unknown server-initiated request carrying an id: respond with
                // JSON-RPC Method Not Found (-32601) so the agent never stalls.
                if let Some(req_id) = obj.get("id") {
                    let _ = send_rpc(
                        stdin,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": "method not supported by constant headless client"
                            }
                        }),
                    );
                }
            }
            None => {}
        }
    }
}

/// Extract assistant text chunks from an ACP `session/update` notification.
/// Supports the standard `{ update: { sessionUpdate: "agent_message_chunk",
/// content: { type: "text", text: "..." } } }` shape as well as array content
/// blocks used by early ACP implementations.
fn collect_update_text(params: &Value, out: &mut String) {
    let update = params.get("update").unwrap_or(params);
    let kind = update
        .get("sessionUpdate")
        .or_else(|| update.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !matches!(
        kind,
        "agent_message_chunk" | "agent_message" | "message_chunk" | ""
    ) {
        return;
    }
    match update.get("content") {
        Some(Value::Object(obj)) => {
            if obj.get("type").and_then(Value::as_str).unwrap_or("text") == "text"
                && let Some(t) = obj.get("text").and_then(Value::as_str)
            {
                out.push_str(t);
            }
        }
        Some(Value::Array(blocks)) => {
            for b in blocks {
                if b.get("type").and_then(Value::as_str).unwrap_or("text") == "text"
                    && let Some(t) = b.get("text").and_then(Value::as_str)
                {
                    out.push_str(t);
                }
            }
        }
        Some(Value::String(s)) => out.push_str(s),
        _ => {}
    }
}

fn extract_prompt_result_text(result: &Value) -> Option<String> {
    if let Some(s) = result.get("text").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(arr) = result.get("content").and_then(Value::as_array) {
        let joined: String = arr
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("");
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

fn reap_child(child: &mut Child, child_pid: u32, grace: Duration) {
    let start = Instant::now();
    while start.elapsed() < grace {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_update_text_reads_standard_and_array_shapes() {
        let mut buf = String::new();
        collect_update_text(
            &json!({
                "sessionId": "s1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "Hello " }
                }
            }),
            &mut buf,
        );
        collect_update_text(
            &json!({
                "sessionId": "s1",
                "update": {
                    "sessionUpdate": "agent_thought_chunk",
                    "content": { "type": "text", "text": "secret reasoning" }
                }
            }),
            &mut buf,
        );
        collect_update_text(
            &json!({
                "sessionId": "s1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": [
                        { "type": "text", "text": "world." }
                    ]
                }
            }),
            &mut buf,
        );
        assert_eq!(buf, "Hello world.");
    }
}
