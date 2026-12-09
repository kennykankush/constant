//! Runtime definitions: which agent CLIs Constant can host, and how to launch them.

use anyhow::{Result, bail};
use portable_pty::CommandBuilder;
use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Runtime {
    Codex,
    Claude,
    Gemini,
    OpenCode,
    Antigravity,
}

impl Runtime {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_lowercase().as_str() {
            "codex" | "x" => Runtime::Codex,
            "claude" | "c" => Runtime::Claude,
            "gemini" | "g" => Runtime::Gemini,
            "opencode" | "o" => Runtime::OpenCode,
            "antigravity" | "agy" | "a" => Runtime::Antigravity,
            other => bail!(
                "unknown runtime: {other} (use codex|claude|opencode|antigravity|gemini)"
            ),
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Runtime::Codex => "codex",
            Runtime::Claude => "claude",
            Runtime::Gemini => "gemini",
            Runtime::OpenCode => "opencode",
            Runtime::Antigravity => "antigravity",
        }
    }

    pub fn bin(self) -> &'static str {
        match self {
            Runtime::Antigravity => "agy",
            _ => self.label(),
        }
    }

    /// Build a fresh interactive launch command for this runtime. When
    /// `session_id` is given and the runtime supports declaring one (claude's
    /// `--session-id`), the child's identity is KNOWN to the harness from
    /// birth instead of inferred from the filesystem later.
    ///
    /// portable-pty's CommandBuilder does NOT inherit the parent environment by
    /// default, so we copy it explicitly — PATH, HOME, TERM all matter for the
    /// child TUI to behave natively.
    pub fn fresh_command(self, session_id: Option<&str>, yolo: bool) -> CommandBuilder {
        let mut args: Vec<&str> = match (self, session_id) {
            (Runtime::Claude, Some(id)) => vec!["--session-id", id],
            _ => vec![],
        };
        args.extend(self.isolation_flags());
        let model = self.model_flags();
        args.extend(model.iter().map(String::as_str));
        if yolo && let Some(flag) = self.yolo_flag() {
            args.push(flag);
        }
        self.command(&args)
    }

    /// Build a command that resumes an existing native session by id
    /// (`claude -r <id>` / `codex resume <id>`).
    pub fn resume_command(self, session_id: &str, yolo: bool) -> CommandBuilder {
        let mut args: Vec<&str> = match self {
            Runtime::Codex => vec!["resume", session_id],
            Runtime::Claude => vec!["-r", session_id],
            Runtime::Gemini => vec!["--resume", session_id],
            Runtime::OpenCode => vec!["-s", session_id],
            Runtime::Antigravity => vec!["--conversation", session_id],
        };
        args.extend(self.isolation_flags());
        let model = self.model_flags();
        args.extend(model.iter().map(String::as_str));
        if yolo && let Some(flag) = self.yolo_flag() {
            args.push(flag);
        }
        self.command(&args)
    }

    /// The resume command a human types to reopen a native session — the same
    /// isolation flags the harness itself passes, so a printed hint never
    /// resumes a stale daemon-held copy of a thread Constant just rewrote.
    pub fn resume_hint(self, session_id: &str) -> String {
        let base = match self {
            Runtime::Codex => format!("codex resume {session_id}"),
            Runtime::Claude => format!("claude -r {session_id}"),
            Runtime::Gemini => format!("gemini --resume {session_id}"),
            Runtime::OpenCode => format!("opencode -s {session_id}"),
            Runtime::Antigravity => format!("agy -r {session_id}"),
        };
        let model = self.model_flags();
        self.isolation_flags()
            .iter()
            .copied()
            .chain(model.iter().map(String::as_str))
            .fold(base, |cmd, flag| format!("{cmd} {flag}"))
    }

    /// Build the non-interactive resume invocation used by `constant ask`.
    /// The question itself is sent over stdin by the caller: that keeps it out
    /// of the process list, avoids argv limits, and lets Codex use its explicit
    /// stdin prompt marker.
    #[cfg(test)]
    pub fn ask_args(self, session_id: &str) -> Result<Vec<String>> {
        self.ask_args_readonly(session_id, false)
    }

    /// Non-interactive resume invocation with optional read-only sandbox flags
    /// (`--isolate readonly`). Only injects flags verified against the real
    /// runtime CLIs:
    /// - codex:  `codex [--no-daemon] exec -s read-only resume <id> -`
    /// - claude: `claude -p --permission-mode plan -r <id>`
    /// - opencode: permission policy is config-driven (no CLI flag invented)
    pub fn ask_args_readonly(self, session_id: &str, readonly: bool) -> Result<Vec<String>> {
        self.ask_args_readonly_with_model(session_id, readonly, None)
    }

    /// Non-interactive invocation with optional read-only sandbox flags and an
    /// explicit per-target `--model <M>` pin (for `<harness>:<model>` cells).
    /// Places `--model` in each CLI's verified position (e.g., before `resume`
    /// on `codex exec`).
    pub fn ask_args_readonly_with_model(
        self,
        session_id: &str,
        readonly: bool,
        model_override: Option<&str>,
    ) -> Result<Vec<String>> {
        let pinned = model_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut args: Vec<String> = match self {
            Runtime::Codex => {
                let mut args = Vec::new();
                if crate::alembic::codex_supports_no_daemon() {
                    args.push("--no-daemon".to_string());
                }
                args.push("exec".to_string());
                if let Some(m) = &pinned {
                    args.push("--model".to_string());
                    args.push(m.clone());
                }
                if readonly {
                    args.push("-s".to_string());
                    args.push("read-only".to_string());
                }
                args.extend(
                    ["resume", session_id, "-"]
                        .into_iter()
                        .map(str::to_string),
                );
                args
            }
            Runtime::Claude => {
                let mut args = vec!["-p".to_string()];
                if readonly {
                    args.push("--permission-mode".to_string());
                    args.push("plan".to_string());
                }
                args.push("-r".to_string());
                args.push(session_id.to_string());
                if let Some(m) = &pinned {
                    args.push("--model".to_string());
                    args.push(m.clone());
                } else {
                    args.extend(self.model_flags());
                }
                args
            }
            Runtime::OpenCode => {
                let mut args = vec!["run".to_string()];
                if crate::alembic::opencode_v2() {
                    args.push("--standalone".to_string());
                }
                if readonly {
                    // Use OpenCode's built-in read-only `plan` agent so
                    // `--isolate readonly` actually enforces read-only posture (F-016c).
                    args.push("--agent".to_string());
                    args.push("plan".to_string());
                }
                if let Some(m) = &pinned {
                    args.push("--model".to_string());
                    args.push(m.clone());
                }
                args.push("--session".to_string());
                args.push(session_id.to_string());
                args
            }
            Runtime::Antigravity => {
                // Antigravity runs direct Dry Master replay over NDJSON stdin/stdout
                // (`agy --input-format stream-json --output-format stream-json`),
                // keeping arbitrarily long conversations out of argv and returning
                // a real resumable `conversation_id`. Under `--isolate readonly`,
                // `--mode plan --sandbox` enforces research-only execution.
                let mut args = vec![
                    "--input-format".to_string(),
                    "stream-json".to_string(),
                    "--output-format".to_string(),
                    "stream-json".to_string(),
                    "--disable-slash-commands".to_string(),
                ];
                if readonly {
                    args.push("--mode".to_string());
                    args.push("plan".to_string());
                    args.push("--sandbox".to_string());
                }
                if let Some(m) = &pinned {
                    args.push("--model".to_string());
                    args.push(m.clone());
                } else {
                    args.extend(self.model_flags());
                }
                args
            }
            Runtime::Gemini => {
                bail!("{} is not a verified headless ask target", self.label())
            }
        };
        if !matches!(self, Runtime::Claude | Runtime::Antigravity) && pinned.is_none() {
            args.extend(self.model_flags());
        }
        Ok(args)
    }

    /// A process command for asking this runtime to continue `session_id`,
    /// optionally constrained to read-only execution and/or pinned to `model_override`.
    pub fn ask_command_readonly_with_model(
        self,
        session_id: &str,
        readonly: bool,
        model_override: Option<&str>,
    ) -> Result<Command> {
        let args = self.ask_args_readonly_with_model(session_id, readonly, model_override)?;
        let mut cmd = Command::new(self.bin());
        cmd.args(args);
        Ok(cmd)
    }

    /// `--model <m>` for claude when `CONSTANT_CLAUDE_MODEL` pins one (an alias
    /// like `sonnet` or a full id). Unset, claude resumes a carried session on
    /// the user's own default model (see the claude writer's CARRIED_MODEL).
    fn model_flags(self) -> Vec<String> {
        match self {
            Runtime::Claude => claude_model_pin(std::env::var("CONSTANT_CLAUDE_MODEL").ok())
                .map(|m| vec!["--model".to_string(), m])
                .unwrap_or_default(),
            Runtime::Antigravity => claude_model_pin(
                std::env::var("CONSTANT_ANTIGRAVITY_MODEL")
                    .ok()
                    .or_else(|| std::env::var("CONSTANT_AGY_MODEL").ok()),
            )
            .map(|m| vec!["--model".to_string(), m])
            .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Flags that keep a Constant-hosted child reading its session from disk.
    /// Codex ≥ 0.156 runs threads in a shared background app-server that keeps
    /// a thread in memory ~60 s after its last client, and `codex resume`
    /// attaches to that in-memory copy instead of re-reading the rollout. A
    /// carry rewrites or appends the rollout on disk, so a daemon-held copy
    /// would wake the pre-carry thread. `--no-daemon` only where the installed
    /// codex knows it — older releases reject unknown flags.
    fn isolation_flags(self) -> &'static [&'static str] {
        match self {
            Runtime::Codex if crate::alembic::codex_supports_no_daemon() => &["--no-daemon"],
            _ => &[],
        }
    }

    /// The runtime's "run without sandbox / approval prompts" flag, injected
    /// only under `--yolo` (explicit opt-in; EXTREMELY DANGEROUS). opencode's
    /// permission model is config-based (no CLI bypass); gemini is carry-
    /// source-only and never spawned.
    fn yolo_flag(self) -> Option<&'static str> {
        match self {
            Runtime::Codex => Some("--dangerously-bypass-approvals-and-sandbox"),
            Runtime::Claude | Runtime::Antigravity => Some("--dangerously-skip-permissions"),
            Runtime::OpenCode | Runtime::Gemini => None,
        }
    }

    fn command(self, args: &[&str]) -> CommandBuilder {
        let mut cmd = CommandBuilder::new(self.bin());
        for arg in args {
            cmd.arg(arg);
        }
        for (key, value) in std::env::vars() {
            cmd.env(key, value);
        }
        if let Ok(cwd) = std::env::current_dir() {
            cmd.cwd(cwd);
        }
        cmd
    }
}

/// A usable `CONSTANT_CLAUDE_MODEL` value: trimmed, non-empty, one word.
fn claude_model_pin(raw: Option<String>) -> Option<String> {
    let m = raw?.trim().to_string();
    (!m.is_empty() && !m.contains(char::is_whitespace)).then_some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(cmd: CommandBuilder) -> Vec<String> {
        cmd.get_argv()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn claude_model_pin_accepts_one_word_and_ignores_blank() {
        assert_eq!(claude_model_pin(Some(" sonnet ".into())), Some("sonnet".into()));
        assert_eq!(
            claude_model_pin(Some("claude-opus-5-5".into())),
            Some("claude-opus-5-5".into())
        );
        assert_eq!(claude_model_pin(Some("  ".into())), None);
        assert_eq!(claude_model_pin(Some("opus; rm".into())), None);
        assert_eq!(claude_model_pin(None), None);
    }

    #[test]
    fn yolo_injects_the_per_runtime_bypass_flag_only_when_asked() {
        // claude → --dangerously-skip-permissions, resume AND fresh, only under yolo
        assert!(
            argv(Runtime::Claude.resume_command("id", true))
                .contains(&"--dangerously-skip-permissions".into())
        );
        assert!(
            argv(Runtime::Claude.fresh_command(Some("id"), true))
                .contains(&"--dangerously-skip-permissions".into())
        );
        assert!(
            !argv(Runtime::Claude.resume_command("id", false))
                .iter()
                .any(|a| a.contains("dangerous"))
        );
        // codex → the bypass-approvals-and-sandbox flag
        assert!(
            argv(Runtime::Codex.resume_command("id", true))
                .contains(&"--dangerously-bypass-approvals-and-sandbox".into())
        );
        // opencode has no CLI bypass — never injected, even under yolo
        assert!(
            !argv(Runtime::OpenCode.resume_command("id", true))
                .iter()
                .any(|a| a.contains("dangerous"))
        );
    }

    #[test]
    fn ask_commands_keep_the_question_out_of_argv() {
        let claude = Runtime::Claude.ask_args("session-1").unwrap();
        assert_eq!(&claude[..3], &["-p", "-r", "session-1"]);

        let codex = Runtime::Codex.ask_args("session-2").unwrap();
        let exec = codex
            .windows(4)
            .position(|w| w == ["exec", "resume", "session-2", "-"]);
        assert!(
            exec.is_some(),
            "codex ask must resume through exec and read the prompt from stdin: {codex:?}"
        );
        assert!(!codex.iter().any(|arg| arg.contains("secret question")));
    }

    #[test]
    fn ask_supports_opencode_and_refuses_gemini() {
        let oc = Runtime::OpenCode.ask_args("ses_1").unwrap();
        assert_eq!(oc.first().map(String::as_str), Some("run"));
        assert!(oc.windows(2).any(|w| w == ["--session", "ses_1"]));
        assert!(Runtime::Gemini.ask_args("id").is_err());
    }

    #[test]
    fn ask_readonly_injects_verified_sandbox_flags() {
        let claude = Runtime::Claude.ask_args_readonly("s1", true).unwrap();
        assert_eq!(&claude[..5], &["-p", "--permission-mode", "plan", "-r", "s1"]);

        let codex = Runtime::Codex.ask_args_readonly("s2", true).unwrap();
        assert!(
            codex
                .windows(6)
                .any(|w| w == ["exec", "-s", "read-only", "resume", "s2", "-"]),
            "unexpected codex readonly argv: {codex:?}"
        );

        let agy_default = Runtime::Antigravity.ask_args_readonly("s3", false).unwrap();
        assert_eq!(Runtime::Antigravity.bin(), "agy");
        assert_eq!(Runtime::Antigravity.resume_hint("s3"), "agy -r s3");
        assert!(agy_default.windows(2).any(|w| w == ["--input-format", "stream-json"]));
        assert!(agy_default.windows(2).any(|w| w == ["--output-format", "stream-json"]));
        assert!(agy_default.contains(&"--disable-slash-commands".to_string()));
        assert!(!agy_default.contains(&"plan".to_string()));

        let agy_ro = Runtime::Antigravity.ask_args_readonly("s3", true).unwrap();
        assert!(agy_ro.windows(2).any(|w| w == ["--mode", "plan"]));
        assert!(agy_ro.contains(&"--sandbox".to_string()));
    }
}
