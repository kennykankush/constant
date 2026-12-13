"""Offline regression corpus. Build exact Git revisions and measure the CLI.

Run from the repository root after cargo build --offline --locked. The historical
code runs only in disposable stores, with no model, client data or provider keys.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
CASES = {
    "storage": ("64ebfd5", "af733bc"),
    "discovery": ("16aab68", "dafbda6"),
    "anchor": ("d6a2c70", "9ae7a4c"),
    "monorepo": ("d6a2c70", "9ae7a4c"),
    "freshness": ("63ecd88", "working"),
    "attribution": ("63ecd88", "working"),
}


def build(directory, revision):
    archive = subprocess.check_output(["git", "archive", revision], cwd=ROOT)
    source = directory / revision
    source.mkdir()
    subprocess.run(["tar", "-xf", "-"], cwd=source, input=archive, check=True)
    # Two revisions can share a Cargo version and archived mtimes. Never
    # let a previous revision's binary satisfy a historical build.
    with tempfile.TemporaryDirectory(dir=directory) as target:
        env = dict(os.environ, CARGO_TARGET_DIR=target)
        subprocess.run(["cargo", "build", "--offline", "--locked", "--bin", "constant"],
                       cwd=source, env=env, check=True)
        executable = source / "constant"
        executable.write_bytes((Path(target) / "debug/constant").read_bytes())
        executable.chmod(0o700)


def measure(case, binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        env = {k: str(root / k) for k in (
            "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
            "XDG_DATA_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "TMPDIR")}
        for path in env.values():
            Path(path).mkdir()
        env.update(PATH="/usr/bin:/bin", CONSTANT_NO_UPDATE_CHECK="1",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        home = Path(env["HOME"])
        repo = root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src/retry.rs").write_text("fn retry() {}\n")
        subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)

        def run(*args, payload=None):
            result = subprocess.run([str(binary), *args], cwd=repo, env=env, check=True,
                                    input=json.dumps(payload or {}), text=True, capture_output=True)
            return json.loads(result.stdout or "{}")

        def hook(event, **fields):
            return run("hook", event, "--harness", "agy", payload={
                "conversationId": "local", "cwd": str(repo), **fields})

        if case == "discovery":
            sid = "11111111-1111-4111-8111-111111111111"
            folder = Path(env["CLAUDE_CONFIG_DIR"]) / "projects" / str(repo).replace("/", "-")
            (folder / sid / "subagents").mkdir(parents=True)
            for name in [sid + ".jsonl", sid + "/subagents/agent-child.jsonl", "agent-flat.jsonl"]:
                (folder / name).write_text(json.dumps({
                    "type": "user", "sessionId": Path(name).stem, "cwd": str(repo),
                    "message": {"role": "user", "content": "Example"}}) + "\n")
            rows = run("sessions", "--from", "claude", "--all", "--titles", "--json")
            return {"visible_sessions": len(rows), "main_present": any(x["id"] == sid for x in rows)}

        if case in ("anchor", "monorepo"):
            run("policy", "--anchor-every", "2", "--json")
            hook("pre-invocation", lastUserInput="Edit")
            for i in range(2):
                hook("post-tool-use", toolCall={"id": str(i), "name": "edit_file",
                     "args": {"Path": str(repo / "src/retry.rs"), "Replacement": str(i)}})
            hook("post-invocation")
            if case == "monorepo":
                hook("post-tool-use", toolCall={"id": "b", "name": "run_command",
                     "args": {"CommandLine": "pnpm --filter web build"}})
                state, = (home / ".constant/hook-state").glob("sess-*.json")
                return {"pending_edits": json.loads(state.read_text())["unanchored_edits"]}
            hook("stop")
            hook("pre-invocation", lastUserInput="Read only")
            hook("post-tool-use", toolCall={"id": "r", "name": "read_file",
                 "args": {"Path": str(repo / "src/retry.rs")}})
            return {"pulse_on_read": "anchor-pulse" in json.dumps(hook("post-invocation"))}

        source = root / "fixture.ir.json"
        events = [{"kind": "message", "role": "user", "blocks": [{"kind": "text", "text": "Fix retry."}]}]

        def save():
            source.write_text(json.dumps({"ir_version": "transession/v1", "metadata": {
                "session_id": "local-check", "source_format": "codex", "cwd": str(repo)}, "events": events}))

        if case == "attribution":
            for n, (name, args, output, failure) in enumerate([
                ("Bash", {"command": "cargo test retry"}, "error: panic at src/retry.rs:2", True),
                ("Edit", {"file_path": "src/retry.rs"}, "updated", False),
                ("Bash", {"command": "cargo test parser"}, "test result: ok. 1 passed", False),
            ]):
                events.extend([dict(kind="tool_call", name=name, arguments=args, call_id=str(n)),
                               dict(kind="tool_result", output=output, is_error=failure, call_id=str(n))])
        save()
        record = run("record", "--session", str(source), "--json")
        if case == "attribution":
            return {"false_lessons": run("engrams", "list", "--json")["count"]}
        for n in range(1, 4):
            events.append({"kind": "message", "role": "user", "blocks": [{"kind": "text", "text": str(n)}]})
            save()
            if case == "storage":
                run("record", "--session", str(source), "--json")
        if case == "freshness":
            reply = run("recall", record["handle"], "--json")
            return {"status": reply.get("freshness", {}).get("status", "unreported"),
                    "sealed_turns": reply["total_turns"], "source_turns": len(events)}
        run("index", "--json")
        with sqlite3.connect(f"file:{home}/.constant/index.sqlite?mode=ro", uri=True) as db:
            volumes, conversations = db.execute(
                "SELECT count(*),count(DISTINCT conv_id) FROM indexed_volumes").fetchone()
            return {"indexed_chapters": volumes, "conversations": conversations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, help="reuse <dir>/<revision>/constant")
    parser.add_argument("--current", type=Path, default=ROOT / "target/debug/constant")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.binaries or Path(tmp)
        report = {}
        for case, revisions in CASES.items():
            report[case] = {}
            for rev in revisions:
                exe = args.current.resolve() if rev == "working" else directory.resolve() / rev / "constant"
                if rev != "working" and not exe.exists() and not args.binaries:
                    build(directory, rev)
                report[case][rev] = measure(case, exe)
        print(json.dumps(report, indent=2))
        expected = Path(__file__).with_name("history-expected.json")
        if report != json.loads(expected.read_text()):
            raise SystemExit("Historical evidence differs from the reference observations")


if __name__ == "__main__":
    main()
