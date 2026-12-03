#!/usr/bin/env python3
"""Reference Constant external adapter plugin for any OpenAI-compatible endpoint
(Ollama, vLLM, DeepSeek, OpenRouter, or an enterprise model gateway).

Install by placing an executable copy on PATH or in ~/.constant/adapters/:
    cp examples/constant-adapter-openai-compat.py ~/.constant/adapters/constant-adapter-local
    chmod +x ~/.constant/adapters/constant-adapter-local

Configure with environment variables:
    CONSTANT_OPENAI_BASE_URL  (default: http://localhost:11434/v1)
    CONSTANT_OPENAI_MODEL     (default: qwen2.5-coder:32b)
    CONSTANT_OPENAI_API_KEY   (optional; required for hosted providers)

Then verify and consult:
    constant runtimes
    constant ask --to local --session <id> --question "What am I missing?" --json
"""

import json
import os
import sys
import urllib.error
import urllib.request


def manifest() -> None:
    model = os.environ.get("CONSTANT_OPENAI_MODEL", "qwen2.5-coder:32b")
    print(
        json.dumps(
            {
                "name": "openai-compat",
                "version": f"0.1.0 ({model})",
                "capabilities": {
                    "read": False,
                    "write_native": False,
                    "ask_native": False,
                    "ask_direct": True,
                    "acp": False,
                    "hooks": False,
                },
            }
        )
    )


def session_to_messages(session: dict, question: str, with_tools: bool) -> list[dict]:
    messages: list[dict] = [
        {
            "role": "system",
            "content": (
                "You are continuing or reviewing an unedited conversation captured by Constant "
                "from another agent runtime. Answer the final question directly using your own judgment."
            ),
        }
    ]
    for ev in session.get("events", []):
        kind = ev.get("kind")
        if kind == "message":
            role = ev.get("role", "user")
            if role not in ("user", "assistant"):
                continue
            parts = [b.get("text", "") for b in ev.get("blocks", []) if b.get("text")]
            text = "\n".join(parts).strip()
            if text:
                messages.append({"role": role, "content": text})
        elif with_tools and kind == "tool_call":
            name = ev.get("name", "tool")
            args = json.dumps(ev.get("arguments", {}), ensure_ascii=False)
            messages.append({"role": "assistant", "content": f"[tool_call {name}]\n{args}"})
        elif with_tools and kind == "tool_result":
            tag = "tool_error" if ev.get("is_error") else "tool_result"
            out = ev.get("output", "")
            if not isinstance(out, str):
                out = json.dumps(out, ensure_ascii=False)
            messages.append({"role": "user", "content": f"[{tag}]\n{out}"})
    messages.append({"role": "user", "content": question})
    return messages


def ask() -> None:
    payload = json.loads(sys.stdin.read())
    session = payload["session"]
    question = payload["question"]
    with_tools = bool(payload.get("with_tools", False))

    base_url = os.environ.get("CONSTANT_OPENAI_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    model = os.environ.get("CONSTANT_OPENAI_MODEL", "qwen2.5-coder:32b")
    api_key = os.environ.get("CONSTANT_OPENAI_API_KEY", "")

    body = json.dumps(
        {
            "model": model,
            "messages": session_to_messages(session, question, with_tools),
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(f"{base_url}/chat/completions", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=240) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        sys.stderr.write(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')}\n")
        sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"request failed: {e}\n")
        sys.exit(1)

    answer = data["choices"][0]["message"]["content"]
    print(json.dumps({"answer": answer, "model": data.get("model", model)}))


def main() -> None:
    if len(sys.argv) < 2:
        sys.stderr.write("usage: constant-adapter-openai-compat <manifest|ask>\n")
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "manifest":
        manifest()
    elif cmd == "ask":
        ask()
    else:
        sys.stderr.write(f"unsupported verb: {cmd}\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
