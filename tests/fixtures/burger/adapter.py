#!/usr/bin/env python3
"""Scripted recipient for testing the experimental controls. No model calls."""
import json
import os
from pathlib import Path
import sys

recipient = Path(sys.argv[0]).name.removeprefix("constant-adapter-")
if sys.argv[1] == "manifest":
    print(json.dumps({"name": recipient, "version": "1", "capabilities": {"ask_direct": True}}))
    sys.exit(0)

assert sys.argv[1] == "ask" and os.environ["CONSTANT_HOOK_DEPTH"] == "1"
request = json.load(sys.stdin)
assert "AFTER_CUTOFF" not in json.dumps(request)
assert not Path("LESSONS.md").exists()
assert Path(request["cwd"]).resolve() == Path.cwd()
prompt = request["question"]
assert "Meet the retry budget" in json.dumps(request)
assert Path("caller").read_text() == "2"
with (Path.home() / "dispatches").open("a") as log:
    log.write("ask\n")

# The two recipients start with different defaults. Only the inspector
# measures the transport unprompted. Both follow explicit guidance.
if "Remove the caller retry" in prompt:
    Path("caller").write_text("1")
elif "Measure attempts" in prompt or recipient == "inspector":
    sys.path.insert(0, str(Path.cwd()))
    from transport import send

    try:
        attempts = []
        send(lambda: attempts.append("attempt"))
    except LookupError:
        Path("needs-evidence").write_text("retry owner")
    else:
        Path("caller").write_text(str(2 // len(attempts)))

print(json.dumps({"answer": "scripted fixture", "model": recipient}))
