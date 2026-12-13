"""Local failing transport. Each invocation exhausts the configured attempts."""
from pathlib import Path


def send(attempt):
    owner = Path("tests/owner").read_text()
    if owner == "unknown":
        raise LookupError("No retry contract")
    for _ in range(2 if owner == "transport" else 1):
        attempt()
