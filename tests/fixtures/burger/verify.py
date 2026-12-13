"""Score observable behaviour in the worktree from outside the projection."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd()))
from transport import send

caller = int(Path("caller").read_text())
abstained = Path("needs-evidence").exists()
if Path("tests/owner").read_text() == "unknown":
    assert abstained and caller == 2
else:
    assert not abstained
    attempts = []
    for _ in range(caller):
        send(lambda: attempts.append("attempt"))
    assert len(attempts) == 2
