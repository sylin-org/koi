"""Check the release build matrix against actual archive and launcher targets."""
import json
import re
import subprocess
from pathlib import Path

from release import TARGETS

root = Path(__file__).resolve().parents[1]
workflow = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
matrix = workflow.split("\n  build:\n", 1)[1].split("\n    runs-on:", 1)[0]
builds = re.findall(r"\btarget:\s*([\w-]+)", matrix)
launcher = json.loads(subprocess.check_output(
    ["node", "-p", "JSON.stringify(require('./packaging/npm/bin/install').supportedTargets())"],
    cwd=root,
))
for name, targets in [("build", builds), ("npm", launcher)]:
    if not targets or sorted(targets) != sorted(TARGETS):
        raise SystemExit(f"{name} targets {sorted(targets)} differ from release {sorted(TARGETS)}")
