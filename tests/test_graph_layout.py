import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = ROOT / "viewer" / "graph_layout.js"


def _layout(expression: str):
    script = f"const layout = require({json.dumps(str(LAYOUT))}); process.stdout.write(JSON.stringify({expression}));"
    result = subprocess.run(["node", "-e", script], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def test_short_label_keeps_the_distinctive_end():
    label = _layout("layout.shortLabel('AmazonS3ReadOnlyAccess', 18)")
    assert label.endswith("OnlyAccess")
    assert label.startswith("Amaz")
    assert "…" in label
    unchanged = _layout("layout.shortLabel('web-sg', 18)")
    assert unchanged == "web-sg"
    bucket = _layout("layout.shortLabel('synthetic-audit-artifacts-111122223333', 24)")
    assert bucket.endswith("111122223333")
    assert bucket.startswith("synt")
