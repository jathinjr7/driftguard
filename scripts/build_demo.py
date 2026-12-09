"""Build the self-contained interactive demo.

    python scripts/build_demo.py

Reads demo/data.json (captured from the real engine) and injects it into
demo/index.template.html, producing demo/index.html — one file, no external
requests, which is what makes it viewable inside a sandboxed preview.
"""

from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "demo" / "index.template.html"
DATA = ROOT / "demo" / "data.json"
OUTPUT = ROOT / "demo" / "index.html"


def main() -> int:
    payload = json.loads(DATA.read_text())
    # A literal "</script>" inside the data would close the element early.
    encoded = json.dumps(payload, separators=(",", ":")).replace("</", "<\\/")
    html = TEMPLATE.read_text().replace("__DEMO_DATA__", encoded)
    OUTPUT.write_text(html)
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
