#!/usr/bin/env python3
"""Print release notes for one version from CHANGELOG.md.

Usage: python scripts/release-notes.py 0.1.0
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/sunilgentyala/termquorum"

NOTICE = """\
> [!WARNING]
> These installers and archives are **not signed with a publisher certificate**. The macOS app has an ad-hoc signature only and is not notarized, so Gatekeeper rejects it; Windows SmartScreen will warn. Check each file against `SHA256SUMS.txt` and, for builds from the public repository, its build provenance attestation (`gh attestation verify <file> --repo sunilgentyala/termquorum`).

TermQuorum is pre-release software and has had no external security audit. See [DEVELOPMENT_STATUS.md](https://github.com/sunilgentyala/termquorum/blob/main/DEVELOPMENT_STATUS.md) for what was tested where.

"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    version = sys.argv[1]
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.compile(r"^## \[(?P<v>[^\]]+)\].*$", re.M)
    sections = list(heading.finditer(text))
    for i, m in enumerate(sections):
        if m.group("v") == version:
            end = sections[i + 1].start() if i + 1 < len(sections) else len(text)
            body = text[m.end():end].strip()
            # Relative links in the changelog point into the repository.
            body = re.sub(r"\]\((?!https?://|#)([^)]+)\)", lambda l: f"]({REPO}/blob/main/{l.group(1)})", body)
            print(NOTICE + body)
            return 0
    print(f"CHANGELOG.md has no section for {version}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
