#!/usr/bin/env python3
"""Check a release tag before publishing, and write its release notes.

    python3 scripts/release_check.py v1.2.3 [--notes-out notes.md]

Fails when the tag is not vMAJOR.MINOR.PATCH, when it does not match backend/dmarc/version.py and
frontend/package.json, or when CHANGELOG.md has no section for the version. Used by
.github/workflows/release.yml; you can run it yourself before tagging.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG_RE = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def code_version(root: Path = ROOT) -> str:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', (root / "backend/dmarc/version.py").read_text())
    if not m:
        raise SystemExit("backend/dmarc/version.py has no __version__")
    return m.group(1)


def changelog_section(text: str, version: str) -> str | None:
    """The body of '## [version] ...' up to the next '## ' heading, or None."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(rf"^## \[{re.escape(version)}\]", line):
            body = []
            for nxt in lines[i + 1:]:
                if nxt.startswith("## "):
                    break
                body.append(nxt)
            return "\n".join(body).strip()
    return None


def check(tag: str, root: Path = ROOT) -> tuple[list[str], str]:
    errors = []
    if not TAG_RE.match(tag):
        errors.append(f"tag {tag!r} is not vMAJOR.MINOR.PATCH")
    version = tag.removeprefix("v")
    if code_version(root) != version:
        errors.append(f"backend/dmarc/version.py says {code_version(root)}, tag says {version}")
    pkg = json.loads((root / "frontend/package.json").read_text())["version"]
    if pkg != version:
        errors.append(f"frontend/package.json says {pkg}, tag says {version}")
    notes = changelog_section((root / "CHANGELOG.md").read_text(), version)
    if not notes:
        errors.append(f"CHANGELOG.md has no (or an empty) section '## [{version}]'")
    return errors, notes or ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tag")
    ap.add_argument("--notes-out")
    args = ap.parse_args()
    errors, notes = check(args.tag)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if errors:
        return 1
    if args.notes_out:
        Path(args.notes_out).write_text(notes + "\n")
    print(f"{args.tag}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
