"""Version bookkeeping: one version everywhere, and the release check used by the workflow."""

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from dmarc.version import __version__

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts" / "release_check.py").exists():
    pytest.skip("needs the repository checkout (scripts/, CHANGELOG.md): runs in CI, not in the image",
                allow_module_level=True)
spec = importlib.util.spec_from_file_location("release_check", ROOT / "scripts" / "release_check.py")
release_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_check)


def test_versions_match():
    assert json.loads((ROOT / "frontend/package.json").read_text())["version"] == __version__
    assert release_check.code_version() == __version__


def test_current_version_has_release_notes():
    errors, notes = release_check.check(f"v{__version__}")
    assert errors == []
    assert "Actie nodig" in notes


@pytest.fixture
def repo(tmp_path):
    for rel in ("backend/dmarc/version.py", "frontend/package.json", "CHANGELOG.md"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    return tmp_path


@pytest.mark.parametrize("tag", ["1.0.0", "v1.0", "V1.0.0", "v1.0.0-rc1", "v01.0.0"])
def test_bad_tags(repo, tag):
    errors, _ = release_check.check(tag, repo)
    assert any("vMAJOR.MINOR.PATCH" in e for e in errors)


def test_mismatch_and_missing_notes(repo):
    (repo / "frontend/package.json").write_text(json.dumps({"version": "9.9.9"}))
    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## [0.5.0]\n\nOld.\n")
    errors, notes = release_check.check(f"v{__version__}", repo)
    assert len(errors) == 2 and notes == ""


def test_changelog_section_stops_at_next_version():
    text = "# C\n\n## [2.0.0] - x\n\nNew things.\n\n## [1.0.0] - y\n\nOld things.\n"
    assert release_check.changelog_section(text, "2.0.0") == "New things."
    assert release_check.changelog_section(text, "1.0.0") == "Old things."
    assert release_check.changelog_section(text, "3.0.0") is None
