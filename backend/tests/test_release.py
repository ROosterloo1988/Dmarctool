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


# --- Dependencies: one lockfile, no unattended major upgrades ---------------------------------

def _dependabot():
    import yaml

    return {(u["package-ecosystem"], u["directory"]): u for u in
            yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text())["updates"]}


def _ignored(update, name):
    return {t for rule in update.get("ignore", []) if rule["dependency-name"] in (name, "*")
            for t in rule.get("update-types", [])}


def test_dependabot_never_proposes_postgres_or_python_upgrades_that_need_manual_work():
    d = _dependabot()
    assert "version-update:semver-major" in _ignored(d[("docker-compose", "/")], "postgres")
    py = _ignored(d[("docker", "/backend")], "python")
    assert {"version-update:semver-major", "version-update:semver-minor"} <= py  # 3.12 -> 3.13 is "minor"
    assert "version-update:semver-major" in _ignored(d[("npm", "/frontend")], "typescript")


def test_dependabot_updates_the_uv_lockfile():
    d = _dependabot()
    assert ("uv", "/backend") in d and not any(eco == "pip" for eco, _ in d)
    assert "version-update:semver-major" in _ignored(d[("uv", "/backend")], "fastapi")


def test_image_installs_only_from_uv_lock():
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text()
    assert "COPY backend/pyproject.toml backend/uv.lock" in dockerfile and "uv export --frozen" in dockerfile
    assert dockerfile.count("pip install --require-hashes --no-deps") == 2
    assert "ghcr.io/astral-sh/uv:" in dockerfile and "@sha256:" in dockerfile  # pinned
    assert not list((ROOT / "backend").glob("requirements*.lock"))


def test_processing_page_lists_every_worker_job():
    import re

    from dmarc.worker import JOBS

    src = (ROOT / "frontend" / "src" / "pages" / "Processing.tsx").read_text()
    labels = re.search(r"const JOB_LABEL[^{]*\{([^}]*)\}", src).group(1)
    assert set(re.findall(r"(\w+):", labels)) == set(JOBS)
