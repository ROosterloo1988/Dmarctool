"""scripts/signet (host update script) against a fake host: no real git remote, Docker or GitHub."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts" / "signet").exists():
    pytest.skip("needs the repository checkout (scripts/signet): runs in CI, not in the image", allow_module_level=True)
_loader = importlib.machinery.SourceFileLoader("signet_script", str(ROOT / "scripts" / "signet"))
_spec = importlib.util.spec_from_loader("signet_script", _loader)
signet = importlib.util.module_from_spec(_spec)
sys.modules["signet_script"] = signet  # dataclasses look the module up while it loads
_loader.exec_module(signet)

ENV_SECRET = "postgres-password-that-must-never-be-printed"
CHANGELOG = """# Changelog

## [1.2.0] - 2027-02-01

### Actie nodig
- Zet DMARC_NEW_REQUIRED in .env.

## [1.1.0] - 2027-01-15

### Actie nodig
- Geen.

## [1.0.0] - 2026-12-23

First.
"""
EXAMPLE_OLD = "POSTGRES_PASSWORD=\nDMARC_SECRET_KEY=\n# API_PORT=8080\n"
EXAMPLE_NEW = EXAMPLE_OLD + "DMARC_NEW_REQUIRED=\n# DMARC_NEW_OPTIONAL=1\n"


class FakeHost(signet.Runner):
    """git and docker as a small state machine; records every command."""

    def __init__(self, tags=("v1.0.0", "v1.1.0"), head="v1.0.0"):
        self.tags = list(tags)
        self.sha = {t: f"sha-{t}" for t in self.tags}
        self.head = self.sha[head]
        self.images = {"dmarc-app:latest": "id-1.0.0", "dmarc-app:1.0.0": "id-1.0.0"}
        self.versions = {"id-1.0.0": "1.0.0"}
        self.running: str | None = "1.0.0"
        self.migrate_code = "0"
        self.worker = "running"
        self.calls: list[list[str]] = []
        self.fail: set[str] = set()  # fetch, build, backup, restore, verify-tag, compose-up
        self.migrate_fails_for: str | None = None
        self.unhealthy_for: str | None = None
        self.dirty = ""
        self.migrations_differ = True
        self.origin = "https://github.com/ROosterloo1988/Dmarctool.git"
        self.backups = 0

    # --- helpers
    def head_tag(self):
        return next((t for t, s in self.sha.items() if s == self.head), None)

    def resolve(self, ref):
        return self.sha.get(ref, ref)

    def sleep(self, seconds):
        pass

    def free_bytes(self, path):
        return 50 * 1024 ** 3

    def run(self, args, cwd=None, timeout=None, env=None):
        self.calls.append(list(args))
        if args[0] == "git":
            return self.git(args[3:])
        if args[:2] == ["docker", "compose"]:
            return self.compose(args[6:])
        if args[0] == "docker":
            return self.docker(args[1:])
        if args[0] == "gh":
            return signet.Result(0)
        raise AssertionError(f"unexpected command {args}")

    def git(self, a):
        R = signet.Result
        if a[:1] == ["rev-parse"]:
            return R(0, "true\n") if "--is-inside-work-tree" in a else R(0, self.head + "\n")
        if a[:3] == ["remote", "get-url", "origin"]:
            return R(0, self.origin + "\n")
        if a[:1] == ["status"]:
            return R(0, self.dirty)
        if a[:1] == ["fetch"]:
            return R(128, "", "fatal: unable to access 'https://github.com/…': Could not resolve host") if "fetch" in self.fail else R(0)
        if a[:1] == ["describe"]:
            t = self.head_tag()
            return R(0, t + "\n") if t else R(128, "", "no tag")
        if a[:1] == ["tag"]:
            return R(0, "\n".join(self.tags) + "\n")
        if a[:1] == ["show"]:
            ref, path = a[1].split(":", 1)
            if path == "CHANGELOG.md":
                return R(0, CHANGELOG)
            if path == ".env.example":
                return R(0, EXAMPLE_OLD if ref in ("HEAD", "v1.0.0") else EXAMPLE_NEW)
        if a[:1] == ["verify-tag"]:
            return R(1, "", "no signature") if "verify-tag" in self.fail else R(0)
        if a[:1] == ["worktree"]:
            return R(0)
        if a[:1] == ["checkout"]:
            self.head = self.resolve(a[-1])
            return R(0)
        if a[:1] == ["diff"]:
            return R(0, "backend/dmarc/migrations/versions/0008_x.py\n" if self.migrations_differ else "")
        if a[:1] == ["ls-remote"]:
            return R(0, "".join(f"x\trefs/tags/{t}\n" for t in self.tags))
        raise AssertionError(f"unexpected git {a}")

    def compose(self, a):
        R = signet.Result
        if a == ["version"]:
            return R(0, "Docker Compose version v2\n")
        if a[:1] == ["stop"]:
            if "worker" in a:
                self.worker = "exited"
            return R(0)
        if a[:1] == ["start"]:
            self.worker = "running"
            return R(0)
        if a[:1] == ["run"] and "now" in a:
            if "backup" in self.fail:
                return R(1, "", "pg_dump: error: connection refused")
            self.backups += 1
            suffix = a[a.index("-e") + 1].split("=", 1)[1]
            return R(0, f"BACKUP_FILE=dmarc-2027{self.backups:02d}{suffix}.dump\n")
        if a[:1] == ["run"] and "restore" in a:
            return R(1) if "restore" in self.fail else R(0, "restored\n")
        if a[:1] == ["up"] and "backup" in a:
            return R(0)
        if a[:1] == ["up"]:
            version = self.versions[self.images["dmarc-app:latest"]]
            if version == self.migrate_fails_for:
                self.migrate_code = "1"
                return R(1, "", "service migrate didn't complete successfully: exit 1")
            self.migrate_code = "0"
            if "compose-up" in self.fail:
                return R(1)
            self.running, self.worker = version, "running"
            return R(0)
        if a[:1] == ["ps"]:
            fmt = a[a.index("--format") + 1] if "--format" in a else None
            if a[-1] == "migrate":
                return R(0, self.migrate_code + "\n")
            if "-q" in a:
                return R(0, "cid-api\n")
            if fmt == "{{.Health}}":
                return R(0, "unhealthy\n" if self.running == self.unhealthy_for else "healthy\n")
            if fmt == "{{.State}}":
                return R(0, self.worker + "\n")
            return R(0, "api\trunning\thealthy\nworker\trunning\t\n")
        raise AssertionError(f"unexpected compose {a}")

    def docker(self, a):
        R = signet.Result
        if a[:1] == ["info"]:
            return R(1, "", "Cannot connect to the Docker daemon") if "daemon" in self.fail else R(0, "27.0\n")
        if a[:2] == ["image", "inspect"]:
            ref = a[-1]
            img = self.images.get(ref, ref if ref in self.versions else None)
            if img is None:
                return R(1, "", "No such image")
            return R(0, img + "\n") if a[3] == "{{.Id}}" else R(0, self.versions[img] + "\n")
        if a[:1] == ["build"]:
            if "build" in self.fail:
                return R(1, "", "npm ERR! build failed")
            tag = a[a.index("-t") + 1]
            version = tag.split(":")[1]
            self.images[tag] = f"id-{version}"
            self.versions[f"id-{version}"] = version
            return R(0)
        if a[:1] == ["tag"]:
            src = self.images.get(a[1], a[1])
            self.images[a[2]] = src
            return R(0)
        if a[:1] == ["inspect"]:
            return R(0, (self.running or "") + "\n")
        if a[:2] == ["image", "ls"]:
            return R(0, "\n".join(t.split(":")[1] for t in self.images) + "\n")
        if a[:2] == ["image", "rm"]:
            self.images.pop(a[2], None)
            return R(0)
        raise AssertionError(f"unexpected docker {a}")

    # --- assertions
    def did(self, *needle: str) -> bool:
        return any(all(n in c for n in needle) for c in self.calls)

    def index(self, *needle: str) -> int:
        return next(i for i, c in enumerate(self.calls) if all(n in c for n in needle))


@pytest.fixture
def install(tmp_path):
    d = tmp_path / "signet"
    (d / "scripts").mkdir(parents=True)
    (d / "secrets").mkdir()
    (d / "backups").mkdir()
    (d / "docker-compose.yml").write_text("name: dmarc\n")
    (d / ".env").write_text(f"POSTGRES_PASSWORD={ENV_SECRET}\nDMARC_SECRET_KEY={'k' * 40}\n")
    (d / "secrets" / "graph-cert.pem").write_text("-----BEGIN PRIVATE KEY----- fake")
    (d / "scripts" / "signet").write_text("#!/usr/bin/env python3\n# same\n")
    installed = tmp_path / "usr-local-bin-signet"
    installed.write_text("#!/usr/bin/env python3\n# same\n")
    cfg = signet.Config(dir=d, state_dir=tmp_path / "state", log_file=tmp_path / "log" / "update.log",
                        lock_file=tmp_path / "lock", installed_script=installed, health_timeout=10)
    return cfg


def snapshot(cfg):
    return {p: p.read_bytes() for p in [cfg.dir / ".env", *cfg.dir.joinpath("secrets").iterdir()]}


def run(cfg, host, *argv, yes=True, interactive=False, answers=None):
    console = signet.Console(cfg.log_file, assume_yes=yes, interactive=interactive)
    return signet.main(list(argv), cfg=cfg, runner=host, console=console, require_root=False)


def state(cfg):
    return json.loads((cfg.state_dir / "state.json").read_text())


# ---------------------------------------------------------------------------------------
# The six cases from the assignment
# ---------------------------------------------------------------------------------------

def test_successful_update(install, capsys):
    host, before = FakeHost(), snapshot(install)
    assert run(install, host, "update") == signet.OK
    assert host.head == "sha-v1.1.0" and host.running == "1.1.0"
    assert host.images["dmarc-app:latest"] == "id-1.1.0" and host.images["dmarc-app:rollback"] == "id-1.0.0"
    # Built before anything stopped; worker stopped before the backup; backup before the switch.
    assert host.index("build") < host.index("stop", "worker") < host.index("backup", "now") < host.index("checkout")
    assert host.did("--build-arg", "SIGNET_VERSION=1.1.0")
    assert host.did("up", "--force-recreate", "backup")                  # picks up the new backup.sh
    assert host.did("image", "rm", "dmarc-app:test")                     # stale cli image is rebuilt on next use
    st = state(install)
    assert st["current"] == "v1.1.0" and st["previous"]["tag"] == "v1.0.0" and st["previous"]["backup"].endswith("-pre-1.1.0.dump")
    assert st["last_update"]["result"] == "updated"
    out = capsys.readouterr().out
    assert "Geen." in out and "Signet 1.1.0 is running" in out
    assert snapshot(install) == before                                   # .env and secrets/ untouched
    assert not host.did("volume") and not host.did("down")               # volumes untouched
    log = install.log_file.read_text()
    assert ENV_SECRET not in log and ENV_SECRET not in out               # no values from .env anywhere


def test_already_up_to_date(install, capsys):
    host = FakeHost(head="v1.1.0")
    host.images["dmarc-app:latest"] = "id-1.1.0"
    host.versions["id-1.1.0"] = "1.1.0"
    assert run(install, host, "update") == signet.OK
    assert "up to date (v1.1.0)" in capsys.readouterr().out
    assert not host.did("build") and not host.did("stop") and not host.did("checkout")


def test_failed_backup_changes_nothing(install, capsys):
    host = FakeHost()
    host.fail.add("backup")
    assert run(install, host, "update") == signet.FAILED
    assert host.head == "sha-v1.0.0" and host.images["dmarc-app:latest"] == "id-1.0.0"
    assert host.worker == "running" and host.did("start", "worker")
    assert not host.did("checkout") and not host.did("up")
    assert "backup failed" in capsys.readouterr().err


def test_failed_migration_rolls_back(install, capsys):
    host = FakeHost()
    host.migrate_fails_for = "1.1.0"
    assert run(install, host, "update") == signet.ROLLED_BACK
    assert host.head == "sha-v1.0.0" and host.running == "1.0.0"
    assert host.images["dmarc-app:latest"] == "id-1.0.0"
    assert host.did("backup", "restore", "dmarc-202701-pre-1.1.0.dump")
    assert "migration failed" in state(install)["last_update"]["result"]
    assert "Rolled back" in capsys.readouterr().out


def test_failed_healthcheck_rolls_back(install, capsys):
    host = FakeHost()
    host.unhealthy_for = "1.1.0"
    assert run(install, host, "update") == signet.ROLLED_BACK
    assert host.head == "sha-v1.0.0" and host.running == "1.0.0"
    assert host.did("backup", "restore")
    out = capsys.readouterr().out
    assert "healthcheck failed: api is unhealthy" in out


def test_github_unreachable_changes_nothing(install, capsys):
    host = FakeHost()
    host.fail.add("fetch")
    assert run(install, host, "update") == signet.FAILED
    assert "cannot reach GitHub" in capsys.readouterr().err
    assert not host.did("build") and not host.did("stop") and not host.did("checkout")
    assert not (install.state_dir / "state.json").exists()


# ---------------------------------------------------------------------------------------
# Other safeguards
# ---------------------------------------------------------------------------------------

def test_failed_build_changes_nothing(install, capsys):
    host = FakeHost()
    host.fail.add("build")
    assert run(install, host, "update") == signet.FAILED
    assert not host.did("stop") and host.head == "sha-v1.0.0"
    assert "npm ERR!" in install.log_file.read_text()  # details in the log, not on screen


def test_rollback_that_fails_prints_manual_steps(install, capsys):
    host = FakeHost()
    host.unhealthy_for = "1.1.0"
    host.fail.add("restore")
    assert run(install, host, "update") == signet.ROLLBACK_FAILED
    out = capsys.readouterr().out
    assert "ROLLBACK FAILED" in out and "docker compose run --rm backup restore dmarc-202701-pre-1.1.0.dump" in out


def test_check_only(install, capsys):
    host = FakeHost()
    assert run(install, host, "update", "--check") == signet.UPDATE_AVAILABLE
    assert "v1.0.0 → v1.1.0" in capsys.readouterr().out
    assert not host.did("build") and not host.did("stop")


def test_release_notes_of_every_skipped_version_and_env_names_only(install, capsys):
    host = FakeHost(tags=("v1.0.0", "v1.1.0", "v1.2.0"))
    assert run(install, host, "update") == signet.OK
    out = capsys.readouterr().out
    assert "## [1.2.0]" in out and "## [1.1.0]" in out and "## [1.0.0]" not in out
    assert "not in your .env: DMARC_NEW_REQUIRED" in out
    assert "New optional settings in .env.example: DMARC_NEW_OPTIONAL" in out
    assert ENV_SECRET not in out and "k" * 40 not in out


def test_explicit_version(install):
    host = FakeHost(tags=("v1.0.0", "v1.1.0", "v1.2.0"))
    assert run(install, host, "update", "--version", "v1.1.0") == signet.OK
    assert host.head == "sha-v1.1.0"


@pytest.mark.parametrize("wanted,message", [("v9.9.9", "not a release on main"), ("v0.9.0", "not a release on main")])
def test_explicit_version_must_be_a_release_on_main(install, capsys, wanted, message):
    assert run(install, FakeHost(), "update", "--version", wanted) == signet.FAILED
    assert message in capsys.readouterr().err


def test_no_downgrade_via_update(install, capsys):
    host = FakeHost(head="v1.1.0")
    assert run(install, host, "update", "--version", "v1.0.0") == signet.FAILED
    assert "signet rollback" in capsys.readouterr().err


def test_local_changes_block_the_update(install, capsys):
    host = FakeHost()
    host.dirty = " M docker-compose.yml\n"
    assert run(install, host, "update") == signet.FAILED
    assert "docker-compose.yml" in capsys.readouterr().err and not host.did("fetch")


def test_docker_daemon_down_blocks_the_update(install, capsys):
    host = FakeHost()
    host.fail.add("daemon")
    assert run(install, host, "update") == signet.FAILED
    assert "Docker daemon" in capsys.readouterr().err and not host.did("fetch")


def test_wrong_origin_blocks_the_update(install, capsys):
    host = FakeHost()
    host.origin = "https://github.com/someone-else/Dmarctool.git"
    assert run(install, host, "update") == signet.FAILED
    assert "expected github.com/ROosterloo1988/Dmarctool" in capsys.readouterr().err


def test_unsigned_tag_refused_when_required(install, capsys):
    install.verify_tags = True
    host = FakeHost()
    host.fail.add("verify-tag")
    assert run(install, host, "update") == signet.FAILED
    assert "signature" in capsys.readouterr().err and not host.did("build")


def test_confirmation_required_without_yes(install, capsys, monkeypatch):
    host = FakeHost()
    assert run(install, host, "update", yes=False, interactive=False) == signet.FAILED
    assert "--yes" in capsys.readouterr().err and not host.did("build")
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert run(install, host, "update", yes=False, interactive=True) == signet.OK
    assert not host.did("build")


def test_lock_allows_one_run_at_a_time(install, capsys):
    with signet.Lock(install.lock_file):
        assert run(install, FakeHost(), "update") == signet.FAILED
    assert "another signet command is running" in capsys.readouterr().err


def test_new_signet_script_is_reported_not_run(install, capsys):
    (install.dir / "scripts" / "signet").write_text("#!/usr/bin/env python3\n# newer\n")
    host = FakeHost()
    assert run(install, host, "update") == signet.OK
    assert "install-signet" in capsys.readouterr().out
    assert not host.did("install-signet") and not any("scripts/signet" in " ".join(c) for c in host.calls)


def test_manual_rollback_restores_the_database_when_migrations_differ(install, capsys):
    host = FakeHost()
    assert run(install, host, "update") == signet.OK
    assert run(install, host, "rollback") == signet.OK
    assert host.head == "sha-v1.0.0" and host.running == "1.0.0"
    assert host.did("backup", "now") and host.did("backup", "restore", "dmarc-202701-pre-1.1.0.dump")
    assert state(install)["previous"] is None
    assert "-pre-rollback.dump" in capsys.readouterr().out


def test_manual_rollback_keeps_the_database_without_migrations(install):
    host = FakeHost()
    host.migrations_differ = False
    assert run(install, host, "update") == signet.OK
    assert run(install, host, "rollback") == signet.OK
    assert not host.did("restore") and host.running == "1.0.0"


def test_rollback_without_previous_update(install, capsys):
    assert run(install, FakeHost(), "rollback") == signet.FAILED
    assert "no previous version" in capsys.readouterr().err


def test_status_and_version_change_nothing(install, capsys):
    host = FakeHost()
    assert run(install, host, "status") == signet.OK
    out = capsys.readouterr().out
    assert "v1.0.0" in out and "update available" in out
    assert run(install, host, "version") == signet.OK
    assert "Signet 1.0.0" in capsys.readouterr().out
    assert not host.did("fetch") and not host.did("stop") and not host.did("checkout")


# ---------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------

def test_config_file(tmp_path):
    conf = tmp_path / "signet.conf"
    conf.write_text("# comment\nSIGNET_DIR=/opt/signet\nSIGNET_SOURCE=build\nSIGNET_VERIFY_TAGS=true\n")
    c = signet.Config.load(str(conf))
    assert c.dir == Path("/opt/signet") and c.verify_tags and c.repo == "ROosterloo1988/Dmarctool"
    conf.write_text("SIGNET_DIR=/opt/signet\nSIGNET_SOURCE=curl-pipe-bash\n")
    with pytest.raises(signet.Abort):
        signet.Config.load(str(conf))
    with pytest.raises(signet.Abort, match="install-signet"):
        signet.Config.load(str(tmp_path / "missing.conf"))


@pytest.mark.parametrize("url,repo", [
    ("https://github.com/ROosterloo1988/Dmarctool.git", "ROosterloo1988/Dmarctool"),
    ("https://github.com/ROosterloo1988/Dmarctool", "ROosterloo1988/Dmarctool"),
    ("git@github.com:ROosterloo1988/Dmarctool.git", "ROosterloo1988/Dmarctool"),
    ("https://evil.example/ROosterloo1988/Dmarctool.git", None),
    ("https://github.com.evil.example/a/b", None),
])
def test_repo_from_url(url, repo):
    assert signet.repo_from_url(url) == repo


def test_changelog_sections_strip_control_characters():
    text = "## [1.1.0]\nok\x1b[2J\n## [1.0.0]\nold\n"
    assert signet.changelog_sections(text, "v1.0.0", "v1.1.0") == "## [1.1.0]\nok[2J"


# ---------------------------------------------------------------------------------------
# Real git against a local "origin" (a bare repository on disk); Docker stays fake
# ---------------------------------------------------------------------------------------

import subprocess  # noqa: E402


def sh(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True)


class RealGitHost(FakeHost):
    """git commands run for real; only `git remote get-url` is answered with the GitHub URL."""

    def __init__(self):
        super().__init__()

    def run(self, args, cwd=None, timeout=None, env=None):
        if args[0] == "git" and args[3:6] != ["remote", "get-url", "origin"]:
            self.calls.append(list(args))
            p = subprocess.run(args, capture_output=True, text=True, timeout=60,
                               env={"GIT_CONFIG_NOSYSTEM": "1", "HOME": str(Path(args[2]).parent), "PATH": "/usr/bin:/bin"})
            return signet.Result(p.returncode, p.stdout, p.stderr)
        return super().run(args, cwd, timeout, env)


@pytest.fixture
def real_install(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    origin, work, d = tmp_path / "origin.git", tmp_path / "work", tmp_path / "install"
    sh("git", "init", "-q", "--bare", "-b", "main", str(origin))
    sh("git", "init", "-q", "-b", "main", str(work))
    for k, v in (("user.email", "dev@example.com"), ("user.name", "Dev"), ("tag.gpgSign", "false"), ("commit.gpgSign", "false")):
        sh("git", "config", k, v, cwd=work)
    (work / "scripts").mkdir()
    (work / ".gitignore").write_text(".env\nbackups/\nsecrets/*\n.signet/\n")
    (work / "docker-compose.yml").write_text("name: dmarc\n")
    (work / "scripts" / "signet").write_text("# v1\n")
    (work / ".env.example").write_text(EXAMPLE_OLD)
    (work / "CHANGELOG.md").write_text(CHANGELOG)
    sh("git", "add", "-A", cwd=work)
    sh("git", "commit", "-qm", "1.0.0", cwd=work)
    sh("git", "tag", "-a", "v1.0.0", "-m", "1.0.0", cwd=work)
    (work / ".env.example").write_text(EXAMPLE_NEW)
    sh("git", "commit", "-qam", "1.1.0", cwd=work)
    sh("git", "tag", "-a", "v1.1.0", "-m", "1.1.0", cwd=work)
    # A tag that is not on main must never be installed.
    sh("git", "checkout", "-q", "-b", "experiment", cwd=work)
    (work / "docker-compose.yml").write_text("name: dmarc\n# experiment\n")
    sh("git", "commit", "-qam", "experiment", cwd=work)
    sh("git", "tag", "-a", "v9.0.0", "-m", "not on main", cwd=work)
    sh("git", "push", "-q", str(origin), "main", "experiment", "--tags", cwd=work)
    sh("git", "clone", "-q", str(origin), str(d))
    sh("git", "checkout", "-q", "--detach", "v1.0.0", cwd=d)
    (d / ".env").write_text(f"POSTGRES_PASSWORD={ENV_SECRET}\n")
    (d / "backups").mkdir()
    cfg = signet.Config(dir=d, state_dir=tmp_path / "state", log_file=tmp_path / "update.log",
                        lock_file=tmp_path / "lock", installed_script=d / "scripts" / "signet", health_timeout=10)
    return cfg, work, origin


def head(d):
    return subprocess.run(["git", "-C", str(d), "describe", "--tags", "--exact-match"], capture_output=True, text=True).stdout.strip()


def test_real_git_update_ignores_tags_outside_main(real_install):
    cfg, _, _ = real_install
    env_before = (cfg.dir / ".env").read_bytes()
    host = RealGitHost()
    assert run(cfg, host, "update") == signet.OK
    assert head(cfg.dir) == "v1.1.0"                       # not v9.0.0 from the side branch
    assert (cfg.dir / ".env").read_bytes() == env_before
    assert not (cfg.dir / ".signet" / "build-1.1.0").exists()  # build worktree cleaned up
    out = subprocess.run(["git", "-C", str(cfg.dir), "worktree", "list"], capture_output=True, text=True).stdout
    assert len(out.strip().splitlines()) == 1


def test_real_git_refuses_a_tag_that_was_moved(real_install, capsys):
    cfg, work, origin = real_install
    host = RealGitHost()
    sh("git", "-C", str(cfg.dir), "fetch", "-q", "--tags", "origin")  # the server already knows v1.1.0 …
    sh("git", "checkout", "-q", "main", cwd=work)                     # … then someone moves it on GitHub
    (work / "docker-compose.yml").write_text("name: dmarc\n# changed after release\n")
    sh("git", "commit", "-qam", "sneaky", cwd=work)
    sh("git", "tag", "-f", "-a", "v1.1.0", "-m", "moved", cwd=work)
    sh("git", "push", "-q", "--force", str(origin), "main", "v1.1.0", cwd=work)
    assert run(cfg, host, "update") == signet.FAILED
    err = capsys.readouterr().err
    assert "release tag was changed on GitHub" in err and "cannot reach" not in err
    assert head(cfg.dir) == "v1.0.0" and not host.did("build")


def test_real_git_explicit_version_outside_main_refused(real_install, capsys):
    cfg, _, _ = real_install
    assert run(cfg, RealGitHost(), "update", "--version", "v9.0.0") == signet.FAILED
    assert "not a release on main" in capsys.readouterr().err
