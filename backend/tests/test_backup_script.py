"""docker/backup/backup.sh: exit codes of `now`, `verify` and `restore` (fake pg tools, no database)."""

import os
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "docker" / "backup" / "backup.sh"
if not SCRIPT.exists():
    pytest.skip("needs the repository checkout (docker/backup/backup.sh): runs in CI, not in the image",
                allow_module_level=True)

FAKE_PG_DUMP = """#!/bin/sh
[ "$FAKE_DUMP" = fail ] && { echo "pg_dump: connection refused" >&2; exit 1; }
while [ $# -gt 0 ]; do [ "$1" = -f ] && out="$2"; shift; done
if [ "$FAKE_DUMP" = small ]; then printf x > "$out"; else head -c 4096 /dev/zero > "$out"; fi
"""
FAKE_PG_RESTORE = """#!/bin/sh
echo "pg_restore $*" >> "$CALLS"
[ "$FAKE_RESTORE" = fail ] && exit 1
case "$*" in *--list*) [ "$FAKE_RESTORE" = noalembic ] || echo "; TABLE public alembic_version" ;; esac
exit 0
"""
FAKE_PSQL = """#!/bin/sh
echo "psql $*" >> "$CALLS"
"""


@pytest.fixture
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("pg_dump", FAKE_PG_DUMP), ("pg_restore", FAKE_PG_RESTORE), ("psql", FAKE_PSQL)):
        f = bindir / name
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    backups = tmp_path / "backups"
    backups.mkdir()
    return {"PATH": f"{bindir}:{os.environ['PATH']}", "BACKUP_DIR": str(backups), "POSTGRES_PASSWORD": "x",
            "CALLS": str(tmp_path / "calls.log")}


def run(env, *args, **extra):
    return subprocess.run(["sh", str(SCRIPT), *args], env={**env, **extra}, capture_output=True, text=True, timeout=30)


def test_now_succeeds_and_reports_the_file(env):
    r = run(env, "now")
    assert r.returncode == 0, r.stderr
    name = r.stdout.strip().splitlines()[-1].removeprefix("BACKUP_FILE=")
    assert (Path(env["BACKUP_DIR"]) / name).stat().st_size == 4096
    assert "--list" in Path(env["CALLS"]).read_text()  # verified after writing


def test_now_fails_when_pg_dump_fails(env):
    r = run(env, "now", FAKE_DUMP="fail")
    assert r.returncode == 1
    assert "BACKUP FAILED" in r.stderr
    assert list(Path(env["BACKUP_DIR"]).iterdir()) == []  # no partial file left behind


def test_now_fails_when_the_dump_is_too_small(env):
    r = run(env, "now", FAKE_DUMP="small")
    assert r.returncode == 1 and "only 1 bytes" in r.stderr


def test_now_fails_when_the_dump_is_unreadable(env):
    r = run(env, "now", FAKE_RESTORE="fail")
    assert r.returncode == 1 and "cannot read" in r.stderr


def test_verify(env):
    assert run(env, "verify", "missing.dump").returncode == 1
    good = Path(env["BACKUP_DIR"]) / "dmarc-x.dump"
    good.write_bytes(b"\0" * 4096)
    assert run(env, "verify", "dmarc-x.dump").returncode == 0
    assert run(env, "verify", str(good), FAKE_RESTORE="noalembic").returncode == 1
    assert run(env, "verify").returncode == 2


def test_restore_verifies_first(env):
    assert run(env, "restore", "missing.dump").returncode == 1
    assert not Path(env["CALLS"]).exists()  # nothing touched the database
    good = Path(env["BACKUP_DIR"]) / "dmarc-x.dump"
    good.write_bytes(b"\0" * 4096)
    r = run(env, "restore", "dmarc-x.dump")
    assert r.returncode == 0, r.stderr
    calls = Path(env["CALLS"]).read_text()
    assert "DROP SCHEMA public CASCADE" in calls and "--exit-on-error" in calls


def test_unknown_command(env):
    assert run(env, "nonsense").returncode == 2
