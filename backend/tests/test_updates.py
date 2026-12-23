"""Update check: GitHub as a mock (never the real API), the job, notifications and the About API."""

from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select

from dmarc import updates
from dmarc.appsettings import set_value
from dmarc.db import models as m
from dmarc.secrets_store import set_secret
from dmarc.version import __version__
from tests.test_api import admin, api_settings, app, login, users, viewer  # noqa: F401  (fixtures)

NOW = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)
TOKEN = "github_pat_example_not_real_0123456789"


def bump(major=0, minor=0, patch=0) -> str:
    a, b, c = updates.parse_version(__version__)
    return f"{a + major}.{b + minor}.{c + patch}"


class FakeGitHub:
    """Answers like api.github.com; records every request."""

    def __init__(self, release: dict | None = None, status: int = 200, repo_status: int = 200, error=None):
        self.release, self.status, self.repo_status, self.error = release, status, repo_status, error
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.error:
            raise self.error
        if request.url.path.endswith("/releases/latest"):
            if self.release is None:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(self.status, json=self.release)
        return httpx.Response(self.repo_status, json={"message": "Not Found"} if self.repo_status == 404 else {})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


def release(version: str, body="## Actie nodig\nGeen.\n", **extra) -> dict:
    return {"tag_name": f"v{version}", "name": f"Signet {version}", "body": body, "draft": False,
            "prerelease": False, "html_url": f"https://github.com/example/signet/releases/tag/v{version}",
            "published_at": "2026-12-20T10:00:00Z", **extra}


# ---------------------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("v1.2.3", (1, 2, 3)), ("1.2.3", (1, 2, 3)), ("v10.0.0", (10, 0, 0)),
    ("v1.2", None), ("V1.2.3", None), ("v1.2.3-rc1", None), ("v01.2.3", None), ("", None), (None, None),
])
def test_parse_version(text, expected):
    assert updates.parse_version(text) == expected


def test_is_newer():
    assert updates.is_newer("1.10.0", "1.9.9")  # numeric, not alphabetical
    assert not updates.is_newer("1.0.0", "1.0.0")
    assert not updates.is_newer("0.9.0", "1.0.0")
    assert not updates.is_newer("2.0.0-beta", "1.0.0")


def test_plain_notes_strips_control_characters_and_limits_length():
    text, truncated = updates.plain_notes("Line\x1b[31m red\x07\r\nnext\ttab <script>x</script>")
    assert text == "Line[31m red\nnext\ttab <script>x</script>" and not truncated  # markup stays text; React escapes it
    long, truncated = updates.plain_notes("x" * (updates.NOTES_MAX_CHARS + 50))
    assert truncated and len(long) <= updates.NOTES_MAX_CHARS + 2


# ---------------------------------------------------------------------------------------
# GitHub answers
# ---------------------------------------------------------------------------------------

def test_latest_release_and_headers():
    gh = FakeGitHub(release(bump(minor=1)))
    r = updates.fetch_latest_release("example/signet", TOKEN, gh.client())
    assert r.version == bump(minor=1) and r.tag == f"v{bump(minor=1)}" and "Actie nodig" in r.notes
    req = gh.requests[0]
    assert str(req.url) == "https://api.github.com/repos/example/signet/releases/latest"
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    assert req.headers["User-Agent"] == "Signet-update-check"  # nothing about the installation


def test_no_token_no_authorization_header():
    gh = FakeGitHub(release(bump(patch=1)))
    updates.fetch_latest_release("example/signet", None, gh.client())
    assert "Authorization" not in gh.requests[0].headers


def test_no_releases_yet():
    assert updates.fetch_latest_release("example/signet", None, FakeGitHub(None).client()) is None


def test_unknown_or_private_repository():
    with pytest.raises(updates.UpdateCheckError, match="private"):
        updates.fetch_latest_release("example/signet", None, FakeGitHub(None, repo_status=404).client())


@pytest.mark.parametrize("status,match", [(401, "token"), (403, "rate limit"), (429, "rate limit"), (502, "HTTP 502")])
def test_http_errors(status, match):
    with pytest.raises(updates.UpdateCheckError, match=match):
        updates.fetch_latest_release("example/signet", None, FakeGitHub(release("9.9.9"), status=status).client())


def test_github_unreachable():
    gh = FakeGitHub(error=httpx.ConnectError("no route to host"))
    with pytest.raises(updates.UpdateCheckError, match="not reachable"):
        updates.fetch_latest_release("example/signet", None, gh.client())


@pytest.mark.parametrize("extra", [{"tag_name": "nightly"}, {"prerelease": True}, {"draft": True}])
def test_ignores_non_releases(extra):
    assert updates.fetch_latest_release("example/signet", None, FakeGitHub(release("9.9.9", **extra)).client()) is None


def test_rejects_odd_repository_names():
    with pytest.raises(updates.UpdateCheckError, match="owner/name"):
        updates.fetch_latest_release("../../evil", None, FakeGitHub().client())


def test_non_https_release_link_is_dropped():
    r = updates.fetch_latest_release("example/signet", None,
                                     FakeGitHub(release("9.9.9", html_url="javascript:alert(1)")).client())
    assert r.url is None


# ---------------------------------------------------------------------------------------
# The job and notifications
# ---------------------------------------------------------------------------------------

def test_job_result_and_one_notification_per_version(session, settings):
    set_value(session, "updates.notify_email", True)
    gh = FakeGitHub(release(bump(minor=1)))
    first = updates.run_update_check(session, settings, NOW, gh.client())
    assert first["available"] and first["latest"] == bump(minor=1) and first["notified"] is True
    second = updates.run_update_check(session, settings, NOW, gh.client())
    assert second["notified"] is False
    events = session.scalars(select(m.AlertEvent).where(m.AlertEvent.kind == "update")).all()
    assert len(events) == 1 and "sudo signet update" in events[0].text and not events[0].immediate


def test_no_notification_when_switched_off_or_up_to_date(session, settings):
    updates.run_update_check(session, settings, NOW, FakeGitHub(release(bump(minor=1))).client())
    set_value(session, "updates.notify_email", True)
    same = updates.run_update_check(session, settings, NOW, FakeGitHub(release(__version__)).client())
    assert same["available"] is False and "notified" not in same
    assert session.scalars(select(m.AlertEvent).where(m.AlertEvent.kind == "update")).all() == []


def test_job_uses_the_stored_token(session, settings):
    settings.secret_key = __import__("pydantic").SecretStr("k" * 40)
    set_secret(session, "updates.github_token", TOKEN, "admin", settings)
    gh = FakeGitHub(release(__version__))
    updates.run_update_check(session, settings, NOW, gh.client())
    assert gh.requests[0].headers["Authorization"] == f"Bearer {TOKEN}"


# ---------------------------------------------------------------------------------------
# API: Settings → About
# ---------------------------------------------------------------------------------------

def _job(session, status, stats=None, error=None):
    session.add(m.JobRun(job="updatecheck", status=status, started_at=NOW, finished_at=NOW, stats=stats or {}, error=error))
    session.commit()


def test_about_admin_only(app, admin, viewer):
    assert viewer.get("/api/about").status_code == 403
    assert viewer.post("/api/about/check").status_code == 403
    assert viewer.put("/api/about/token", json={"value": "x"}).status_code == 403
    about = admin.get("/api/about").json()
    assert about["current"] == __version__ and about["product"] == "Signet"
    assert about["available"] is False and about["checked_at"] is None and about["check_enabled"] is True
    assert about["update_command"] == "sudo signet update"


def test_about_shows_available_update_and_errors(app, admin, session):
    _job(session, "ok", {"latest": bump(minor=1), "tag": f"v{bump(minor=1)}", "notes": "Notes <b>here</b>",
                         "url": "https://github.com/x"})
    about = admin.get("/api/about").json()
    assert about["available"] and about["latest"] == bump(minor=1) and about["notes"] == "Notes <b>here</b>"
    _job(session, "error", error="UpdateCheckError: GitHub is not reachable: ConnectError")
    about = admin.get("/api/about").json()
    assert about["available"] and "not reachable" in about["last_error"]  # last good result stays visible


def test_about_after_upgrading_is_not_available(app, admin, session):
    _job(session, "ok", {"latest": __version__, "notes": "old"})
    about = admin.get("/api/about").json()
    assert about["available"] is False and about["notes"] is None


def test_check_now_queues_one_job(app, admin, session):
    assert admin.post("/api/about/check").json()["check_pending"] is True
    admin.post("/api/about/check")
    jobs = session.scalars(select(m.JobRun).where(m.JobRun.job == "updatecheck")).all()
    assert len(jobs) == 1 and jobs[0].status == "queued"


def test_token_is_write_only(app, admin):
    r = admin.put("/api/about/token", json={"value": TOKEN})
    assert r.status_code == 200 and TOKEN not in r.text and r.json()["github_token"]["stored"] is True
    assert TOKEN not in admin.get("/api/about").text
    assert TOKEN not in admin.get("/api/settings").text
    assert TOKEN not in admin.get("/api/audit").text
    assert admin.delete("/api/about/token").json()["github_token"]["stored"] is False


def test_update_settings_via_settings_api(app, admin):
    assert admin.put("/api/settings/updates.check_enabled", json={"value": False}).status_code == 200
    assert admin.get("/api/about").json()["check_enabled"] is False
