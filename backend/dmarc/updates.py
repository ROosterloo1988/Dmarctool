"""Is there a newer Signet release? Asked once a day by the worker job ``updatecheck``.

This only *reads* the GitHub releases API. Installing an update is done on the host with
``sudo signet update`` (scripts/signet); no container can update itself, and none has access to
the Docker socket.

The result is stored as the ``stats`` of the job run, so no extra table is needed.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from dmarc.branding import PRODUCT_NAME
from dmarc.config import Settings, get_settings
from dmarc.db import models as m
from dmarc.version import __version__

log = logging.getLogger(__name__)

API = "https://api.github.com"
NOTES_MAX_CHARS = 20_000
_SEMVER = re.compile(r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_REPO = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
# Control characters other than tab and newline (incl. ANSI escapes) are removed from release notes.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class UpdateCheckError(RuntimeError):
    """The check could not be completed (network, rate limit, unexpected answer)."""


def parse_version(text: str | None) -> tuple[int, int, int] | None:
    """(major, minor, patch) for 'v1.2.3' or '1.2.3'; None for anything else (pre-releases included)."""
    m_ = _SEMVER.match((text or "").strip())
    return (int(m_[1]), int(m_[2]), int(m_[3])) if m_ else None


def is_newer(candidate: str | None, current: str = __version__) -> bool:
    c, cur = parse_version(candidate), parse_version(current)
    return c is not None and cur is not None and c > cur


def plain_notes(text: str | None) -> tuple[str, bool]:
    """Release notes as plain text: no control characters, at most NOTES_MAX_CHARS. Returns (text, truncated)."""
    text = _CONTROL.sub("", (text or "").replace("\r\n", "\n")).strip()
    if len(text) > NOTES_MAX_CHARS:
        return text[:NOTES_MAX_CHARS].rstrip() + "\n…", True
    return text, False


def _default_client(timeout: float) -> httpx.Client:
    return httpx.Client(timeout=timeout)


@dataclass(frozen=True)
class Release:
    version: str  # without the leading v
    tag: str
    url: str | None
    published_at: str | None
    notes: str
    notes_truncated: bool


def fetch_latest_release(repo: str, token: str | None = None, client: httpx.Client | None = None,
                         timeout: float = 15.0) -> Release | None:
    """The latest published (non-draft, non-pre-release) release, or None when there is none yet."""
    if not _REPO.match(repo):
        raise UpdateCheckError(f"DMARC_UPDATE_REPO must look like owner/name, not {repo!r}")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": f"{PRODUCT_NAME}-update-check"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    own = client is None
    client = client or _default_client(timeout)
    try:
        resp = client.get(f"{API}/repos/{repo}/releases/latest", headers=headers)
        # 404 means "no release yet" or "no such repository (or private)": ask which one.
        repo_status = client.get(f"{API}/repos/{repo}", headers=headers).status_code if resp.status_code == 404 else None
    except httpx.HTTPError as exc:
        raise UpdateCheckError(f"GitHub is not reachable: {type(exc).__name__}") from exc
    finally:
        if own:
            client.close()
    if resp.status_code == 404:
        if repo_status == 404:
            raise UpdateCheckError(f"repository {repo} not found; if it is private, add a GitHub token under Settings → About")
        if repo_status != 200:
            raise UpdateCheckError(f"unexpected answer from GitHub (HTTP {repo_status})")
        return None
    if resp.status_code in (401, 403, 429):
        hint = "the GitHub token is invalid or has no access" if resp.status_code == 401 else "GitHub rate limit or access denied"
        raise UpdateCheckError(f"{hint} (HTTP {resp.status_code})")
    if resp.status_code != 200:
        raise UpdateCheckError(f"unexpected answer from GitHub (HTTP {resp.status_code})")
    try:
        data = resp.json()
    except ValueError as exc:
        raise UpdateCheckError("GitHub sent an answer that is not JSON") from exc
    tag = str(data.get("tag_name") or "")
    parsed = parse_version(tag)
    if parsed is None or data.get("draft") or data.get("prerelease"):
        log.warning("latest GitHub release %r is not a vX.Y.Z release; ignored", tag[:50])
        return None
    notes, truncated = plain_notes(data.get("body"))
    url = data.get("html_url")
    return Release(version="%d.%d.%d" % parsed, tag=tag, url=url if isinstance(url, str) and url.startswith("https://") else None,
                   published_at=data.get("published_at"), notes=notes, notes_truncated=truncated)


def run_update_check(session: Session, settings: Settings | None = None, now: datetime | None = None,
                     client: httpx.Client | None = None) -> dict[str, Any]:
    """The job: ask GitHub, and queue one notification per new version when that is switched on."""
    from dmarc.appsettings import get_value
    from dmarc.secrets_store import get_secret

    s = settings or get_settings()
    now = now or datetime.now(UTC)
    token = get_secret(session, "updates.github_token", s)
    release = fetch_latest_release(s.update_repo, token, client)
    result: dict[str, Any] = {"current": __version__, "repo": s.update_repo, "checked_at": now.isoformat(),
                              "latest": None, "available": False}
    if release is None:
        return result
    result.update(latest=release.version, tag=release.tag, url=release.url, published_at=release.published_at,
                  notes=release.notes, notes_truncated=release.notes_truncated,
                  available=is_newer(release.version))
    if result["available"] and get_value(session, "updates.notify_email", s):
        result["notified"] = _queue_notification(session, release, s, now)
    return result


def update_command(s: Settings, version: str | None = None) -> str:
    """How to install an update where this portal runs (nothing in a container can update itself)."""
    if s.deployment == "containerapps":
        return f"deploy/azure/update.sh {version or '<version>'}"
    return "sudo signet update"


def _queue_notification(session: Session, release: Release, s: Settings, now: datetime) -> bool:
    """One entry in the daily summary per new version (never twice for the same version)."""
    from dmarc.alerts import _event, _open

    if not _open(session, "*", f"update:{release.version}", now):
        return False
    _event(session, "*", "update", "info", f"update:{release.version}",
           f"{PRODUCT_NAME} {release.version} is available (you run {__version__})",
           f"Install it with: {update_command(s, release.version)}\n"
           "Release notes: Settings → About in the portal.", f"{s.public_url}/settings#about",
           immediate=False, now=now)
    return True


def update_status(session: Session) -> dict[str, Any]:
    """What Settings → About and the sidebar show: the last successful check and the last attempt."""
    j = m.JobRun
    last_ok = session.scalars(select(j).where(j.job == "updatecheck", j.status == "ok")
                              .order_by(j.finished_at.desc().nulls_last(), j.id.desc()).limit(1)).first()
    last = session.scalars(select(j).where(j.job == "updatecheck", j.status.in_(["ok", "error", "skipped"]))
                           .order_by(j.finished_at.desc().nulls_last(), j.id.desc()).limit(1)).first()
    pending = session.scalars(select(j).where(j.job == "updatecheck", j.status.in_(["queued", "running"]))
                              .limit(1)).first()
    info = dict(last_ok.stats or {}) if last_ok else {}
    # A check made by an older version may say "available" for the version that now runs.
    available = bool(info.get("latest")) and is_newer(info.get("latest"))
    return {
        "current": __version__,
        "latest": info.get("latest"),
        "available": available,
        "tag": info.get("tag"),
        "url": info.get("url"),
        "published_at": info.get("published_at"),
        "notes": info.get("notes") if available else None,
        "notes_truncated": bool(info.get("notes_truncated")) if available else False,
        "checked_at": last_ok.finished_at if last_ok else None,
        "last_error": last.error if last is not None and last.status == "error" else None,
        "last_error_at": last.finished_at if last is not None and last.status == "error" else None,
        "check_pending": pending is not None,
    }
