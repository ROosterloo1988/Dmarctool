"""Server-side portal sessions and periodic revalidation of Entra ID app roles.

The signed session cookie only holds a random token; the database stores its SHA-256 together
with the user, the expiry and (for Entra users) the encrypted refresh token.

Every ``DMARC_SESSION_REVALIDATE_MINUTES`` an Entra session is confirmed again by redeeming the
refresh token: no browser redirect, so nothing in an open form is lost. Outcomes:

- role still present  -> session continues (role changes are applied and audited);
- role gone / user not assigned, disabled or blocked -> all sessions of that user are revoked;
- Entra ID unreachable -> the session continues for ``DMARC_SESSION_REVALIDATE_GRACE_MINUTES``;
- interaction required (MFA, expired refresh token) -> this session needs a new sign-in.

Local break-glass accounts are not revalidated.
"""

from __future__ import annotations

import hashlib
import logging
import secrets as pysecrets
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from dmarc.config import Settings
from dmarc.db.models import User, UserSession
from dmarc.secrets_store import PURPOSE_SESSION_TOKENS, decrypt, encrypt

from .entra import EntraAccessRevoked, EntraReauthRequired, EntraTokenClient, EntraUnavailable

log = logging.getLogger(__name__)

PORTAL_ROLES = ("admin", "viewer")
NO_ROLE = "none"  # stored when Entra ID no longer grants a role

# Value of the X-Session-Status header on a 401, used by the UI to decide what to show.
STATUS_NONE = "none"  # not signed in at all
STATUS_EXPIRED = "expired"  # session ended normally (absolute lifetime) -> sign in again
STATUS_REAUTH = "reauth"  # Entra ID needs an interactive sign-in (MFA, expired refresh token)
STATUS_REVOKED = "revoked"  # access was withdrawn


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


def session_error(status: str, message: str) -> HTTPException:
    return HTTPException(401, message, headers={"X-Session-Status": status})


def role_from_claims(claims: dict, settings: Settings) -> str | None:
    """The only source of a portal role for Entra users: the app role values in the token.

    Group names are irrelevant; the group is linked to the app role in the Enterprise application.
    Admin wins when both roles are present.
    """
    roles = claims.get("roles") or []
    if not isinstance(roles, list):
        return None
    if settings.oidc_admin_role in roles:
        return "admin"
    if settings.oidc_viewer_role in roles:
        return "viewer"
    return None


def token_roles(claims: dict) -> list[str]:
    roles = claims.get("roles") or []
    return [str(r)[:100] for r in roles][:20] if isinstance(roles, list) else []


# --------------------------------------------------------------------------------------
# Create / revoke
# --------------------------------------------------------------------------------------

def create_session(db: Session, request: Request, user: User, settings: Settings,
                   refresh_token: str | None = None, now: datetime | None = None) -> UserSession:
    now = now or _now()
    token = pysecrets.token_urlsafe(32)
    row = UserSession(
        id=_hash(token), user_id=user.id, created_at=now, validated_at=now,
        expires_at=now + timedelta(hours=settings.session_hours),
        refresh_token_enc=encrypt(refresh_token, PURPOSE_SESSION_TOKENS, settings)
        if refresh_token and not user.is_local else None,
    )
    db.add(row)
    db.flush()
    request.session.clear()  # fresh cookie content after login (no fixation)
    request.session["sid"] = token
    request.session["csrf"] = pysecrets.token_urlsafe(32)
    return row


def revoke_user_sessions(db: Session, user_id: int, reason: str, now: datetime | None = None) -> int:
    result = db.execute(
        update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now or _now(), revoke_reason=reason[:64], refresh_token_enc=None)
        .execution_options(synchronize_session=False))
    return result.rowcount or 0


def current_session_row(db: Session, request: Request) -> UserSession | None:
    token = request.session.get("sid")
    return db.get(UserSession, _hash(token)) if isinstance(token, str) else None


def end_current_session(db: Session, request: Request, reason: str = "logout") -> None:
    row = current_session_row(db, request)
    if row is not None and row.revoked_at is None:
        row.revoked_at, row.revoke_reason, row.refresh_token_enc = _now(), reason, None
    request.session.clear()


# --------------------------------------------------------------------------------------
# Load + revalidate (used by the current_user dependency)
# --------------------------------------------------------------------------------------

def load_session(db: Session, request: Request, settings: Settings, entra: EntraTokenClient | None,
                 audit, now: datetime | None = None) -> tuple[UserSession, User]:
    """Return the valid session and user, or raise a 401 with an X-Session-Status header.

    Commits before raising where state changed: the request's DB session is rolled back on errors.
    """
    now = now or _now()
    token = request.session.get("sid")
    if not isinstance(token, str):
        raise session_error(STATUS_EXPIRED if request.session.get("user") else STATUS_NONE, "not signed in")
    row = db.get(UserSession, _hash(token))
    if row is None or row.expires_at <= now:
        request.session.clear()
        raise session_error(STATUS_EXPIRED, "session expired")
    if row.revoked_at is not None:
        request.session.clear()
        status = STATUS_REAUTH if row.revoke_reason == "reauth_required" else STATUS_REVOKED
        raise session_error(status, "session ended")
    user = db.get(User, row.user_id)
    if user is None or not user.active:
        revoke_user_sessions(db, row.user_id, "account_disabled", now)
        db.commit()
        request.session.clear()
        raise session_error(STATUS_REVOKED, "account disabled")
    if user.is_local:
        return row, user
    if user.role not in PORTAL_ROLES:
        raise session_error(STATUS_REVOKED, "no DMARC role")
    if row.validated_at + timedelta(minutes=settings.session_revalidate_minutes) <= now:
        _revalidate(db, request, row, user, settings, entra, audit, now)
    return row, user


def _revalidate(db: Session, request: Request, row: UserSession, user: User, settings: Settings,
                entra: EntraTokenClient | None, audit, now: datetime) -> None:
    interval = timedelta(minutes=settings.session_revalidate_minutes)
    deadline = row.validated_at + interval + timedelta(minutes=settings.session_revalidate_grace_minutes)

    # Only one request renews a session; parallel requests keep working on the current state.
    locked = db.execute(
        select(UserSession).where(UserSession.id == row.id, UserSession.validated_at == row.validated_at)
        .with_for_update(skip_locked=True)
    ).scalar_one_or_none()
    if locked is None:
        db.refresh(row)
        if row.validated_at + interval > now or now < deadline:
            return
        raise session_error(STATUS_REAUTH, "session is being confirmed, try again")

    def needs_reauth(code: str) -> HTTPException:
        row.revoked_at, row.revoke_reason, row.refresh_token_enc = now, "reauth_required", None
        audit(db, request, user.email or user.name, "session_reauth_required", user.email, reason=code)
        db.commit()
        request.session.clear()
        return session_error(STATUS_REAUTH, "please sign in again")

    def revoke(reason: str, roles: list[str] | None = None) -> HTTPException:
        old = user.role
        user.role = NO_ROLE
        if roles is not None:
            user.last_token_roles = roles
        n = revoke_user_sessions(db, user.id, reason, now)
        detail: dict[str, Any] = {"reason": reason, "previous_role": old, "sessions_revoked": n}
        if roles is not None:
            detail["token_roles"] = roles
        audit(db, request, user.email or user.name, "session_revoked", user.email, **detail)
        db.commit()
        request.session.clear()
        return session_error(STATUS_REVOKED, "access to the portal was withdrawn")

    refresh_token = decrypt(row.refresh_token_enc, PURPOSE_SESSION_TOKENS, settings) if row.refresh_token_enc else None
    if entra is None or not refresh_token:
        raise needs_reauth("no_refresh_token" if entra else "sso_not_configured")

    row.last_attempt_at = now
    try:
        result = entra.refresh(refresh_token)
    except EntraUnavailable as exc:
        log.warning("Entra ID unavailable while revalidating a session: %s", exc)
        if now < deadline:
            db.commit()  # keep the attempt time; the session continues during the grace period
            return
        raise needs_reauth(exc.code) from None
    except EntraAccessRevoked as exc:
        raise revoke(exc.code) from None
    except EntraReauthRequired as exc:
        raise needs_reauth(exc.code) from None

    claims = result.claims
    if user.subject != f"entra:{claims.get('tid')}:{claims.get('oid')}":
        raise revoke("subject_mismatch")
    roles = token_roles(claims)
    role = role_from_claims(claims, settings)
    if role is None:
        raise revoke("no_role", roles)
    if role != user.role:
        audit(db, request, user.email or user.name, "role_changed", user.email,
              previous_role=user.role, role=role, token_roles=roles)
        user.role = role
    user.role_confirmed_at, user.last_token_roles = now, roles
    row.validated_at = now
    if result.refresh_token:
        row.refresh_token_enc = encrypt(result.refresh_token, PURPOSE_SESSION_TOKENS, settings)
    db.commit()


def purge_sessions(db: Session, now: datetime | None = None) -> int:
    """Delete sessions that ended more than a day ago."""
    from sqlalchemy import delete, or_

    cutoff = (now or _now()) - timedelta(days=1)
    result = db.execute(delete(UserSession).where(or_(UserSession.expires_at < cutoff, UserSession.revoked_at < cutoff)))
    return result.rowcount or 0
