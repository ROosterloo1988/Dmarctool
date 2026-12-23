"""Sign-in: Microsoft Entra ID (OIDC, authorization code + PKCE) and optional local break-glass accounts."""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from dmarc.branding import PRODUCT_NAME
from dmarc.config import Settings
from dmarc.db.models import User

from .deps import CurrentUser, audit, csrf_protect, current_user, get_db, get_settings_dep
from .entra import GUID_RE, OIDC_AUTH_MODES, SCOPES, client_auth_params, oidc_auth_mode, oidc_tenant
from .sessions import (
    NO_ROLE,
    create_session,
    current_session_row,
    end_current_session,
    revoke_user_sessions,
    role_from_claims,
    token_roles,
)

log = logging.getLogger(__name__)
router = APIRouter()
hasher = PasswordHasher()
_DUMMY_HASH = hasher.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    if len(password) < 14:
        raise ValueError("password must be at least 14 characters")
    return hasher.hash(password)


# --------------------------------------------------------------------------------------
# Session helpers
# --------------------------------------------------------------------------------------

def oidc_enabled(settings: Settings) -> bool:
    if not (settings.oidc_client_id and oidc_tenant(settings)):
        return False
    if oidc_auth_mode(settings) == "federated_identity":
        return bool(settings.oidc_managed_identity_client_id)
    return bool(settings.oidc_client_secret)


def validate_oidc_settings(settings: Settings) -> None:
    """Fail fast on a configuration that would silently block every sign-in."""
    mode = oidc_auth_mode(settings)
    if mode not in OIDC_AUTH_MODES:
        raise RuntimeError(f"DMARC_OIDC_AUTH_MODE must be one of: {', '.join(OIDC_AUTH_MODES)}")
    if mode == "federated_identity" and settings.oidc_client_id and not settings.oidc_managed_identity_client_id:
        raise RuntimeError("DMARC_OIDC_AUTH_MODE=federated_identity needs DMARC_OIDC_MANAGED_IDENTITY_CLIENT_ID "
                           "(the client ID of the portal's user-assigned managed identity)")
    if not oidc_enabled(settings):
        return
    tenant = oidc_tenant(settings)
    if not GUID_RE.match(tenant or ""):
        raise RuntimeError(
            "DMARC_OIDC_TENANT_ID must be the Directory (tenant) ID as a GUID; it is compared with the "
            "'tid' claim of the token, so a domain name would block every sign-in")


def oidc_client(request: Request):
    return request.app.state.oauth.create_client("entra") if request.app.state.oauth else None


def setup_oauth(settings: Settings):
    if not oidc_enabled(settings):
        return None
    from authlib.integrations.starlette_client import OAuth

    # offline_access: a refresh token, used to re-confirm the app role without a redirect
    client_kwargs = {"scope": SCOPES, "code_challenge_method": "S256"}
    extra = {}
    if oidc_auth_mode(settings) == "federated_identity":
        # No secret: the code exchange carries a managed identity token as client assertion.
        client_kwargs["token_endpoint_auth_method"] = "federated_identity"
        extra["client_auth_methods"] = [("federated_identity", _federated_client_auth(settings))]
        secret = None
    else:
        secret = settings.oidc_client_secret.get_secret_value()
    oauth = OAuth()
    oauth.register(
        name="entra",
        server_metadata_url=f"{settings.graph_authority_host.rstrip('/')}/{oidc_tenant(settings)}/v2.0/.well-known/openid-configuration",
        client_id=settings.oidc_client_id,
        client_secret=secret,
        client_kwargs=client_kwargs,
        **extra,
    )
    return oauth


def _federated_client_auth(settings: Settings):
    """Authlib client-authentication hook: adds client_assertion instead of client_secret."""
    from authlib.common.urls import add_params_to_qs

    def encode(client, method, uri, headers, body):
        params = client_auth_params(settings)  # raises EntraUnavailable/EntraReauthRequired on IMDS problems
        body = add_params_to_qs(body or "", list(params.items()))
        if "Content-Length" in headers:
            headers["Content-Length"] = str(len(body))
        return uri, headers, body

    return encode


class LoginDenied(Exception):
    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def upsert_entra_user(db: Session, claims: dict, settings: Settings) -> tuple[User, str, list[str]]:
    """Create/update the Entra user from a validated ID token. The role comes only from the app roles.

    On denial a stored role is cleared and open sessions of that user are revoked, so a role that
    was withdrawn in Entra ID cannot live on in another browser.
    """
    roles = token_roles(claims)
    tenant = oidc_tenant(settings)
    if not claims.get("tid") or not claims.get("oid"):
        raise LoginDenied("invalid_token", "token without tenant or object id")
    subject = f"entra:{claims['tid']}:{claims['oid']}"
    user = db.scalars(select(User).where(User.subject == subject)).one_or_none()

    def deny(reason: str, message: str) -> LoginDenied:
        if user is not None:
            if user.role != NO_ROLE and reason in ("no_role", "other_tenant"):
                user.role = NO_ROLE
            user.last_token_roles = roles
            revoke_user_sessions(db, user.id, f"login_denied:{reason}")
        return LoginDenied(reason, message)

    if claims.get("tid") != tenant:
        raise deny("other_tenant", "account from another tenant")
    if user is not None and not user.active:
        raise deny("disabled", f"account disabled in {PRODUCT_NAME}")
    role = role_from_claims(claims, settings)
    if role is None:
        raise deny("no_role", "no DMARC role assigned to this account")
    now = datetime.now(UTC)
    if user is None:
        user = User(subject=subject, role=role, is_local=False, active=True, failed_logins=0)
        db.add(user)
    user.email = (claims.get("email") or claims.get("preferred_username") or "")[:255] or None
    user.name = (claims.get("name") or "")[:255] or None
    user.role = role  # always follow the current app role assignment in Entra ID
    user.last_login = user.role_confirmed_at = now
    user.last_token_roles = roles
    db.flush()
    return user, role, roles


def _safe_next(value: str | None) -> str:
    """Only same-site relative paths (no open redirects)."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value or len(value) > 512:
        return "/"
    return value


# --------------------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------------------

@router.get("/auth/config")
def auth_config(settings: Settings = Depends(get_settings_dep)):
    return {"oidc": oidc_enabled(settings), "local": settings.local_login_enabled}


@router.get("/auth/login")
async def login(request: Request, next: str | None = None, settings: Settings = Depends(get_settings_dep)):
    client = oidc_client(request)
    if client is None:
        raise HTTPException(404, "SSO is not configured")
    request.session["next"] = _safe_next(next)
    return await client.authorize_redirect(request, f"{settings.public_url.rstrip('/')}/auth/callback")


@router.get("/auth/callback")
async def callback(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    client = oidc_client(request)
    if client is None:
        raise HTTPException(404, "SSO is not configured")
    if "error" in request.query_params:
        code = (request.query_params.get("error") or "error")[:64]
        log.warning("Entra ID sign-in error: %s", code)
        audit(db, request, None, "login_denied", via="entra", reason="entra_error", error=code)
        return RedirectResponse("/login?error=signin_failed", status_code=303)
    try:
        token = await client.authorize_access_token(request)  # checks state, PKCE, signature, nonce, aud, iss
    except Exception as exc:
        log.warning("OIDC callback failed: %s", type(exc).__name__)
        audit(db, request, None, "login_denied", via="entra", reason="invalid_token", error=type(exc).__name__)
        return RedirectResponse("/login?error=signin_failed", status_code=303)
    claims = token.get("userinfo") or {}
    who = claims.get("preferred_username") or claims.get("email")
    try:
        user, role, roles = upsert_entra_user(db, claims, settings)
    except LoginDenied as exc:
        audit(db, request, who, "login_denied", via="entra", reason=exc.reason, token_roles=token_roles(claims))
        db.commit()
        return RedirectResponse("/login?error=no_access", status_code=303)
    target = _safe_next(request.session.get("next"))
    create_session(db, request, user, settings, refresh_token=token.get("refresh_token"))
    audit(db, request, user.email, "login", via="entra", token_roles=roles, role=role,
          refresh_token=bool(token.get("refresh_token")))
    return RedirectResponse(target, status_code=303)


class LocalLogin(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=512)


class _RateLimiter:
    """Per-IP sliding window, in memory (single api process)."""

    def __init__(self, limit: int = 10, window: float = 300):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and q[0] < now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


login_limiter = _RateLimiter()


@router.post("/auth/local-login")
def local_login(body: LocalLogin, request: Request, db: Session = Depends(get_db),
                settings: Settings = Depends(get_settings_dep)):
    if not settings.local_login_enabled:
        raise HTTPException(404, "local login is disabled")
    if not request.headers.get("content-type", "").startswith("application/json"):
        raise HTTPException(415, "JSON required")  # blocks cross-site HTML form posts (login CSRF)
    ip = request.client.host if request.client else "?"
    if not login_limiter.allow(ip):
        raise HTTPException(429, "too many attempts, try again later")
    user = db.scalars(select(User).where(User.subject == f"local:{body.username.lower()}")).one_or_none()
    now = datetime.now(UTC)
    if user is None or not user.active or not user.password_hash:
        try:
            hasher.verify(_DUMMY_HASH, body.password)  # same timing as a real check
        except VerificationError:
            pass
        audit(db, request, body.username, "login_failed", via="local")
        db.commit()
        raise HTTPException(401, "invalid username or password")
    if user.locked_until and user.locked_until > now:
        raise HTTPException(423, "account temporarily locked")
    try:
        hasher.verify(user.password_hash, body.password)
    except (VerificationError, InvalidHashError):
        user.failed_logins += 1
        if user.failed_logins >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            user.failed_logins = 0
        audit(db, request, body.username, "login_failed", via="local")
        db.commit()
        raise HTTPException(401, "invalid username or password") from None
    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hasher.hash(body.password)
    user.failed_logins, user.locked_until, user.last_login = 0, None, now
    create_session(db, request, user, settings)
    audit(db, request, user.name, "login", via="local", role=user.role)
    return {"ok": True}


@router.post("/auth/logout", dependencies=[Depends(csrf_protect)])
def logout(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    row = current_session_row(db, request)
    user = db.get(User, row.user_id) if row is not None else None
    if user is not None:
        audit(db, request, user.email or user.name, "logout")
    end_current_session(db, request)
    if user is not None and not user.is_local and oidc_enabled(settings):
        url = (f"{settings.graph_authority_host.rstrip('/')}/{oidc_tenant(settings)}/oauth2/v2.0/logout?"
               + urlencode({"post_logout_redirect_uri": f"{settings.public_url.rstrip('/')}/auth/logged-out"}))
        return {"redirect": url}
    return {"redirect": "/login?logged_out=1"}


@router.get("/auth/logged-out")
def logged_out(request: Request):
    request.session.clear()
    return RedirectResponse("/login?logged_out=1", status_code=303)


@router.get("/api/me")
def me(request: Request, user: CurrentUser = Depends(current_user)):
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role,
            "is_local": user.is_local, "csrf": request.session.get("csrf")}
