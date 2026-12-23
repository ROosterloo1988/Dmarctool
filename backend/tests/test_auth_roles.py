"""Roles via Entra app roles, server-side sessions and hourly revalidation (Entra ID is mocked)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select, text

from dmarc.api import auth as auth_mod
from dmarc.api.app import create_app
from dmarc.api.auth import hash_password
from dmarc.api.entra import EntraAccessRevoked, EntraReauthRequired, EntraUnavailable, RefreshResult
from dmarc.api.sessions import purge_sessions
from dmarc.db import models as m

TENANT = "11111111-2222-3333-4444-555555555555"
OTHER_TENANT = "99999999-8888-7777-6666-555555555555"
PASSWORD = "correct horse battery staple"
REFRESH = "rt-secret-value-1"


def claims(roles=("DMARC.Viewer",), tid=TENANT, oid="oid-1", **kw):
    return {"tid": tid, "oid": oid, "preferred_username": "jan@corp.example", "name": "Jan", "roles": list(roles)} | kw


class FakeEntraLogin:
    """Stands in for the Authlib client in /auth/login and /auth/callback."""

    def __init__(self):
        self.claims = claims()
        self.refresh_token = REFRESH

    async def authorize_redirect(self, request, redirect_uri):
        return RedirectResponse("https://login.example/authorize")

    async def authorize_access_token(self, request):
        return {"userinfo": self.claims, "access_token": "at-secret", "id_token": "idt-secret",
                "refresh_token": self.refresh_token}


class FakeOAuth:
    def __init__(self):
        self.client = FakeEntraLogin()

    def create_client(self, name):
        return self.client


class FakeRefresh:
    """Stands in for EntraTokenClient.refresh during session revalidation."""

    def __init__(self):
        self.calls = []
        self.result = None  # dict of claims, or an exception instance
        self.next_refresh_token = "rt-rotated"

    def refresh(self, refresh_token):
        self.calls.append(refresh_token)
        if isinstance(self.result, Exception):
            raise self.result
        return RefreshResult(self.result or claims(), self.next_refresh_token)


@pytest.fixture
def oidc_settings(settings):
    settings.secret_key = SecretStr("s" * 40)
    settings.cookie_secure = False
    settings.local_login_enabled = True
    settings.public_url = "https://dmarc.example.com"
    settings.oidc_tenant_id = TENANT
    settings.oidc_client_id = "client-1"
    settings.oidc_client_secret = SecretStr("portal-client-secret")
    return settings


@pytest.fixture
def app(oidc_settings, sessions):
    auth_mod.login_limiter.hits.clear()
    a = create_app(oidc_settings, sessions)
    a.state.oauth = FakeOAuth()
    a.state.entra = FakeRefresh()
    return a


def sign_in(app, roles=("DMARC.Viewer",), **kw):
    app.state.oauth.client.claims = claims(roles, **kw)
    c = TestClient(app, follow_redirects=False)
    r = c.get("/auth/callback?code=x&state=y")
    return c, r


def csrf(c):
    c.headers["X-CSRF-Token"] = c.get("/api/me").json()["csrf"]
    return c


def entra_user(session):
    return session.scalars(select(m.User).where(m.User.subject == f"entra:{TENANT}:oid-1")).one_or_none()


def make_due(session, minutes=61):
    session.execute(text("UPDATE user_session SET validated_at = validated_at - make_interval(mins => :m)"), {"m": minutes})
    session.commit()


def audits(session, action):
    session.expire_all()
    return session.scalars(select(m.AuditLog).where(m.AuditLog.action == action).order_by(m.AuditLog.id)).all()


# --------------------------------------------------------------------------------------
# Sign-in: the role comes only from the app role values
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("roles,expected", [
    (["DMARC.Viewer"], "viewer"),
    (["DMARC.Admin"], "admin"),
    (["DMARC.Viewer", "DMARC.Admin"], "admin"),  # admin wins
])
def test_role_from_app_role(app, session, roles, expected):
    c, r = sign_in(app, roles)
    assert r.headers["location"] == "/"
    assert c.get("/api/me").json()["role"] == expected
    [login] = audits(session, "login")
    assert login.detail["token_roles"] == roles and login.detail["role"] == expected and login.detail["via"] == "entra"


@pytest.mark.parametrize("roles", [[], ["DMARC.Superuser"], ["dmarc.admin"], ["SG-DMARC-Admin"]])
def test_no_or_unknown_role_is_denied(app, session, roles):
    c, r = sign_in(app, roles)
    assert r.headers["location"] == "/login?error=no_access"
    assert c.get("/api/me").status_code == 401
    [denied] = audits(session, "login_denied")
    assert denied.detail == {"via": "entra", "reason": "no_role", "token_roles": roles}


def test_groups_claim_is_ignored(app, session):
    c, r = sign_in(app, [], groups=["SG-DMARC-Admin"])
    assert r.headers["location"] == "/login?error=no_access"


def test_other_tenant_is_denied(app, session):
    c, r = sign_in(app, ["DMARC.Admin"], tid=OTHER_TENANT)
    assert r.headers["location"] == "/login?error=no_access"
    assert audits(session, "login_denied")[0].detail["reason"] == "other_tenant"


def test_disabled_account_is_denied_and_sessions_revoked(app, session):
    first, _ = sign_in(app, ["DMARC.Admin"])
    user = entra_user(session)
    user.active = False
    session.commit()
    c, r = sign_in(app, ["DMARC.Admin"])
    assert r.headers["location"] == "/login?error=no_access"
    assert audits(session, "login_denied")[0].detail["reason"] == "disabled"
    me = first.get("/api/me")
    assert me.status_code == 401 and me.headers["X-Session-Status"] == "revoked"


def test_role_withdrawn_at_next_login_ends_other_sessions(app, session):
    laptop, _ = sign_in(app, ["DMARC.Admin"])
    assert laptop.get("/api/me").json()["role"] == "admin"
    phone, r = sign_in(app, [])  # removed from the group in Entra ID, signs in elsewhere
    assert r.headers["location"] == "/login?error=no_access"
    session.expire_all()
    assert entra_user(session).role == "none"
    me = laptop.get("/api/me")
    assert me.status_code == 401 and me.headers["X-Session-Status"] == "revoked"


def test_no_tokens_in_audit_or_database(app, session):
    sign_in(app, ["DMARC.Admin"])
    dump = json.dumps([a.detail for a in audits(session, "login")])
    for secret in (REFRESH, "at-secret", "idt-secret"):
        assert secret not in dump
    row = session.scalars(select(m.UserSession)).one()
    assert row.refresh_token_enc and REFRESH.encode() not in row.refresh_token_enc


def test_next_path_after_login(app, session):
    c = TestClient(app, follow_redirects=False)
    c.get("/auth/login?next=/sources%3Fdays%3D30")
    assert c.get("/auth/callback?code=x&state=y").headers["location"] == "/sources?days=30"
    c.get("/auth/login?next=//evil.example/x")
    assert c.get("/auth/callback?code=x&state=y").headers["location"] == "/"


def test_tenant_must_be_a_guid(oidc_settings, sessions):
    oidc_settings.oidc_tenant_id = "contoso.onmicrosoft.com"
    with pytest.raises(RuntimeError, match="GUID"):
        create_app(oidc_settings, sessions)


def test_users_overview_shows_role_source_and_confirmation(app, session):
    c, _ = sign_in(app, ["DMARC.Admin", "Other.Role"])
    users = csrf(c).get("/api/users").json()
    [u] = users
    assert u["role_source"] == "Entra app role" and u["role"] == "admin"
    assert u["token_roles"] == ["DMARC.Admin", "Other.Role"] and u["role_confirmed_at"] and u["active_sessions"] == 1


def test_admin_disabling_user_revokes_sessions(app, session):
    viewer, _ = sign_in(app, ["DMARC.Viewer"], oid="oid-2")
    session.add(m.User(subject="local:admin", name="admin", role="admin", is_local=True, active=True,
                       failed_logins=0, password_hash=hash_password(PASSWORD)))
    session.commit()
    admin = TestClient(app)
    admin.post("/auth/local-login", json={"username": "admin", "password": PASSWORD})
    csrf(admin)
    uid = session.scalars(select(m.User.id).where(m.User.subject == f"entra:{TENANT}:oid-2")).one()
    assert admin.patch(f"/api/users/{uid}", json={"active": False}).json()["active"] is False
    me = viewer.get("/api/me")
    assert me.status_code == 401 and me.headers["X-Session-Status"] == "revoked"


def test_logout_ends_server_side_session(app, session):
    c, _ = sign_in(app)
    csrf(c).post("/auth/logout")
    row = session.scalars(select(m.UserSession)).one()
    session.refresh(row)
    assert row.revoked_at and row.revoke_reason == "logout" and row.refresh_token_enc is None


# --------------------------------------------------------------------------------------
# Revalidation
# --------------------------------------------------------------------------------------

def test_not_due_means_no_call(app, session):
    c, _ = sign_in(app)
    assert c.get("/api/me").status_code == 200
    assert app.state.entra.calls == []


def test_revalidation_keeps_role_and_rotates_refresh_token(app, session):
    c, _ = sign_in(app)
    before = entra_user(session).role_confirmed_at
    make_due(session)
    assert c.get("/api/me").status_code == 200
    assert app.state.entra.calls == [REFRESH]
    session.expire_all()
    assert entra_user(session).role_confirmed_at > before
    row = session.scalars(select(m.UserSession)).one()
    assert row.validated_at > datetime.now(UTC) - timedelta(minutes=1)
    make_due(session)
    c.get("/api/me")
    assert app.state.entra.calls == [REFRESH, "rt-rotated"]  # the rotated token is used next time
    assert audits(session, "role_changed") == []  # unchanged role: nothing in the audit log


def test_revalidation_applies_role_change(app, session):
    c, _ = sign_in(app, ["DMARC.Viewer"])
    make_due(session)
    app.state.entra.result = claims(["DMARC.Admin"])
    assert c.get("/api/me").json()["role"] == "admin"
    [changed] = audits(session, "role_changed")
    assert changed.detail == {"previous_role": "viewer", "role": "admin", "token_roles": ["DMARC.Admin"]}


@pytest.mark.parametrize("result,reason", [
    (claims([]), "no_role"),
    (claims(["Something.Else"]), "no_role"),
    (EntraAccessRevoked("not assigned", "AADSTS50105"), "AADSTS50105"),
    (EntraAccessRevoked("disabled", "AADSTS50057"), "AADSTS50057"),
    (claims(["DMARC.Admin"], oid="someone-else"), "subject_mismatch"),
])
def test_revalidation_revokes_withdrawn_access(app, session, result, reason):
    c, _ = sign_in(app, ["DMARC.Admin"])
    other, _ = sign_in(app, ["DMARC.Admin"])  # second browser of the same user
    make_due(session)
    app.state.entra.result = result
    r = c.get("/api/me")
    assert r.status_code == 401 and r.headers["X-Session-Status"] == "revoked"
    assert other.get("/api/me").headers["X-Session-Status"] == "revoked"
    session.expire_all()
    assert entra_user(session).role == "none"
    [rev] = audits(session, "session_revoked")
    assert rev.detail["reason"] == reason and rev.detail["previous_role"] == "admin"


def test_entra_unavailable_uses_grace_period(app, session, oidc_settings):
    c, _ = sign_in(app)
    app.state.entra.result = EntraUnavailable("down", "unreachable")
    make_due(session, minutes=65)  # 5 minutes into the 15-minute grace period
    assert c.get("/api/me").status_code == 200
    make_due(session, minutes=15)  # now 80 minutes since the last confirmation
    r = c.get("/api/me")
    assert r.status_code == 401 and r.headers["X-Session-Status"] == "reauth"


def test_interaction_required_needs_new_sign_in(app, session):
    c, _ = sign_in(app)
    make_due(session)
    app.state.entra.result = EntraReauthRequired("mfa", "AADSTS50076")
    r = c.get("/api/me")
    assert r.status_code == 401 and r.headers["X-Session-Status"] == "reauth"
    assert entra_user(session).role == "viewer"  # role kept: a fresh sign-in decides
    assert audits(session, "session_reauth_required")[0].detail == {"reason": "AADSTS50076"}


def test_local_account_is_not_revalidated(app, session):
    session.add(m.User(subject="local:admin", name="admin", role="admin", is_local=True, active=True,
                       failed_logins=0, password_hash=hash_password(PASSWORD)))
    session.commit()
    c = TestClient(app)
    assert c.post("/auth/local-login", json={"username": "admin", "password": PASSWORD}).status_code == 200
    make_due(session, minutes=600)
    app.state.entra.result = EntraAccessRevoked("x", "AADSTS50105")
    assert c.get("/api/me").status_code == 200
    assert app.state.entra.calls == []


def test_parallel_request_does_not_block_while_another_renews(app, session, engine):
    c, _ = sign_in(app)
    make_due(session, minutes=62)
    with engine.connect() as other:  # another request holds the row lock while it renews
        tx = other.begin()
        other.execute(text("SELECT 1 FROM user_session FOR UPDATE"))
        assert c.get("/api/me").status_code == 200  # still within the grace period: carry on
        assert app.state.entra.calls == []
        tx.rollback()


def test_session_absolute_expiry(app, session):
    c, _ = sign_in(app)
    session.execute(text("UPDATE user_session SET expires_at = now() - interval '1 minute'"))
    session.commit()
    r = c.get("/api/me")
    assert r.status_code == 401 and r.headers["X-Session-Status"] == "expired"


def test_unauthenticated_status_header(app):
    r = TestClient(app).get("/api/me")
    assert r.status_code == 401 and r.headers["X-Session-Status"] == "none"


def test_purge_sessions(app, session):
    sign_in(app)
    session.execute(text("UPDATE user_session SET expires_at = now() - interval '2 days'"))
    session.commit()
    assert purge_sessions(session) == 1
