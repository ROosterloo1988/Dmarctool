"""Azure Container Apps: identity endpoint, database sign-in with a managed identity, the worker's
HTTP health endpoint, GeoIP in a fresh container and the deployment-dependent update instructions.

Nothing here calls Azure: the identity endpoint and the database token are fakes.
"""

import urllib.error
import urllib.request
from datetime import timedelta

import pytest
from pydantic import SecretStr
from sqlalchemy import event

from dmarc import identity
from dmarc.config import Settings
from dmarc.db.session import DatabaseConfigError, new_engine
from dmarc.identity import IdentityError, ManagedIdentityToken, on_container_apps
from dmarc.identity_check import run_identity_check
from tests.test_identity import MI, PORTAL_MI, FakeImds, Resp
from tests.test_api import admin, api_settings, app, users  # noqa: F401  (fixtures)
from tests.test_identity_check import TENANT, entra

ENDPOINT = "http://localhost:42356/msi/token"
DB_MI = "33333333-3333-3333-3333-333333333333"


@pytest.fixture(autouse=True)
def clear():
    identity._providers.clear()


@pytest.fixture
def aca(monkeypatch):
    monkeypatch.setenv("IDENTITY_ENDPOINT", ENDPOINT)
    monkeypatch.setenv("IDENTITY_HEADER", "local-header-value")
    monkeypatch.setenv("CONTAINER_APP_NAME", "signet-worker")
    monkeypatch.delenv("IMDS_ENDPOINT", raising=False)


class FakeIdentityEndpoint(FakeImds):
    """The Container Apps identity endpoint (App Service protocol), as MSAL calls it."""

    def get(self, url, params=None, headers=None, **kw):
        assert url.startswith(ENDPOINT), url  # never IMDS
        assert (headers or {}).get("X-IDENTITY-HEADER") == "local-header-value"
        if self.mode == "not_attached":  # App Service style error body
            self.calls.append((url, dict(params or {}), dict(headers or {})))
            return Resp(400, {"statusCode": 400, "message": "Unable to load the proper Managed Identity."})
        return super().get(url, params=params, headers=headers, **kw)


def test_detects_container_apps(aca):
    assert on_container_apps()


def test_not_container_apps_without_both_variables(monkeypatch):
    monkeypatch.setenv("IDENTITY_ENDPOINT", ENDPOINT)
    monkeypatch.delenv("IDENTITY_HEADER", raising=False)
    assert not on_container_apps()


def test_token_comes_from_the_identity_endpoint(aca):
    http = FakeIdentityEndpoint()
    tok = ManagedIdentityToken(MI, identity.GRAPH_RESOURCE, http).token()
    assert identity.token_facts(tok).audience == identity.GRAPH_RESOURCE
    url, params, _ = http.calls[0]
    assert url.startswith(ENDPOINT) and params.get("client_id") == MI


def test_errors_name_container_apps(aca):
    with pytest.raises(IdentityError) as exc:
        ManagedIdentityToken(MI, identity.GRAPH_RESOURCE, FakeIdentityEndpoint("not_attached")).token()
    assert exc.value.code == "identity_not_attached" and "az containerapp identity assign" in str(exc.value)
    with pytest.raises(IdentityError) as exc:
        ManagedIdentityToken(MI, identity.GRAPH_RESOURCE, FakeIdentityEndpoint("down")).token()
    assert exc.value.code == "imds_unreachable" and "Container Apps" in str(exc.value)
    assert "NO_PROXY" not in str(exc.value)


def test_identity_check_on_container_apps(aca, session, settings):
    from dmarc.appsettings import set_value

    settings.secret_key = SecretStr("k" * 40)
    settings.oidc_tenant_id, settings.oidc_client_id = TENANT, "portal-app"
    settings.oidc_auth_mode, settings.oidc_managed_identity_client_id = "federated_identity", PORTAL_MI
    settings.database_auth, settings.database_managed_identity_client_id = "managed_identity", DB_MI
    set_value(session, "graph.auth_mode", "client_secret")
    session.commit()
    http = FakeIdentityEndpoint()
    steps = run_identity_check(session, settings, imds_http=http, http=entra())
    assert [(s.name, s.ok) for s in steps][:2] == [("Platform", True), ("Database identity", True)]
    assert "signet-worker" in steps[0].detail
    assert steps[-1].name == "Federated credential" and steps[-1].ok
    assert not any("metadata/instance" in c[0] for c in http.calls)  # no IMDS probe
    assert {c[1]["resource"] for c in http.calls} >= {identity.POSTGRES_RESOURCE, identity.TOKEN_EXCHANGE_AUDIENCE}
    assert "eyJ" not in " ".join(s.detail for s in steps)  # facts only, never a token


# --- Database sign-in with a managed identity ----------------------------------------------------

class Captured(Exception):
    pass


def _capture(engine, seen):
    """Keep the connect parameters and stop before a real connection is made."""
    @event.listens_for(engine, "do_connect")
    def _connect(dialect, conn_rec, cargs, cparams):
        seen.append(dict(cparams))
        raise Captured


def _connect_once(engine):
    with pytest.raises(Captured):
        engine.connect()


def test_database_password_is_a_fresh_token_per_connection():
    tokens = iter(["token-1", "token-2"])
    s = Settings(database_auth="managed_identity", database_managed_identity_client_id=DB_MI)
    engine = new_engine("postgresql+psycopg://id-signet-db@db.example/dmarc", settings=s,
                        token_provider=lambda: next(tokens), poolclass=__import__("sqlalchemy").pool.NullPool)
    seen = []
    _capture(engine, seen)
    for _ in range(2):
        _connect_once(engine)
    assert [p["password"] for p in seen] == ["token-1", "token-2"]
    assert all(p["user"] == "id-signet-db" for p in seen)


def test_password_mode_adds_no_token():
    engine = new_engine("postgresql+psycopg://dmarc:pw@db.example/dmarc", settings=Settings(),
                        token_provider=lambda: pytest.fail("no token in password mode"))
    seen = []
    _capture(engine, seen)
    _connect_once(engine)
    assert seen[0]["password"] == "pw"


def test_managed_identity_needs_a_client_id():
    with pytest.raises(DatabaseConfigError, match="DATABASE_MANAGED_IDENTITY_CLIENT_ID"):
        new_engine("postgresql+psycopg://x@db.example/dmarc", settings=Settings(database_auth="managed_identity"))


def test_database_token_uses_the_postgres_resource(aca, monkeypatch):
    http = FakeIdentityEndpoint()
    monkeypatch.setattr(identity, "_default_http", lambda: http)
    s = Settings(database_auth="managed_identity", database_managed_identity_client_id=DB_MI)
    engine = new_engine("postgresql+psycopg://id-signet-db@db.example/dmarc", settings=s)
    seen = []
    _capture(engine, seen)
    _connect_once(engine)
    assert identity.token_facts(seen[0]["password"]).audience == identity.POSTGRES_RESOURCE
    assert http.calls[0][1]["client_id"] == DB_MI


# --- Worker health over HTTP ---------------------------------------------------------------------

def _get(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def test_worker_health_endpoint(tmp_path):
    import os
    import time

    from dmarc.worker import serve_health, touch_heartbeat

    s = Settings(worker_heartbeat_path=str(tmp_path / "hb"), worker_stale_minutes=30)
    server = serve_health(s, 0, host="127.0.0.1")
    try:
        port = server.server_address[1]
        assert _get(port)[0] == 503  # no heartbeat yet
        touch_heartbeat(s)
        status, body = _get(port)
        assert status == 200 and "last heartbeat" in body
        old = time.time() - 31 * 60
        os.utime(s.worker_heartbeat_path, (old, old))
        assert _get(port)[0] == 503
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=5)
        assert exc.value.code == 404
    finally:
        server.shutdown()
        server.server_close()


# --- GeoIP in a fresh container ------------------------------------------------------------------

def test_geoip_retried_hourly_while_files_are_missing(engine, session, settings, mailbox_factory,
                                                      tmp_path, geoip_files):
    from datetime import UTC, datetime

    from dmarc.worker import Worker
    from tests.test_worker import Clock

    clock = Clock(datetime(2026, 1, 10, 12, 0, tzinfo=UTC))

    settings.geoip_dir = str(tmp_path / "empty")
    settings.geoip_auto_download = True
    w = Worker(engine, settings, mailbox_factory, now=clock, geoip_downloader=lambda s: {})
    w.run_job("geoip")  # the download "failed": still no files
    clock.t += timedelta(minutes=61)
    assert "geoip" in w.due_jobs()
    settings.geoip_dir = str(geoip_files)  # files present: daily again
    w.run_job("geoip")
    clock.t += timedelta(minutes=61)
    assert "geoip" not in w.due_jobs()


# --- Update instructions -------------------------------------------------------------------------

def test_update_command_per_deployment():
    from dmarc.updates import update_command

    assert update_command(Settings()) == "sudo signet update"
    assert update_command(Settings(deployment="containerapps"), "1.3.0") == "deploy/azure/update.sh 1.3.0"


def test_about_shows_the_container_apps_command(admin, settings):
    settings.deployment = "containerapps"
    about = admin.get("/api/about").json()
    assert about["deployment"] == "containerapps" and about["update_command"].startswith("deploy/azure/update.sh")


def test_migrations_use_the_database_identity():
    """alembic's env.py builds its engine through new_engine, so migrations sign in the same way."""
    from pathlib import Path

    env = (Path(__file__).parents[1] / "dmarc" / "migrations" / "env.py").read_text()
    assert "new_engine(url)" in env and "create_engine" not in env


# --- The identity creates its own database -------------------------------------------------------

def test_create_database_if_missing(engine):
    """Against the test PostgreSQL: creates once, then reports that it exists."""
    import uuid

    from sqlalchemy import text

    from dmarc.db.session import create_database_if_missing

    name = f"signet_create_{uuid.uuid4().hex[:8]}"
    url = engine.url.set(database=name).render_as_string(hide_password=False)
    try:
        assert create_database_if_missing(url, Settings()) is True
        assert create_database_if_missing(url, Settings()) is False
    finally:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))


def test_create_database_uses_the_token_for_the_maintenance_database():
    from dmarc.db.session import create_database_if_missing

    s = Settings(database_auth="managed_identity", database_managed_identity_client_id=DB_MI)
    seen = []

    def provider():
        seen.append("token")
        raise Captured  # stop before connecting

    with pytest.raises(Captured):
        create_database_if_missing("postgresql+psycopg://id-signet-db@db.example/dmarc", s, provider)
    assert seen == ["token"]
