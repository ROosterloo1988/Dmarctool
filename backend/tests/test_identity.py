"""Managed identities: IMDS via MSAL (mocked), Graph auth modes, 401 handling and the federated
client assertion for the portal sign-in. No real Azure, Entra ID or Graph is contacted."""

import asyncio
import base64
import json
from urllib.parse import parse_qsl

import httpx
import pytest
import requests
from pydantic import SecretStr

from dmarc import identity
from dmarc.appsettings import set_value
from dmarc.graph import GraphAuthError, GraphMailbox, GraphNotConfigured, graph_credentials, msal_token_provider
from dmarc.identity import IdentityError, ManagedIdentityToken, probe_imds, token_facts
from dmarc.secrets_store import set_secret

MI = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PORTAL_MI = "12121212-3434-5656-7878-909090909090"


def fake_jwt(**claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{body}.sig"


class Resp:
    def __init__(self, status, body):
        self.status_code = status
        self.text = json.dumps(body)
        self.headers = {}


class FakeImds:
    """Stands in for the requests session MSAL uses to call IMDS."""

    def __init__(self, mode="ok"):
        self.mode = mode
        self.calls = []
        self.issued = 0

    def get(self, url, params=None, headers=None, **kw):
        self.calls.append((url, dict(params or {}), dict(headers or {})))
        if self.mode == "down":
            raise requests.exceptions.ConnectionError("no route to host")
        if self.mode == "not_attached":
            return Resp(400, {"error": "invalid_request", "error_description": "Identity not found"})
        if "metadata/instance" in url:
            return Resp(200, {"compute": {"name": "vm-dmarc", "location": "westeurope", "subscriptionId": "sub"}})
        self.issued += 1
        token = fake_jwt(appid=params.get("client_id"), oid="mi-object-id", aud=params.get("resource"), exp=9999999999)
        return Resp(200, {"access_token": token, "expires_in": "3599", "expires_on": "9999999999",
                          "resource": params.get("resource"), "token_type": "Bearer"})

    def post(self, *a, **k):
        raise AssertionError("IMDS is only called with GET")

    def close(self):
        pass


@pytest.fixture(autouse=True)
def clear_identity_cache():
    identity._providers.clear()
    yield
    identity._providers.clear()


# --------------------------------------------------------------------------------------
# identity.py
# --------------------------------------------------------------------------------------

def test_managed_identity_token_is_cached_and_force_refresh_fetches_again():
    imds = FakeImds()
    p = ManagedIdentityToken(MI, identity.GRAPH_RESOURCE, imds)
    t1 = p.token()
    assert p.token() == t1 and imds.issued == 1  # cached by MSAL
    url, params, headers = imds.calls[0]
    assert url == "http://169.254.169.254/metadata/identity/oauth2/token"
    assert params["client_id"] == MI and params["resource"] == "https://graph.microsoft.com"
    assert headers.get("Metadata") == "true"
    p.token(force_refresh=True)
    assert imds.issued == 2


@pytest.mark.parametrize("mode,code,text", [
    ("down", "imds_unreachable", "NO_PROXY"),
    ("not_attached", "identity_not_attached", "az vm identity assign"),
])
def test_identity_errors_are_actionable(mode, code, text):
    with pytest.raises(IdentityError) as exc:
        ManagedIdentityToken(MI, identity.GRAPH_RESOURCE, FakeImds(mode)).token()
    assert exc.value.code == code and text in str(exc.value)


def test_default_http_client_ignores_proxy_settings():
    assert identity._default_http().trust_env is False


def test_probe_imds():
    assert probe_imds(FakeImds())["vm_name"] == "vm-dmarc"
    with pytest.raises(IdentityError, match="not reachable"):
        probe_imds(FakeImds("down"))


def test_token_facts_never_needs_the_signature():
    f = token_facts(fake_jwt(appid="app", oid="obj", tid="t", aud="https://graph.microsoft.com", exp=1, roles=["Mail.Send"]))
    assert (f.app_id, f.object_id, f.audience, f.roles) == ("app", "obj", "https://graph.microsoft.com", ("Mail.Send",))
    assert token_facts("garbage").app_id is None


# --------------------------------------------------------------------------------------
# Graph credentials per mode
# --------------------------------------------------------------------------------------

@pytest.fixture
def s(settings):
    settings.secret_key = SecretStr("k" * 40)
    return settings


def test_managed_identity_mode_never_falls_back(session, s):
    s.graph_certificate_path = "/run/secrets/dmarc/graph-cert.pem"  # filled in by older .env.example
    s.graph_client_secret = SecretStr("env-secret")
    set_secret(session, "graph.client_secret", "portal-secret", "admin", s)
    set_value(session, "graph.auth_mode", "managed_identity")
    c = graph_credentials(session, s)
    assert c.credential_source == "none" and c.client_secret is None and c.certificate_path is None
    with pytest.raises(GraphNotConfigured, match="managed identity client ID"):
        msal_token_provider(s, c)
    set_value(session, "graph.managed_identity_client_id", MI)
    c = graph_credentials(session, s)
    assert c.credential_source == "managed-identity" and c.managed_identity_client_id == MI
    assert c.client_secret is None and c.certificate_path is None


def test_certificate_mode_does_not_use_a_secret(session, s):
    s.graph_client_secret = SecretStr("env-secret")
    set_value(session, "graph.auth_mode", "certificate")
    assert graph_credentials(session, s).credential_source == "none"
    s.graph_certificate_path = "/run/secrets/dmarc/graph-cert.pem"
    assert graph_credentials(session, s).credential_source == "environment-certificate"


def test_client_secret_mode_ignores_certificate(session, s):
    s.graph_certificate_path = "/run/secrets/dmarc/graph-cert.pem"
    set_value(session, "graph.auth_mode", "client_secret")
    assert graph_credentials(session, s).credential_source == "none"
    s.graph_client_secret = SecretStr("env-secret")
    assert graph_credentials(session, s).credential_source == "environment-secret"
    set_secret(session, "graph.client_secret", "portal-secret", "admin", s)
    assert graph_credentials(session, s).credential_source == "portal"


def test_empty_mode_keeps_previous_order(session, s):
    s.graph_certificate_path = "/run/secrets/dmarc/graph-cert.pem"
    assert graph_credentials(session, s).credential_source == "environment-certificate"
    set_secret(session, "graph.client_secret", "portal-secret", "admin", s)
    assert graph_credentials(session, s).credential_source == "portal"


def test_fingerprint_changes_with_mode_and_identity(session, s):
    set_value(session, "graph.auth_mode", "managed_identity")
    set_value(session, "graph.managed_identity_client_id", MI)
    a = graph_credentials(session, s).fingerprint
    set_value(session, "graph.managed_identity_client_id", PORTAL_MI)
    b = graph_credentials(session, s).fingerprint
    set_value(session, "graph.auth_mode", "client_secret")
    c = graph_credentials(session, s).fingerprint
    assert len({a, b, c}) == 3


def test_invalid_mode_rejected(session):
    from dmarc.appsettings import SettingError

    with pytest.raises(SettingError):
        set_value(session, "graph.auth_mode", "magic")


def test_managed_identity_provider_maps_errors(s):
    from dmarc.graph import GraphCredentials

    creds = GraphCredentials(None, None, credential_source="managed-identity", auth_mode="managed_identity",
                             managed_identity_client_id=MI)
    assert token_facts(msal_token_provider(s, creds, http_client=FakeImds())()).app_id == MI
    with pytest.raises(GraphAuthError) as exc:
        msal_token_provider(s, creds, http_client=FakeImds("not_attached"))()
    assert exc.value.code == "identity_not_attached"


# --------------------------------------------------------------------------------------
# 401 handling: a new token, not the cached one
# --------------------------------------------------------------------------------------

class CountingProvider:
    def __init__(self):
        self.calls = []

    def token(self, force_refresh=False):
        self.calls.append(force_refresh)
        return f"token-{len(self.calls)}"

    def __call__(self):
        return self.token()


def test_401_forces_a_fresh_token_once(s):
    seen = []

    def handler(request):
        seen.append(request.headers["authorization"])
        if len(seen) == 1:
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken"}})
        return httpx.Response(200, json={"id": "inbox-id"})

    provider = CountingProvider()
    mb = GraphMailbox("dmarc@example.com", provider, s, http=httpx.Client(transport=httpx.MockTransport(handler)))
    assert mb.resolve_folder("Inbox") == "inbox-id"
    assert provider.calls == [False, True] and seen == ["Bearer token-1", "Bearer token-2"]


def test_msal_app_provider_drops_cache_on_force_refresh():
    from dmarc.graph import _MsalAppTokenProvider

    class App:
        def __init__(self):
            self.removed = 0

        def remove_tokens_for_client(self):
            self.removed += 1

        def acquire_token_for_client(self, scopes):
            return {"access_token": f"t{self.removed}"}

    app = App()
    p = _MsalAppTokenProvider(app)
    assert p.token() == "t0" and p.token(force_refresh=True) == "t1" and app.removed == 1


# --------------------------------------------------------------------------------------
# Portal: federated identity credential (client assertion instead of client secret)
# --------------------------------------------------------------------------------------

@pytest.fixture
def portal_settings(settings):
    settings.secret_key = SecretStr("s" * 40)
    settings.oidc_tenant_id = "11111111-2222-3333-4444-555555555555"
    settings.oidc_client_id = "portal-app"
    settings.oidc_auth_mode = "federated_identity"
    settings.oidc_managed_identity_client_id = PORTAL_MI
    settings.oidc_client_secret = None
    return settings


def test_oidc_enabled_and_validation(portal_settings):
    from dmarc.api.auth import oidc_enabled, validate_oidc_settings

    assert oidc_enabled(portal_settings)
    validate_oidc_settings(portal_settings)
    portal_settings.oidc_managed_identity_client_id = None
    assert not oidc_enabled(portal_settings)
    with pytest.raises(RuntimeError, match="MANAGED_IDENTITY_CLIENT_ID"):
        validate_oidc_settings(portal_settings)
    portal_settings.oidc_auth_mode = "certificate"
    with pytest.raises(RuntimeError, match="DMARC_OIDC_AUTH_MODE"):
        validate_oidc_settings(portal_settings)


def test_client_auth_params_use_assertion(portal_settings, monkeypatch):
    from dmarc.api import entra

    monkeypatch.setattr(identity, "_default_http", lambda: FakeImds())
    params = entra.client_auth_params(portal_settings)
    assert set(params) == {"client_id", "client_assertion", "client_assertion_type"}
    assert params["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    facts = token_facts(params["client_assertion"])
    assert facts.audience == "api://AzureADTokenExchange" and facts.app_id == PORTAL_MI


def test_client_assertion_errors(portal_settings, monkeypatch):
    from dmarc.api import entra

    monkeypatch.setattr(identity, "_default_http", lambda: FakeImds("down"))
    with pytest.raises(entra.EntraUnavailable):  # IMDS down: the session grace period applies
        entra.client_auth_params(portal_settings)
    identity._providers.clear()
    monkeypatch.setattr(identity, "_default_http", lambda: FakeImds("not_attached"))
    with pytest.raises(entra.EntraReauthRequired):
        entra.client_auth_params(portal_settings)


def test_secret_mode_still_works(portal_settings):
    from dmarc.api import entra

    portal_settings.oidc_auth_mode = None
    portal_settings.oidc_client_secret = SecretStr("dev-secret")
    assert entra.client_auth_params(portal_settings) == {"client_id": "portal-app", "client_secret": "dev-secret"}


def test_metadata_with_a_foreign_issuer_is_refused(portal_settings, monkeypatch):
    """A metadata document whose issuer does not belong to the tenant URL is not trusted."""
    from authlib.integrations.base_client import MismatchingIssuerError

    from dmarc.api.auth import setup_oauth

    oauth = setup_oauth(portal_settings)
    client = oauth.create_client("entra")
    client.client_kwargs["transport"] = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"issuer": "https://login.example/v2.0", "token_endpoint": "https://login.example/token"}))
    with pytest.raises(MismatchingIssuerError):
        asyncio.run(client.load_server_metadata())


def test_code_exchange_sends_assertion_and_no_secret(portal_settings, monkeypatch):
    """The real Authlib client, with Entra's endpoints mocked: PKCE verifier and assertion are sent."""
    from dmarc.api.auth import setup_oauth

    monkeypatch.setattr(identity, "_default_http", lambda: FakeImds())
    requests_seen = []

    def entra_handler(request):
        requests_seen.append(request)
        if request.url.path.endswith("openid-configuration"):
            # The issuer the metadata URL is built from, as Entra sends it (Authlib >= 1.10 checks this).
            issuer = str(request.url).removesuffix("/.well-known/openid-configuration")
            return httpx.Response(200, json={"issuer": issuer, "jwks_uri": "https://login.example/keys",
                                             "token_endpoint": "https://login.example/token",
                                             "authorization_endpoint": "https://login.example/authorize"})
        return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer", "expires_in": 3600})

    oauth = setup_oauth(portal_settings)
    client = oauth.create_client("entra")
    client.client_kwargs["transport"] = httpx.MockTransport(entra_handler)
    asyncio.run(client.fetch_access_token(redirect_uri="https://dmarc.example.com/auth/callback",
                                          code="auth-code", code_verifier="verifier-123"))
    [post] = [r for r in requests_seen if r.method == "POST"]
    body = dict(parse_qsl(post.content.decode()))
    assert body["grant_type"] == "authorization_code" and body["code"] == "auth-code"
    assert body["code_verifier"] == "verifier-123"  # PKCE unchanged
    assert body["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert token_facts(body["client_assertion"]).audience == "api://AzureADTokenExchange"
    assert "client_secret" not in body and "authorization" not in {k.lower() for k in post.headers}


def test_worker_fetch_and_notification_with_managed_identity(session, sessions, s, monkeypatch, fake_graph):
    """The production mailbox factory with a managed identity: fetch, move and send, without secret or certificate."""
    from dmarc import worker
    from dmarc.alerts import send_test
    from dmarc.fetcher import run_fetch
    from dmarc.graph import GraphMailbox as RealMailbox
    from tests.conftest import fixture_bytes

    imds = FakeImds()
    monkeypatch.setattr(identity, "_default_http", lambda: imds)
    monkeypatch.setattr(worker, "GraphMailbox",
                        lambda address, token, settings: RealMailbox(address, token, settings,
                                                                     http=httpx.Client(transport=fake_graph.transport())))
    s.graph_certificate_path = "/run/secrets/dmarc/graph-cert.pem"  # present, but must not be used
    set_value(session, "graph.auth_mode", "managed_identity")
    set_value(session, "graph.managed_identity_client_id", MI)
    set_value(session, "mailbox.address", "dmarc@example.com")
    set_value(session, "notify.recipients", "it@example.com")
    session.commit()
    fake_graph.add_message(fixture_bytes("rua", "google.eml"), "google")

    factory = worker.default_mailbox_factory(s, sessions)
    stats = run_fetch(sessions, factory, s)
    assert stats.processed == 1 and stats.moved == 1 and fake_graph.in_folder("Verwerkt")
    assert send_test(session, factory, s) == ["it@example.com"] and fake_graph.sent
    sent_tokens = {r.headers["authorization"] for r in fake_graph.requests}
    assert all(token_facts(t.split()[1]).app_id == MI for t in sent_tokens)
    assert {c[1]["client_id"] for c in imds.calls} == {MI}
