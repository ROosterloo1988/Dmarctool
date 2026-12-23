"""EntraTokenClient against a mocked Entra ID (metadata, JWKS, token endpoint) with real signed tokens."""

import time

import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from pydantic import SecretStr

from dmarc.api.entra import (
    SCOPES,
    EntraAccessRevoked,
    EntraReauthRequired,
    EntraTokenClient,
    EntraUnavailable,
)

TENANT = "11111111-2222-3333-4444-555555555555"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
CLIENT = "client-1"
NOW = 1_800_000_000


def key(kid):
    k = RSAKey.generate_key(2048, parameters={"kid": kid, "use": "sig", "alg": "RS256"})
    return k


class FakeEntra:
    def __init__(self):
        self.signing = key("k1")
        self.published = [self.signing]
        self.token_response = None  # (status, json) or an exception
        self.requests = []

    def id_token(self, **overrides):
        claims = {"iss": ISSUER, "aud": CLIENT, "sub": "s", "tid": TENANT, "oid": "oid-1",
                  "iat": NOW - 10, "exp": NOW + 3600, "roles": ["DMARC.Viewer"]} | overrides
        return jwt.encode({"alg": "RS256", "kid": self.signing.kid}, claims, self.signing)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "jwks_uri": "https://login.example/keys",
                                             "token_endpoint": "https://login.example/token",
                                             "id_token_signing_alg_values_supported": ["RS256"]})
        if url == "https://login.example/keys":
            return httpx.Response(200, json={"keys": [k.as_dict(private=False) for k in self.published]})
        if url == "https://login.example/token":
            if isinstance(self.token_response, Exception):
                raise self.token_response
            status, body = self.token_response or (200, {"id_token": self.id_token(), "refresh_token": "rt-new"})
            return httpx.Response(status, json=body)
        return httpx.Response(404)


@pytest.fixture
def fake():
    return FakeEntra()


@pytest.fixture
def client(fake, settings):
    settings.oidc_tenant_id = TENANT
    settings.oidc_client_id = CLIENT
    settings.oidc_client_secret = SecretStr("portal-secret")
    return EntraTokenClient(settings, http=httpx.Client(transport=httpx.MockTransport(fake.handle)), clock=lambda: NOW)


def test_refresh_returns_validated_claims(client, fake):
    r = client.refresh("rt-old")
    assert r.claims["roles"] == ["DMARC.Viewer"] and r.refresh_token == "rt-new"
    from urllib.parse import parse_qsl

    [post] = [x for x in fake.requests if x.method == "POST"]
    body = dict(parse_qsl(post.content.decode()))
    assert body["grant_type"] == "refresh_token" and body["refresh_token"] == "rt-old"
    assert body["client_id"] == CLIENT and body["scope"] == SCOPES and body["client_secret"] == "portal-secret"


@pytest.mark.parametrize("overrides", [
    {"aud": "another-app"},
    {"iss": "https://login.microsoftonline.com/other/v2.0"},
    {"exp": NOW - 3600},
])
def test_invalid_id_token_is_rejected(client, fake, overrides):
    fake.token_response = (200, {"id_token": fake.id_token(**overrides)})
    with pytest.raises(EntraReauthRequired) as exc:
        client.refresh("rt")
    assert exc.value.code == "invalid_token"


def test_token_signed_with_unknown_key_is_rejected(client, fake):
    attacker = key("k1")  # same kid, different key
    claims = {"iss": ISSUER, "aud": CLIENT, "sub": "s", "tid": TENANT, "iat": NOW, "exp": NOW + 60}
    fake.token_response = (200, {"id_token": jwt.encode({"alg": "RS256", "kid": "k1"}, claims, attacker)})
    with pytest.raises(EntraReauthRequired):
        client.refresh("rt")


def test_other_tenant_in_token_revokes(client, fake):
    fake.token_response = (200, {"id_token": fake.id_token(tid="99999999-8888-7777-6666-555555555555")})
    with pytest.raises(EntraAccessRevoked):
        client.refresh("rt")


def test_key_rotation_refetches_keys(client, fake):
    client.refresh("rt")  # caches k1
    fake.signing = key("k2")
    fake.published = [fake.signing]
    fake.token_response = (200, {"id_token": fake.id_token()})
    assert client.refresh("rt").claims["oid"] == "oid-1"


@pytest.mark.parametrize("status,body,exc_type,code", [
    (400, {"error": "invalid_grant", "error_codes": [50105], "error_description": "AADSTS50105: not assigned"},
     EntraAccessRevoked, "AADSTS50105"),
    (400, {"error": "invalid_grant", "error_codes": [50057]}, EntraAccessRevoked, "AADSTS50057"),
    (400, {"error": "invalid_grant", "error_codes": [700082], "error_description": "expired"},
     EntraReauthRequired, "AADSTS700082"),
    (400, {"error": "interaction_required", "error_codes": [50076]}, EntraReauthRequired, "AADSTS50076"),
    (400, {"error": "temporarily_unavailable"}, EntraUnavailable, "unavailable"),
    (503, {"error": "server_error"}, EntraUnavailable, "unreachable"),
    (200, {"access_token": "x"}, EntraReauthRequired, "no_id_token"),
])
def test_error_mapping(client, fake, status, body, exc_type, code):
    fake.token_response = (status, body)
    with pytest.raises(exc_type) as exc:
        client.refresh("rt")
    assert exc.value.code == code


def test_network_error_is_unavailable(client, fake):
    client.metadata()
    fake.token_response = httpx.ConnectError("no route")
    with pytest.raises(EntraUnavailable):
        client.refresh("rt")


def test_metadata_unreachable_is_unavailable(settings):
    settings.oidc_tenant_id, settings.oidc_client_id = TENANT, CLIENT
    settings.oidc_client_secret = SecretStr("x")

    def down(request):
        raise httpx.ConnectError("down")

    c = EntraTokenClient(settings, http=httpx.Client(transport=httpx.MockTransport(down)), clock=time.time)
    with pytest.raises(EntraUnavailable):
        c.refresh("rt")


def test_refresh_with_federated_credential_sends_assertion(client, fake, settings, monkeypatch):
    from urllib.parse import parse_qsl

    from dmarc.api import entra

    settings.oidc_auth_mode = "federated_identity"
    settings.oidc_managed_identity_client_id = "12121212-3434-5656-7878-909090909090"
    settings.oidc_client_secret = None
    monkeypatch.setattr(entra, "client_assertion", lambda s: "mi-assertion")
    client.refresh("rt")
    [post] = [x for x in fake.requests if x.method == "POST"]
    body = dict(parse_qsl(post.content.decode()))
    assert body["client_assertion"] == "mi-assertion" and "client_secret" not in body
    assert body["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
