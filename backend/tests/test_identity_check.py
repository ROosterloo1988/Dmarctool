import httpx
import pytest
from pydantic import SecretStr

from dmarc import identity
from dmarc.appsettings import set_value
from dmarc.identity_check import run_identity_check
from tests.fake_graph import FakeGraph
from tests.test_identity import MI, PORTAL_MI, FakeImds

TENANT = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def clear():
    identity._providers.clear()


def entra(status=200, body=None, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                                             "token_endpoint": "https://login.example/token"})
        return httpx.Response(status, json=body or {"access_token": "x", "token_type": "Bearer"})
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture
def configured(session, settings):
    settings.secret_key = SecretStr("k" * 40)
    settings.oidc_tenant_id, settings.oidc_client_id = TENANT, "portal-app"
    settings.oidc_auth_mode, settings.oidc_managed_identity_client_id = "federated_identity", PORTAL_MI
    set_value(session, "graph.auth_mode", "managed_identity")
    set_value(session, "graph.managed_identity_client_id", MI)
    set_value(session, "mailbox.address", "dmarc@example.com")
    session.commit()
    return settings


def names(steps):
    return [(s.name, s.ok) for s in steps]


def test_all_good(session, configured):
    fake = FakeGraph()
    graph = httpx.Client(transport=fake.transport())
    seen = []
    steps = run_identity_check(session, configured, other_mailbox="ceo@example.com", imds_http=FakeImds(),
                               http=entra(seen=seen), graph_http=graph)
    assert names(steps) == [("IMDS", True), ("Database identity", None), ("Mailbox identity token", True), ("Mailbox access", True),
                            ("Restriction", True), ("Portal identity token", True), ("Sign-in metadata", True),
                            ("Federated credential", True)]
    text = " ".join(s.detail for s in steps)
    assert "mi-object-id" in text and "eyJ" not in text  # facts, never the token
    [post] = [r for r in seen if r.method == "POST"]
    assert b"client_assertion_type" in post.content and b"client_secret" not in post.content


def test_imds_unreachable_stops(session, configured):
    steps = run_identity_check(session, configured, imds_http=FakeImds("down"))
    assert names(steps) == [("IMDS", False)] and "NO_PROXY" in steps[0].detail


def test_wrong_federated_credential_gives_hint(session, configured):
    body = {"error": "invalid_client", "error_codes": [70021], "error_description": "AADSTS70021: No matching federated identity record found."}
    steps = run_identity_check(session, configured, imds_http=FakeImds(), http=entra(400, body),
                               graph_http=httpx.Client(transport=FakeGraph().transport()))
    fic = steps[-1]
    assert fic.ok is False and "Object/principal ID" in fic.detail


def test_mailbox_without_exchange_rights(session, configured):
    fake = FakeGraph(deny=True)
    steps = run_identity_check(session, configured, imds_http=FakeImds(), http=entra(),
                               graph_http=httpx.Client(transport=fake.transport()))
    access = next(s for s in steps if s.name == "Mailbox access")
    assert access.ok is False and "New-ServicePrincipal" in access.detail


def test_secret_modes_are_reported_as_not_used(session, settings):
    steps = run_identity_check(session, settings, imds_http=FakeImds(), http=entra())
    assert [s.ok for s in steps] == [True, None, None, None]
