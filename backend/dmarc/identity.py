"""User-assigned managed identities, using MSAL.

Where the token comes from depends on where Signet runs; MSAL picks it itself:
- an Azure VM (Docker Compose): the Instance Metadata Service (IMDS, 169.254.169.254);
- Azure Container Apps: the local identity endpoint in ``IDENTITY_ENDPOINT``/``IDENTITY_HEADER``.

Uses:
- mailbox: an app-only token for Microsoft Graph (resource ``https://graph.microsoft.com``);
- portal sign-in: a token for ``api://AzureADTokenExchange``, presented to Entra ID as the
  client assertion of the portal app registration (federated identity credential);
- database (optional): a token for Azure Database for PostgreSQL, used as the password.

Errors are translated into messages an administrator can act on. Tokens are never logged.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

IMDS_HOST = "169.254.169.254"
IMDS_INSTANCE_URL = f"http://{IMDS_HOST}/metadata/instance?api-version=2021-02-01"
GRAPH_RESOURCE = "https://graph.microsoft.com"
TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
POSTGRES_RESOURCE = "https://ossrdbms-aad.database.windows.net"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class IdentityError(Exception):
    """``code`` is short and stable (for audit/tests); the message explains what to check."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def on_container_apps() -> bool:
    """True inside Azure Container Apps (or App Service): tokens come from IDENTITY_ENDPOINT."""
    import os

    return bool(os.environ.get("IDENTITY_ENDPOINT") and os.environ.get("IDENTITY_HEADER"))


def _attach_hint() -> str:
    if on_container_apps():
        return ("Assign it to this container app: az containerapp identity assign --user-assigned "
                "<resource id> (or in the Bicep template)")
    return "Attach it with: az vm identity assign --identities <resource id>"


def _default_http():
    import requests

    session = requests.Session()
    session.trust_env = False  # never send IMDS traffic through HTTP(S)_PROXY
    return session


def _translate(result: dict[str, Any], client_id: str) -> IdentityError:
    error = str(result.get("error") or "error")
    desc = str(result.get("error_description") or "")
    first = desc.splitlines()[0] if desc else ""
    low = desc.lower()
    # IMDS wording, and the App Service/Container Apps wording ("Unable to load the proper Managed Identity").
    if any(k in low for k in ("identity not found", "no managed identity", "not assigned",
                              "unable to load the proper managed identity")):
        return IdentityError(
            "identity_not_attached",
            f"Managed identity {client_id} is not attached here ({first or error}). {_attach_hint()}")
    source = "The identity endpoint" if on_container_apps() else "IMDS"
    return IdentityError("imds_error", f"{source} refused the token request: {error}: {first}".strip())


def _unreachable(exc: Exception) -> IdentityError:
    if on_container_apps():
        return IdentityError(
            "imds_unreachable",
            f"The Container Apps identity endpoint is not reachable: {type(exc).__name__}. "
            "Is a user-assigned identity assigned to this container app?")
    return IdentityError(
        "imds_unreachable",
        f"The Azure Instance Metadata Service ({IMDS_HOST}) is not reachable: {type(exc).__name__}. "
        "Is this an Azure VM? From a container the traffic must not go through a proxy "
        f"(NO_PROXY must include {IMDS_HOST}) and the container needs a route to the host network.")


class ManagedIdentityToken:
    """Cached tokens for one user-assigned identity and one resource."""

    def __init__(self, client_id: str, resource: str, http_client=None):
        if not client_id:
            raise IdentityError("not_configured", "no managed identity client ID configured")
        self.client_id = client_id
        self.resource = resource
        self._http = http_client
        self._lock = threading.Lock()
        self._client = self._new_client()

    def _new_client(self):
        import msal

        return msal.ManagedIdentityClient(msal.UserAssignedManagedIdentity(client_id=self.client_id),
                                          http_client=self._http or _default_http())

    def token(self, force_refresh: bool = False) -> str:
        """An access token; ``force_refresh`` drops the cache (e.g. after a 401)."""
        import requests

        with self._lock:
            if force_refresh:
                self._client = self._new_client()
            try:
                result = self._client.acquire_token_for_client(resource=self.resource)
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
                raise _unreachable(exc) from None
            except requests.exceptions.RequestException as exc:
                raise IdentityError("imds_error", f"Token request failed: {type(exc).__name__}") from None
        if "access_token" not in result:
            raise _translate(result, self.client_id)
        return result["access_token"]

    def __call__(self) -> str:
        return self.token()


def probe_imds(http_client=None, timeout: float = 2.0) -> dict[str, Any]:
    """Basic facts about the VM, or IdentityError when IMDS cannot be reached."""
    import requests

    http = http_client or _default_http()
    try:
        resp = http.get(IMDS_INSTANCE_URL, headers={"Metadata": "true"}, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        raise _unreachable(exc) from None
    if resp.status_code != 200:
        raise IdentityError("imds_error", f"IMDS answered {resp.status_code}")
    compute = (json.loads(resp.text) or {}).get("compute", {})
    return {"vm_name": compute.get("name"), "location": compute.get("location"),
            "subscription_id": compute.get("subscriptionId")}


@dataclass(frozen=True)
class TokenFacts:
    """Non-secret facts from a token, for diagnostics (never the token itself)."""

    app_id: str | None
    object_id: str | None
    tenant_id: str | None
    audience: str | None
    expires_at: int | None
    roles: tuple[str, ...]


def token_facts(access_token: str) -> TokenFacts:
    """Read the payload without verifying it: for display only, never for decisions."""
    try:
        payload = access_token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return TokenFacts(None, None, None, None, None, ())
    return TokenFacts(data.get("appid") or data.get("azp"), data.get("oid"), data.get("tid"), data.get("aud"),
                      data.get("exp"), tuple(data.get("roles") or ()))


# --------------------------------------------------------------------------------------
# Shared providers (one cache per identity and resource for the whole process)
# --------------------------------------------------------------------------------------

_providers: dict[tuple[str, str], ManagedIdentityToken] = {}
_providers_lock = threading.Lock()


def identity_token(client_id: str, resource: str, http_client=None) -> ManagedIdentityToken:
    key = (client_id, resource)
    with _providers_lock:
        provider = _providers.get(key)
        if provider is None:
            provider = _providers[key] = ManagedIdentityToken(client_id, resource, http_client)
        return provider


def federated_assertion(client_id: str, http_client=None) -> str:
    """A managed identity token for api://AzureADTokenExchange, used as client_assertion."""
    return identity_token(client_id, TOKEN_EXCHANGE_AUDIENCE, http_client).token()
