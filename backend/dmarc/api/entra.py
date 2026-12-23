"""Server-side calls to Microsoft Entra ID for the portal app registration.

Used to revalidate a signed-in user's app role without a browser redirect: the refresh token
obtained at sign-in (scope ``offline_access``) is redeemed for a new ID token, whose ``roles``
claim reflects the *current* app role assignment (including group membership).

All client authentication towards the token endpoint goes through :meth:`EntraTokenClient.client_auth`,
so the credential type (client secret now, federated credential later) is decided in one place.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from dmarc.config import Settings

log = logging.getLogger(__name__)

SCOPES = "openid profile email offline_access"
GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
METADATA_TTL = 24 * 3600

# AADSTS codes that mean "this user may no longer use the app" (not just "sign in again").
ACCESS_REVOKED_CODES = {
    50105,  # user is not assigned to a role for the application (Assignment required = Yes)
    50057,  # user account is disabled
    50034,  # user account does not exist in the tenant
    53003,  # blocked by Conditional Access
}


class EntraError(Exception):
    """Base class. ``code`` is a short reason for the audit log (never contains tokens)."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class EntraUnavailable(EntraError):
    """Entra ID could not be reached or had a temporary problem; try again later."""


class EntraReauthRequired(EntraError):
    """The refresh token cannot be used silently (expired, revoked, MFA/interaction required)."""


class EntraAccessRevoked(EntraError):
    """The user is no longer allowed to use the app (not assigned, disabled, deleted, blocked)."""


@dataclass
class RefreshResult:
    claims: dict[str, Any]
    refresh_token: str | None  # Entra usually returns a new one (rotation)


OIDC_AUTH_MODES = ("client_secret", "federated_identity")


def oidc_auth_mode(settings: Settings) -> str:
    return (settings.oidc_auth_mode or "client_secret").strip().lower()


def client_assertion(settings: Settings) -> str:
    """Managed identity token presented as client assertion (federated identity credential)."""
    from dmarc.identity import IdentityError, federated_assertion

    try:
        return federated_assertion(settings.oidc_managed_identity_client_id)
    except IdentityError as exc:
        if exc.code == "imds_unreachable":
            raise EntraUnavailable(str(exc), "imds_unreachable") from None
        raise EntraReauthRequired(str(exc), exc.code) from None


def client_auth_params(settings: Settings) -> dict[str, str]:
    """Client authentication for the portal app at the token endpoint: the single place where
    secret or federated credential is chosen (used for the code exchange and for refreshes)."""
    from dmarc.identity import ASSERTION_TYPE

    if oidc_auth_mode(settings) == "federated_identity":
        return {"client_id": settings.oidc_client_id, "client_assertion": client_assertion(settings),
                "client_assertion_type": ASSERTION_TYPE}
    if not settings.oidc_client_secret:
        raise EntraReauthRequired("no client credential configured for the portal app", "config")
    return {"client_id": settings.oidc_client_id, "client_secret": settings.oidc_client_secret.get_secret_value()}


def oidc_tenant(settings: Settings) -> str | None:
    """Tenant for sign-in. Deliberately environment-only: a portal admin must not be able to
    point SSO at another tenant."""
    return settings.oidc_tenant_id or settings.graph_tenant_id


class EntraTokenClient:
    def __init__(self, settings: Settings, http: httpx.Client | None = None, clock=time.time):
        self.settings = settings
        self.tenant = oidc_tenant(settings)
        self.client_id = settings.oidc_client_id
        self._http = http or httpx.Client(timeout=15)
        self._clock = clock
        self._metadata: dict[str, Any] | None = None
        self._metadata_at = 0.0
        self._jwks: dict[str, Any] | None = None

    # -- client authentication (single place; phase 2 adds a federated credential) ---------

    def client_auth(self) -> dict[str, str]:
        return client_auth_params(self.settings)

    # -- metadata / keys --------------------------------------------------------------------

    @property
    def metadata_url(self) -> str:
        return f"{self.settings.graph_authority_host.rstrip('/')}/{self.tenant}/v2.0/.well-known/openid-configuration"

    def metadata(self) -> dict[str, Any]:
        if self._metadata is None or self._clock() - self._metadata_at > METADATA_TTL:
            self._metadata = self._get_json(self.metadata_url)
            self._metadata_at = self._clock()
            self._jwks = None
        return self._metadata

    def jwks(self, force: bool = False) -> dict[str, Any]:
        if self._jwks is None or force:
            self._jwks = self._get_json(self.metadata()["jwks_uri"])
        return self._jwks

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            resp = self._http.get(url)
        except httpx.HTTPError as exc:
            raise EntraUnavailable(f"cannot reach Entra ID: {exc}", "unreachable") from exc
        if resp.status_code >= 400:
            raise EntraUnavailable(f"Entra ID returned {resp.status_code} for {url}", "unreachable")
        return resp.json()

    # -- refresh ----------------------------------------------------------------------------

    def refresh(self, refresh_token: str) -> RefreshResult:
        md = self.metadata()
        data = {"grant_type": "refresh_token", "refresh_token": refresh_token, "scope": SCOPES, **self.client_auth()}
        try:
            resp = self._http.post(md["token_endpoint"], data=data)
        except httpx.HTTPError as exc:
            raise EntraUnavailable(f"cannot reach Entra ID: {exc}", "unreachable") from exc
        if resp.status_code >= 500:
            raise EntraUnavailable(f"Entra ID token endpoint returned {resp.status_code}", "unreachable")
        try:
            body = resp.json()
        except ValueError:
            raise EntraUnavailable("unexpected response from Entra ID", "unreachable") from None
        if resp.status_code >= 400 or "error" in body:
            raise _map_error(body)
        if "id_token" not in body:
            raise EntraReauthRequired("Entra ID returned no ID token", "no_id_token")
        claims = self.validate_id_token(body["id_token"], body.get("access_token"))
        return RefreshResult(claims, body.get("refresh_token"))

    # -- ID token validation ------------------------------------------------------------------

    def validate_id_token(self, id_token: str, access_token: str | None = None) -> dict[str, Any]:
        """Signature (tenant keys), issuer, audience, expiry and tenant. No nonce: refresh responses carry none."""
        from authlib.oidc.core import CodeIDToken
        from joserfc import jwt
        from joserfc.errors import InvalidKeyIdError, MissingKeyError
        from joserfc.jwk import KeySet
        from joserfc.jws import JWSRegistry

        md = self.metadata()
        algs = md.get("id_token_signing_alg_values_supported") or ["RS256"]
        registry = JWSRegistry(algorithms=algs, strict_check_header=False)
        try:
            try:
                token = jwt.decode(id_token, key=KeySet.import_key_set(self.jwks()), registry=registry)
            except (InvalidKeyIdError, MissingKeyError):  # keys rotated: fetch them once more
                token = jwt.decode(id_token, key=KeySet.import_key_set(self.jwks(force=True)), registry=registry)
            params: dict[str, Any] = {"client_id": self.client_id}
            if access_token:
                params["access_token"] = access_token
            claims = CodeIDToken(token.claims, token.header, {"iss": {"values": [md["issuer"]]}}, params)
            claims.validate(now=int(self._clock()), leeway=120)
        except Exception as exc:  # invalid signature, wrong audience/issuer, expired, malformed
            raise EntraReauthRequired(f"ID token rejected: {type(exc).__name__}", "invalid_token") from exc
        result = dict(claims)
        if result.get("tid") != self.tenant:
            raise EntraAccessRevoked("ID token from another tenant", "other_tenant")
        return result


def _map_error(body: dict[str, Any]) -> EntraError:
    error = str(body.get("error") or "error")
    codes = {int(c) for c in body.get("error_codes") or [] if str(c).isdigit()}
    first = (body.get("error_description") or "").splitlines()[:1]
    message = f"{error}: {first[0] if first else ''}".strip()
    if error == "temporarily_unavailable":
        return EntraUnavailable(message, "unavailable")
    hit = codes & ACCESS_REVOKED_CODES
    if hit:
        return EntraAccessRevoked(message, f"AADSTS{min(hit)}")
    tag = f"AADSTS{min(codes)}" if codes else error
    return EntraReauthRequired(message, tag[:64])
