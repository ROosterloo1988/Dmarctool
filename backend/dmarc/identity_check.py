"""`dmarc identity-check`: test the managed-identity connections step by step.

Works on an Azure VM (IMDS) and in Azure Container Apps (identity endpoint).

Never prints a token: only non-secret facts (app ID, object ID, audience, expiry).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from dmarc.config import Settings
from dmarc.identity import (
    ASSERTION_TYPE,
    GRAPH_RESOURCE,
    POSTGRES_RESOURCE,
    TOKEN_EXCHANGE_AUDIENCE,
    IdentityError,
    ManagedIdentityToken,
    on_container_apps,
    probe_imds,
    token_facts,
)

FIC_HINTS = {
    70021: "no matching federated identity credential: check issuer (…/{tenant}/v2.0), subject (the Object/"
           "principal ID of the managed identity, not its client ID) and audience (api://AzureADTokenExchange)",
    700213: "no matching federated identity record for this subject",
    700211: "the issuer of the assertion does not match the federated credential",
    700016: "the portal app (client ID) does not exist in this tenant",
    7000215: "invalid client credential",
}


@dataclass
class Step:
    name: str
    ok: bool | None  # None = informational / skipped
    detail: str


def _exp(ts: int | None) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%H:%M UTC") if ts else "?"


def run_identity_check(session, settings: Settings, other_mailbox: str | None = None, imds_http=None,
                       http: httpx.Client | None = None, graph_http: httpx.Client | None = None) -> list[Step]:
    from dmarc.api.entra import oidc_auth_mode, oidc_tenant
    from dmarc.appsettings import mailbox_config
    from dmarc.graph import GraphError, GraphMailbox, graph_credentials, msal_token_provider

    steps: list[Step] = []
    http = http or httpx.Client(timeout=15)

    # 1. Where the tokens come from
    if on_container_apps():
        import os

        app = os.environ.get("CONTAINER_APP_NAME") or "?"
        steps.append(Step("Platform", True, f"Azure Container Apps (app {app}): tokens from the identity endpoint"))
    else:
        try:
            vm = probe_imds(imds_http)
            steps.append(Step("IMDS", True, f"reachable (VM {vm.get('vm_name')}, {vm.get('location')})"))
        except IdentityError as exc:
            steps.append(Step("IMDS", False, str(exc)))
            return steps

    # 1b. Database
    if settings.database_auth != "managed_identity":
        steps.append(Step("Database identity", None, "not used (DMARC_DATABASE_AUTH=password)"))
    else:
        try:
            facts = token_facts(ManagedIdentityToken(settings.database_managed_identity_client_id,
                                                     POSTGRES_RESOURCE, imds_http).token())
            steps.append(Step("Database identity", True,
                              f"client ID {settings.database_managed_identity_client_id}, object ID "
                              f"{facts.object_id}; signed in to PostgreSQL with it (this check reads the database)"))
        except IdentityError as exc:
            steps.append(Step("Database identity", False, str(exc)))

    # 2. Mailbox (Graph, app-only)
    creds = graph_credentials(session, settings)
    if creds.auth_mode != "managed_identity":
        steps.append(Step("Mailbox identity", None,
                          f"not used (authentication method: {creds.auth_mode or 'automatic'}, {creds.credential_source})"))
    elif not creds.managed_identity_client_id:
        steps.append(Step("Mailbox identity", False, "graph.managed_identity_client_id is not set"))
    else:
        try:
            provider = msal_token_provider(settings, creds, http_client=imds_http)
            facts = token_facts(provider())
            steps.append(Step("Mailbox identity token", True,
                              f"client ID {creds.managed_identity_client_id}, object ID {facts.object_id}, "
                              f"audience {facts.audience}, valid until {_exp(facts.expires_at)}"))
            cfg = mailbox_config(session, settings)
            if not cfg.address:
                steps.append(Step("Mailbox access", False, "mailbox.address is not set"))
            else:
                mb = GraphMailbox(cfg.address, provider, settings, http=graph_http) if graph_http \
                    else GraphMailbox(cfg.address, provider, settings)
                try:
                    folder = mb.resolve_folder(cfg.source_folder)
                    n = len(list(mb.list_messages(folder, 10)))
                    steps.append(Step("Mailbox access", True, f"'{cfg.source_folder}' in {cfg.address}: "
                                                              f"{n if n < 10 else '10+'} message(s) waiting"))
                except GraphError as exc:
                    steps.append(Step("Mailbox access", False, str(exc)))
                if other_mailbox:
                    other = GraphMailbox(other_mailbox, provider, settings, http=graph_http) if graph_http \
                        else GraphMailbox(other_mailbox, provider, settings)
                    try:
                        other.resolve_folder("Inbox")
                        steps.append(Step("Restriction", False, f"the identity can ALSO read {other_mailbox}: "
                                          "access is not limited to the DMARC mailbox (tenant-wide Mail.* rights?)"))
                    except GraphError as exc:
                        if exc.status in (403, 404):
                            steps.append(Step("Restriction", True, f"no access to {other_mailbox}"))
                        else:
                            steps.append(Step("Restriction", False, f"could not verify: {exc}"))
        except GraphError as exc:
            steps.append(Step("Mailbox identity token", False, str(exc)))

    # 3. Portal sign-in (federated identity credential)
    if oidc_auth_mode(settings) != "federated_identity":
        steps.append(Step("Portal identity", None, f"not used (DMARC_OIDC_AUTH_MODE={oidc_auth_mode(settings)})"))
        return steps
    client_id, tenant = settings.oidc_client_id, oidc_tenant(settings)
    try:
        assertion = ManagedIdentityToken(settings.oidc_managed_identity_client_id, TOKEN_EXCHANGE_AUDIENCE,
                                         imds_http).token()
    except IdentityError as exc:
        steps.append(Step("Portal identity token", False, str(exc)))
        return steps
    facts = token_facts(assertion)
    steps.append(Step("Portal identity token", True,
                      f"client ID {settings.oidc_managed_identity_client_id}, object ID {facts.object_id} "
                      f"(= subject of the federated credential), audience {facts.audience}"))
    base = settings.graph_authority_host.rstrip("/")
    try:
        md = http.get(f"{base}/{tenant}/v2.0/.well-known/openid-configuration").json()
        steps.append(Step("Sign-in metadata", True, f"issuer {md.get('issuer')}"))
        resp = http.post(md["token_endpoint"], data={
            "grant_type": "client_credentials", "client_id": client_id, "scope": f"{GRAPH_RESOURCE}/.default",
            "client_assertion": assertion, "client_assertion_type": ASSERTION_TYPE})
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        steps.append(Step("Federated credential", False, f"Entra ID not reachable: {type(exc).__name__}"))
        return steps
    body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
    if resp.status_code == 200 and "access_token" in body:
        steps.append(Step("Federated credential", True,
                          f"the portal app {client_id} accepts the managed identity as credential"))
    else:
        codes = [int(c) for c in body.get("error_codes") or [] if str(c).isdigit()]
        hint = next((FIC_HINTS[c] for c in codes if c in FIC_HINTS), "")
        first = (body.get("error_description") or "").splitlines()[:1]
        steps.append(Step("Federated credential", False,
                          f"{body.get('error', resp.status_code)}: {first[0] if first else ''} {hint}".strip()))
    return steps
