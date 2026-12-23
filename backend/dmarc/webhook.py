"""Webhook: a second channel for urgent notifications, next to e-mail.

If mail through Microsoft Graph breaks, the notification that it broke would not arrive by mail.
The webhook sends immediate notifications (DNS errors and Signet's own problems) to Microsoft
Teams (Workflows), Slack or any service that accepts JSON.

The URL contains a token, so it is stored encrypted (``notify.webhook_url``) and never logged or
shown; errors only mention the HTTP status.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

import httpx

from dmarc.branding import PRODUCT_NAME, TAGLINE

log = logging.getLogger(__name__)
TIMEOUT_SECONDS = 10.0
MAX_EVENTS = 20  # per message; the rest is summarised as a count
SEVERITY_LABEL = {"critical": "Action required", "warning": "Warning", "info": "Info"}


class WebhookError(Exception):
    """Sending failed. The message never contains the URL."""


def validate_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("the webhook URL must start with https://")
    if parts.username or parts.password:
        raise ValueError("the webhook URL must not contain a user name or password")
    if len(url) > 2048:
        raise ValueError("the webhook URL is too long")
    return url


def host_of(url: str | None) -> str | None:
    """The host only, for display (the path holds the token)."""
    try:
        return urlsplit(url).hostname if url else None
    except ValueError:
        return None


def _items(events: Sequence[Any]) -> list[dict[str, Any]]:
    return [{"domain": e.domain if e.domain != "*" else None, "kind": e.kind, "severity": e.severity,
             "title": e.title, "text": e.text, "link": e.link,
             "created_at": e.created_at.isoformat() if e.created_at else None} for e in events]


def _heading(events: Sequence[Any]) -> str:
    return events[0].title if len(events) == 1 else f"{len(events)} {PRODUCT_NAME} notifications need attention"


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def payload(fmt: str, events: Sequence[Any], base: str) -> dict[str, Any]:
    """The request body for ``fmt`` (teams, slack or json)."""
    shown, more = list(events[:MAX_EVENTS]), max(0, len(events) - MAX_EVENTS)
    if fmt == "json":
        return {"source": PRODUCT_NAME, "portal": base, "events": _items(events)}
    if fmt == "slack":
        lines = [f"*{_slack_escape(PRODUCT_NAME)}: {_slack_escape(_heading(events))}*"]
        for e in shown:
            line = f"• _{SEVERITY_LABEL.get(e.severity, e.severity)}_ {_slack_escape(e.title)}"
            if e.link:
                line += f" (<{e.link}|open>)"
            lines.append(line)
        if more:
            lines.append(f"…and {more} more")
        return {"text": "\n".join(lines)}
    if fmt == "teams":
        # Adaptive Card, as accepted by a Teams "Workflows" webhook (Power Automate).
        body: list[dict[str, Any]] = [
            {"type": "TextBlock", "text": f"{PRODUCT_NAME} · {TAGLINE}", "isSubtle": True, "size": "Small"},
            {"type": "TextBlock", "text": _heading(events), "weight": "Bolder", "size": "Medium", "wrap": True},
        ]
        for e in shown:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**{SEVERITY_LABEL.get(e.severity, e.severity)}** · {e.title}",
                         "color": "Attention" if e.severity == "critical" else "Default"})
            if e.text:
                body.append({"type": "TextBlock", "text": e.text[:1000], "wrap": True, "isSubtle": True})
        if more:
            body.append({"type": "TextBlock", "text": f"…and {more} more", "isSubtle": True})
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                "version": "1.4", "body": body,
                "actions": [{"type": "Action.OpenUrl", "title": f"Open {PRODUCT_NAME}", "url": base}] if base else []}
        return {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
    raise ValueError(f"unknown webhook format: {fmt}")


def _default_client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False)


def post(url: str, body: dict[str, Any], client: httpx.Client | None = None) -> None:
    own = client is None
    c = client or _default_client()
    try:
        r = c.post(url, json=body, headers={"User-Agent": f"{PRODUCT_NAME} webhook"})
    except httpx.HTTPError as exc:
        raise WebhookError(f"could not reach {host_of(url)}: {type(exc).__name__}") from None
    finally:
        if own:
            c.close()
    if r.status_code >= 300:
        raise WebhookError(f"{host_of(url)} answered HTTP {r.status_code}")


def send(fmt: str, url: str, events: Sequence[Any], base: str, client: httpx.Client | None = None) -> None:
    post(url, payload(fmt, events, base), client)
