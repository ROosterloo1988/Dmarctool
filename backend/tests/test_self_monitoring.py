"""Signet watching itself: failing jobs, missing reports, the webhook channel, worker heartbeat
and /healthz?deep=1. No real webhook is ever called: every request goes to a MockTransport."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from dmarc import webhook
from dmarc.alerts import run_alerts, send_webhook_test
from dmarc.appsettings import SettingError, set_value
from dmarc.db import models as m
from dmarc.secrets_store import set_secret

NOW = datetime(2026, 12, 23, 5, 0, tzinfo=UTC)  # before the digest hour
HOOK = "https://hooks.example.net/workflows/abc?sig=SECRET-TOKEN"


class Hook:
    """A fake webhook endpoint that records requests."""

    def __init__(self, status=202):
        self.status, self.requests = status, []

    def client(self):
        def handle(request):
            self.requests.append(request)
            return httpx.Response(self.status)
        return httpx.Client(transport=httpx.MockTransport(handle))

    @property
    def bodies(self):
        return [json.loads(r.content) for r in self.requests]


def events(session, **kw):
    q = select(m.AlertEvent).order_by(m.AlertEvent.id)
    for k, v in kw.items():
        q = q.where(getattr(m.AlertEvent, k) == v)
    return session.scalars(q).all()


def add_runs(session, job, statuses, start=NOW - timedelta(hours=3)):
    for i, st in enumerate(statuses):  # oldest first
        t = start + timedelta(minutes=15 * i)
        session.add(m.JobRun(job=job, status=st, started_at=t, finished_at=t + timedelta(seconds=5),
                             error="GraphError: 401 InvalidAuthenticationToken" if st == "error" else None))
    session.commit()


@pytest.fixture
def notify(session):
    set_value(session, "mailbox.address", "dmarc@example.com")
    set_value(session, "notify.recipients", "it@example.com")
    session.commit()


def with_webhook(session, settings, fmt="teams"):
    from pydantic import SecretStr

    settings.secret_key = SecretStr("k" * 40)
    set_value(session, "notify.webhook_format", fmt)
    set_secret(session, "notify.webhook_url", HOOK, "test", settings)
    session.commit()


# --- failing jobs ----------------------------------------------------------------------

def test_job_failing_three_times_is_reported_immediately_once(session, settings, notify, mailbox_factory, fake_graph):
    add_runs(session, "fetch", ["ok", "error", "error"])
    run_alerts(session, mailbox_factory, settings, NOW)
    assert not events(session, kind="system")  # two failures: not yet

    add_runs(session, "fetch", ["error"], start=NOW - timedelta(minutes=5))
    r = run_alerts(session, mailbox_factory, settings, NOW)
    [ev] = events(session, kind="system")
    assert ev.domain == "*" and ev.key == "system:job:fetch" and ev.severity == "critical" and ev.immediate
    assert "failed 3 times in a row" in ev.title and "401 InvalidAuthenticationToken" in ev.text
    assert r["immediate_sent"] == 1 and "Job fetch failed" in fake_graph.sent[0]["message"]["subject"]

    add_runs(session, "fetch", ["error"], start=NOW - timedelta(minutes=1))
    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=15))
    assert len(events(session, kind="system")) == 1  # reported once while it stays broken


def test_job_recovers(session, settings, notify, mailbox_factory):
    add_runs(session, "dnscheck", ["error", "error", "error"])
    run_alerts(session, mailbox_factory, settings, NOW)
    add_runs(session, "dnscheck", ["ok"], start=NOW + timedelta(minutes=1))
    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=15))
    [res] = events(session, kind="system_resolved")
    assert res.title == "Job dnscheck works again" and not res.immediate  # in the digest


def test_non_critical_job_and_threshold_setting(session, settings, notify, mailbox_factory):
    set_value(session, "notify.job_failures", 2)
    add_runs(session, "updatecheck", ["error", "error"])
    run_alerts(session, mailbox_factory, settings, NOW)
    [ev] = events(session, kind="system")
    assert ev.severity == "warning" and "keeps working" in ev.text
    with pytest.raises(SettingError):
        set_value(session, "notify.job_failures", 0)


def test_skipped_runs_are_not_failures(session, settings, notify, mailbox_factory):
    add_runs(session, "fetch", ["error", "error", "skipped", "skipped"])
    run_alerts(session, mailbox_factory, settings, NOW)
    assert not events(session, kind="system")


# --- missing reports -------------------------------------------------------------------

def test_no_reports_for_a_domain(session, settings, notify, mailbox_factory):
    session.add(m.Domain(name="example.com", created_at=NOW - timedelta(days=10)))
    session.add(m.Domain(name="parked.example", parked=True, created_at=NOW - timedelta(days=10)))
    session.add(m.Domain(name="new.example", created_at=NOW - timedelta(days=1)))
    session.add(m.AggregateReport(org_name="google.com", report_id="1", domain="example.com",
                                  date_begin=NOW - timedelta(days=6), date_end=NOW - timedelta(days=5),
                                  created_at=NOW - timedelta(days=4)))
    session.commit()
    run_alerts(session, mailbox_factory, settings, NOW)
    [ev] = events(session, kind="system")
    assert ev.domain == "example.com" and ev.key == "system:no_reports" and ev.immediate
    assert "No aggregate reports for example.com for 3 days" == ev.title and "rua=" in ev.text

    session.add(m.AggregateReport(org_name="google.com", report_id="2", domain="example.com",
                                  date_begin=NOW - timedelta(days=1), date_end=NOW, created_at=NOW))
    session.commit()
    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=15))
    [res] = events(session, kind="system_resolved")
    assert res.domain == "example.com" and "arrive again" in res.title


def test_domain_that_never_got_a_report(session, settings, notify, mailbox_factory):
    session.add(m.Domain(name="example.com", created_at=NOW - timedelta(days=5)))
    session.commit()
    run_alerts(session, mailbox_factory, settings, NOW)
    [ev] = events(session, kind="system")
    assert "since the domain was added" in ev.text


# --- webhook ---------------------------------------------------------------------------

def test_webhook_receives_immediate_notifications_even_when_mail_fails(
        session, settings, notify, mailbox_factory, fake_graph):
    with_webhook(session, settings)
    hook = Hook()
    fake_graph.fail_send = True
    add_runs(session, "fetch", ["error"] * 3)
    r = run_alerts(session, mailbox_factory, settings, NOW, webhook_client=hook.client())
    assert r["webhook_sent"] == 1 and r["immediate_sent"] == 0
    [body] = hook.bodies
    card = body["attachments"][0]
    assert body["type"] == "message" and card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert "Job fetch failed 3 times in a row" in json.dumps(card["content"])
    [ev] = events(session, kind="system")
    assert ev.webhook_sent_at == NOW and ev.sent_at is None and ev.send_error

    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=15), webhook_client=hook.client())
    assert len(hook.requests) == 1  # not sent twice


def test_webhook_without_mail_recipients(session, settings, mailbox_factory, fake_graph):
    with_webhook(session, settings, "json")
    hook = Hook()
    add_runs(session, "purge", ["error"] * 3)
    r = run_alerts(session, mailbox_factory, settings, NOW, webhook_client=hook.client())
    assert r["webhook_sent"] == 1 and r["mail_skipped"] and fake_graph.sent == []
    [body] = hook.bodies
    assert body["source"] == "Signet" and body["events"][0]["kind"] == "system"
    assert body["events"][0]["domain"] is None


def test_webhook_failure_is_retried_for_a_day_without_leaking_the_url(
        session, settings, notify, mailbox_factory, caplog):
    with_webhook(session, settings, "slack")
    add_runs(session, "fetch", ["error"] * 3)
    r = run_alerts(session, mailbox_factory, settings, NOW, webhook_client=Hook(status=500).client())
    [ev] = events(session, kind="system")
    assert ev.webhook_error == "hooks.example.net answered HTTP 500" and ev.webhook_sent_at is None
    assert any("webhook" in e for e in r["errors"])
    assert "SECRET-TOKEN" not in caplog.text and "SECRET-TOKEN" not in str(r)

    hook = Hook()
    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=15), webhook_client=hook.client())
    assert len(hook.requests) == 1 and hook.bodies[0]["text"].startswith("*Signet: Job fetch failed")

    # Older than a day: given up, no flood of stale messages.
    ev2 = m.AlertEvent(domain="*", kind="system", severity="critical", key="k", title="old", immediate=True,
                       created_at=NOW - timedelta(days=2))
    session.add(ev2)
    session.commit()
    late = Hook()
    run_alerts(session, mailbox_factory, settings, NOW + timedelta(minutes=30), webhook_client=late.client())
    assert late.requests == []


def test_digest_events_do_not_go_to_the_webhook(session, settings, notify, mailbox_factory):
    with_webhook(session, settings)
    session.add(m.AlertEvent(domain="example.com", kind="new_source", severity="warning", key="s", title="t",
                             immediate=False, created_at=NOW))
    session.commit()
    hook = Hook()
    run_alerts(session, mailbox_factory, settings, NOW, webhook_client=hook.client())
    assert hook.requests == []


def test_webhook_off_sends_nothing(session, settings, notify, mailbox_factory):
    from pydantic import SecretStr

    settings.secret_key = SecretStr("k" * 40)
    set_secret(session, "notify.webhook_url", HOOK, "test", settings)
    session.commit()
    add_runs(session, "fetch", ["error"] * 3)
    r = run_alerts(session, mailbox_factory, settings, NOW, webhook_client=Hook().client())
    assert "webhook_sent" not in r


def test_webhook_payloads_escape_and_limit():
    evs = [m.AlertEvent(domain="example.com", kind="dns", severity="critical", key=f"k{i}",
                        title=f"<b>problem</b> & {i}", text="x", link="https://portal/dns", created_at=NOW)
           for i in range(25)]
    slack = webhook.payload("slack", evs, "https://portal")["text"]
    assert "&lt;b&gt;problem&lt;/b&gt; &amp; 0" in slack and "<b>" not in slack and "…and 5 more" in slack
    teams = webhook.payload("teams", evs[:1], "https://portal")
    content = teams["attachments"][0]["content"]
    assert content["actions"][0]["url"] == "https://portal" and content["version"] == "1.4"
    assert len(webhook.payload("json", evs, "https://portal")["events"]) == 25
    with pytest.raises(ValueError):
        webhook.payload("xml", evs, "")


@pytest.mark.parametrize("url", ["http://hooks.example.net/x", "hooks.example.net/x", "https://user:pw@hooks.example.net/x",
                                 "https://" + "a" * 2050 + ".example"])
def test_webhook_url_validation(url):
    with pytest.raises(ValueError):
        webhook.validate_url(url)


def test_webhook_test_message(session, settings):
    with pytest.raises(ValueError):
        send_webhook_test(session, settings)
    with_webhook(session, settings, "json")
    hook = Hook()
    assert send_webhook_test(session, settings, "admin", NOW, hook.client()) == "hooks.example.net"
    assert hook.bodies[0]["events"][0]["title"] == "Test notification"
    assert not events(session)  # a test is not stored


# --- heartbeat and health --------------------------------------------------------------

def test_worker_heartbeat_and_healthcheck(engine, session, settings, tmp_path, mailbox_factory, capsys, monkeypatch):
    from dmarc import cli
    from dmarc.worker import Worker

    settings.worker_heartbeat_path = str(tmp_path / "hb")
    monkeypatch.setattr("dmarc.cli.get_settings", lambda: settings)
    assert cli.main(["worker-health"]) == 1 and "no heartbeat yet" in capsys.readouterr().out
    w = Worker(engine, settings, mailbox_factory, now=lambda: NOW)
    w.heartbeat()
    hb = session.get(m.WorkerHeartbeat, 1)
    assert hb.seen_at == NOW and hb.version
    assert cli.main(["worker-health"]) == 0
    w.heartbeat(active=False)  # a standby worker only touches the file
    import os
    os.utime(settings.worker_heartbeat_path, (0, 0))
    assert cli.main(["worker-health"]) == 1


def test_deep_health(session, settings, sessions):
    from fastapi.testclient import TestClient
    from pydantic import SecretStr

    from dmarc.api.app import create_app

    settings.secret_key = SecretStr("s" * 40)
    c = TestClient(create_app(settings, sessions))
    assert c.get("/healthz").json() == {"status": "ok"}
    r = c.get("/healthz?deep=1")
    assert r.status_code == 503 and r.json()["checks"] == {"database": "ok", "worker": "stale", "jobs": "ok"}

    session.add(m.WorkerHeartbeat(id=1, seen_at=datetime.now(UTC), version="1.2.0"))
    session.commit()
    assert c.get("/healthz?deep=1").status_code == 200
    add_runs(session, "fetch", ["error"] * 3)
    r = c.get("/healthz?deep=1")
    assert r.status_code == 503 and r.json()["checks"]["jobs"] == "failing"
    assert "401" not in r.text  # no details for an unauthenticated caller
    add_runs(session, "updatecheck", ["error"] * 3)  # not critical
    add_runs(session, "fetch", ["ok"], start=NOW)
    assert c.get("/healthz?deep=1").status_code == 200
