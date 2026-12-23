import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, del, patch, post, put } from "../api";
import { Card, ErrorBox, Loading, Pill, PolicyPill } from "../components/ui";
import { useApp } from "../context";
import { ago, dateTime, num } from "../format";
import { BRAND } from "../brand";
import type { AboutInfo, SettingEntry } from "../types";

type FieldType = "text" | "email" | "number" | "bool" | "list" | "select";

const NOTIFY_FIELDS: { key: string; type: FieldType; help?: string }[] = [
  { key: "notify.recipients", type: "list", help: "One or more addresses, separated by commas or new lines (a distribution list works too)." },
  { key: "notify.enabled", type: "bool" },
  { key: "notify.digest_hour_utc", type: "number", help: "06 UTC = 07:00 (winter) / 08:00 (summer) Dutch time. New DNS errors are always sent immediately." },
  { key: "notify.new_source_min_messages", type: "number" },
  { key: "notify.pass_drop_points", type: "number", help: "Compares the last 7 days with the 7 days before." },
  { key: "notify.job_failures", type: "number", help: "For example fetching mail. Sent immediately, and to the webhook." },
  { key: "notify.no_reports_days", type: "number", help: "Per domain; parked domains are skipped. Sent immediately, and to the webhook." },
];

const FIELDS: { key: string; type: FieldType; help?: string }[] = [
  { key: "mailbox.address", type: "email", help: "Change the Exchange RBAC scope for the app first (see docs/app-registratie.md §1.4)." },
  { key: "mailbox.source_folder", type: "text", help: "E.g. Inbox or Inbox/DMARC" },
  { key: "mailbox.processed_folder", type: "text" },
  { key: "mailbox.failed_folder", type: "text" },
  { key: "mailbox.poll_minutes", type: "number" },
  { key: "mailbox.batch_size", type: "number" },
  { key: "mailbox.enabled", type: "bool" },
];

function SettingRow({ k, entry, type, help, options }: { k: string; entry: SettingEntry; type: string; help?: string;
                                                      options?: [string, string][] }) {
  const qc = useQueryClient();
  const show = (v: unknown) => (v === null || v === undefined ? "" : Array.isArray(v) ? v.join(", ") : String(v));
  const [value, setValue] = useState<string>(show(entry.value));
  useEffect(() => setValue(show(entry.value)), [entry.value]);
  const save = useMutation({
    mutationFn: (v: unknown) => put(`/api/settings/${k}`, { value: v }),
    onSuccess: () => { for (const key of ["settings", "graph", "about"]) qc.invalidateQueries({ queryKey: [key] }); },
  });
  const reset = useMutation({ mutationFn: () => del(`/api/settings/${k}`),
                              onSuccess: () => { for (const key of ["settings", "graph", "about"]) qc.invalidateQueries({ queryKey: [key] }); } });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(type === "number" ? Number(value) : type === "bool" ? value === "true" : value);
  };
  return (
    <form className="stack" onSubmit={submit} style={{ borderBottom: "1px solid var(--border)", paddingBottom: 12 }}>
      <label className="field" htmlFor={k}>
        <span><strong style={{ color: "var(--text)" }}>{entry.label}</strong> <span className="mono">{k}</span></span>
      </label>
      <div className="row">
        {type === "bool" ? (
          <select id={k} value={value} onChange={(e) => setValue(e.target.value)}><option value="true">Yes</option><option value="false">No</option></select>
        ) : type === "select" && options ? (
          <select id={k} value={value} onChange={(e) => setValue(e.target.value)}>
            {options.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </select>
        ) : type === "list" ? (
          <textarea id={k} rows={2} value={value} onChange={(e) => setValue(e.target.value)} style={{ maxWidth: 520 }} placeholder="it@example.com, security@example.com" />
        ) : (
          <input id={k} type={type} value={value} onChange={(e) => setValue(e.target.value)} style={{ minWidth: 340 }} />
        )}
        <button className="btn btn-primary" type="submit" disabled={save.isPending}>Save</button>
        {entry.source === "database" && <button className="btn btn-ghost" type="button" onClick={() => reset.mutate()}>Reset to default ({show(entry.default) || "empty"})</button>}
        {save.isSuccess && <Pill tone="good">saved</Pill>}
      </div>
      <span className="muted small">
        {entry.source === "database" ? `Set by ${entry.updated_by ?? "?"} ${ago(entry.updated_at)}` : "Default from the environment (.env)"}
        {help && <> · {help}</>}
      </span>
      {save.isError && <ErrorBox error={save.error} />}
    </form>
  );
}

interface Notice { id: number; created_at: string; domain: string; kind: string; severity: string; title: string;
  immediate: boolean; sent_at: string | null; send_error: string | null; webhook_sent_at: string | null; webhook_error: string | null }
interface WebhookStatus { format: "off" | "teams" | "slack" | "json"; configured: boolean; host: string | null;
  updated_at: string | null; updated_by: string | null }

const WEBHOOK_FORMATS: [string, string][] = [["off", "Off"], ["teams", "Microsoft Teams (Workflows)"], ["slack", "Slack"], ["json", "Other (JSON)"]];

/** Second channel for urgent notifications. The URL holds a token: write-only, only the host is shown. */
function Webhook({ status, entry }: { status: WebhookStatus; entry: SettingEntry }) {
  const qc = useQueryClient();
  const [url, setUrl] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["notifications"] });
  const save = useMutation({ mutationFn: () => put("/api/notifications/webhook", { value: url }), onSuccess: () => { setUrl(""); refresh(); } });
  const remove = useMutation({ mutationFn: () => del("/api/notifications/webhook"), onSuccess: refresh });
  const test = useMutation({ mutationFn: () => post<{ sent_to: string }>("/api/notifications/webhook/test") });
  return (
    <div className="stack" style={{ gap: 12 }}>
      <h3 style={{ marginBottom: 0 }}>Webhook (second channel)</h3>
      <p className="muted small" style={{ margin: 0 }}>
        Immediate notifications — DNS errors and problems of {BRAND.name} itself — also go to a Teams channel, Slack or another
        service. You then still hear about it when sending mail fails.
      </p>
      <SettingRow k="notify.webhook_format" entry={entry} type="select" options={WEBHOOK_FORMATS} />
      <form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <label className="field" htmlFor="webhook-url"><span><strong style={{ color: "var(--text)" }}>Webhook URL</strong> <span className="mono">notify.webhook_url</span></span></label>
        {status.configured
          ? <div className="row"><Pill tone="good">stored</Pill><span className="muted small">sends to {status.host} · set by {status.updated_by ?? "?"} {ago(status.updated_at)} · the URL cannot be displayed again</span></div>
          : <span className="muted small">No URL stored yet.</span>}
        <div className="row">
          <input id="webhook-url" type="password" autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)}
                 placeholder={status.configured ? "Enter a new URL to replace it" : "https://…"} style={{ minWidth: 340 }} />
          <button className="btn btn-primary" type="submit" disabled={!url.trim() || save.isPending}>{status.configured ? "Replace" : "Save"}</button>
          {status.configured && <>
            <button className="btn" type="button" disabled={test.isPending || status.format === "off"} onClick={() => test.mutate()}>Send test</button>
            <button className="btn btn-ghost btn-danger" type="button" disabled={remove.isPending}
                    onClick={() => confirm("Remove the webhook URL?") && remove.mutate()}>Remove</button>
          </>}
          {save.isSuccess && <Pill tone="good">saved</Pill>}
        </div>
        <span className="muted small">
          Stored encrypted, because the URL contains a token. The server needs outbound HTTPS to {status.host ?? "the webhook host"} (proxy/NSG).
        </span>
        {test.isSuccess && <div className="alert alert-good">Test sent to {test.data.sent_to}.</div>}
        {(save.isError || remove.isError || test.isError) && <ErrorBox error={save.error ?? remove.error ?? test.error} />}
      </form>
    </div>
  );
}

function Notifications({ settings }: { settings: Record<string, SettingEntry> }) {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["notifications"], queryFn: () => api<{ open_problems: number; webhook: WebhookStatus; items: Notice[] }>("/api/notifications?limit=20") });
  const test = useMutation({ mutationFn: () => post<{ sent_to: string[] }>("/api/notifications/test"),
                             onSettled: () => qc.invalidateQueries({ queryKey: ["notifications"] }) });
  return (
    <Card title="Notifications" actions={<button className="btn" onClick={() => test.mutate()} disabled={test.isPending}>Send test mail</button>}>
      <p className="muted" style={{ marginTop: 0 }}>
        Sent from the DMARC mailbox. <strong>Immediately:</strong> new DNS errors (e.g. a second DMARC record, broken SPF),
        a job that keeps failing and a domain that stopped receiving reports.
        <strong> Daily summary:</strong> DNS warnings, resolved problems, new unknown senders and drops of the pass rate.
        Each problem is reported once until it is resolved.
      </p>
      {test.isSuccess && <div className="alert alert-good" style={{ marginBottom: 12 }}>Test mail sent to {test.data.sent_to.join(", ")}.</div>}
      {test.isError && <div style={{ marginBottom: 12 }}><ErrorBox error={test.error} /></div>}
      <div className="stack" style={{ gap: 12 }}>
        {NOTIFY_FIELDS.map((f) => settings[f.key] && <SettingRow key={f.key} k={f.key} entry={settings[f.key]} type={f.type} help={f.help} />)}
        {list.data && settings["notify.webhook_format"] && <Webhook status={list.data.webhook} entry={settings["notify.webhook_format"]} />}
      </div>
      <h3>Recent notifications</h3>
      {list.isPending ? <Loading /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? <p className="muted">None yet.</p> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Created</th><th>Domain</th><th>Notification</th><th>Delivery</th></tr></thead>
          <tbody>{list.data!.items.map((n) => (
            <tr key={n.id}>
              <td className="small">{dateTime(n.created_at)}</td><td>{n.domain === "*" ? "–" : n.domain}</td>
              <td><Pill tone={n.severity === "critical" ? "critical" : n.severity === "warning" ? "warning" : "info"}>{n.severity}</Pill> {n.title}</td>
              <td className="small">{n.sent_at ? `${n.immediate ? "sent immediately" : "in summary"} · ${dateTime(n.sent_at)}`
                : n.send_error ? <span style={{ color: "var(--critical-ink)" }}>failed: {n.send_error}</span> : n.immediate ? "pending" : "waiting for summary"}
                {n.webhook_sent_at ? <div className="muted">webhook · {dateTime(n.webhook_sent_at)}</div>
                  : n.webhook_error && <div style={{ color: "var(--critical-ink)" }}>webhook failed: {n.webhook_error}</div>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </Card>
  );
}

interface GraphStatus {
  tenant_id: SettingEntry; client_id: SettingEntry; auth_mode: SettingEntry; managed_identity_client_id: SettingEntry;
  effective_mode: "managed_identity" | "certificate" | "client_secret" | "automatic";
  client_secret: { stored: boolean; readable: boolean | null; updated_by: string | null; updated_at: string | null; environment: boolean };
  certificate_configured: boolean; credential_source: "portal" | "environment-certificate" | "environment-secret" | "managed-identity" | "none"; ready: boolean;
}
interface TestResult { ok: boolean; steps: { step: string; ok: boolean | null; detail: string }[] }

const AUTH_MODES: [string, string][] = [
  ["", "Automatic (previous behaviour)"],
  ["managed_identity", "Managed identity of the VM (recommended)"],
  ["certificate", "App registration with certificate"],
  ["client_secret", "App registration with client secret"],
];

const SOURCE_LABEL: Record<GraphStatus["credential_source"], string> = {
  "managed-identity": "user-assigned managed identity of the VM",
  portal: "client secret stored in the portal",
  "environment-certificate": "certificate from the server environment (.env)",
  "environment-secret": "client secret from the server environment (.env)",
  none: "nothing configured",
};

function GraphConnection() {
  const qc = useQueryClient();
  const [secret, setSecret] = useState("");
  const status = useQuery({ queryKey: ["graph"], queryFn: () => api<GraphStatus>("/api/graph") });
  const refresh = () => { qc.invalidateQueries({ queryKey: ["graph"] }); qc.invalidateQueries({ queryKey: ["settings"] }); };
  const save = useMutation({ mutationFn: () => put<GraphStatus>("/api/graph/secret", { value: secret }),
                             onSuccess: () => { setSecret(""); refresh(); } });
  const remove = useMutation({ mutationFn: () => del<GraphStatus>("/api/graph/secret"), onSuccess: refresh });
  const test = useMutation({ mutationFn: () => post<TestResult>("/api/graph/test") });
  if (status.isPending) return <Card title="Microsoft 365 connection"><Loading /></Card>;
  if (status.isError) return <ErrorBox error={status.error} />;
  const g = status.data!;
  const cs = g.client_secret;
  const usesIdentity = g.effective_mode === "managed_identity";

  return (
    <Card title="Microsoft 365 connection" actions={<button className="btn" onClick={() => test.mutate()} disabled={test.isPending || !g.ready}>{test.isPending ? "Testing…" : "Test connection"}</button>}>
      <p className="muted" style={{ marginTop: 0 }}>
        How the worker reads the DMARC mailbox and sends notifications: a managed identity of the VM (recommended,
        docs/managed-identity.md) or an app registration (docs/app-registratie.md).
        Values here take precedence over the server environment. Changes take effect without a restart.
      </p>
      <div className="row" style={{ marginBottom: 12 }}>
        {g.ready ? <Pill tone="good">configured</Pill> : <Pill tone="warning">not configured</Pill>}
        <span className="muted small">Credential in use: {SOURCE_LABEL[g.credential_source]}</span>
      </div>
      {test.data && (
        <div className={`alert ${test.data.ok ? "alert-good" : "alert-critical"}`} style={{ marginBottom: 12 }}>
          {test.data.steps.map((x, i) => <div key={i}><strong>{x.ok === false ? "✕" : x.ok ? "✓" : "–"} {x.step}:</strong> {x.detail}</div>)}
        </div>
      )}
      {test.isError && <div style={{ marginBottom: 12 }}><ErrorBox error={test.error} /></div>}
      <div className="stack" style={{ gap: 12 }}>
        <SettingRow k="graph.auth_mode" entry={g.auth_mode} type="select" options={AUTH_MODES}
                    help="With an explicit method only that method is used; there is no silent fallback to another one." />
        {usesIdentity ? (
          <>
            <SettingRow k="graph.managed_identity_client_id" entry={g.managed_identity_client_id} type="text"
                        help="Client ID of the user-assigned managed identity attached to the VM (Azure portal → Managed Identities → the identity → Client ID)" />
            <p className="muted small" style={{ margin: 0 }}>
              No client secret or certificate is used. The identity must be attached to the VM and registered in Exchange Online
              with access to this mailbox only (docs/managed-identity.md).
            </p>
          </>
        ) : (<>
        <SettingRow k="graph.tenant_id" entry={g.tenant_id} type="text" help="Entra admin center → App registrations → your app → Overview → Directory (tenant) ID" />
        <SettingRow k="graph.client_id" entry={g.client_id} type="text" help="Application (client) ID on the same Overview page" />
        {g.effective_mode !== "certificate" && <form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <label className="field" htmlFor="graph-secret"><span><strong style={{ color: "var(--text)" }}>Client secret</strong> <span className="mono">graph.client_secret</span></span></label>
          {cs.stored ? (
            cs.readable === false
              ? <div className="alert alert-critical">A secret is stored but can no longer be decrypted (DMARC_SECRET_KEY changed). Enter it again.</div>
              : <div className="row"><Pill tone="good">stored</Pill><span className="muted small">set by {cs.updated_by ?? "?"} {ago(cs.updated_at)} · it cannot be displayed again</span></div>
          ) : (
            <span className="muted small">{cs.environment ? "Not stored here; the client secret from the server environment (.env) is used." : g.certificate_configured ? "Not stored here; the certificate from the server environment is used." : "No secret stored yet."}</span>
          )}
          <div className="row">
            <input id="graph-secret" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)}
                   placeholder={cs.stored ? "Enter a new secret to replace it" : "Paste the secret Value (not the Secret ID)"} style={{ minWidth: 340 }} />
            <button className="btn btn-primary" type="submit" disabled={!secret.trim() || save.isPending}>{cs.stored ? "Replace" : "Save"}</button>
            {cs.stored && <button className="btn btn-ghost btn-danger" type="button" disabled={remove.isPending}
                                  onClick={() => confirm("Remove the stored client secret? Fetching mail stops unless the environment provides one.") && remove.mutate()}>Remove</button>}
            {save.isSuccess && <Pill tone="good">saved</Pill>}
          </div>
          <span className="muted small">The secret is stored encrypted and is never shown again — not to administrators either. Entra secrets expire (max. 24 months): replace it here in time.</span>
          {save.isError && <ErrorBox error={save.error} />}
        </form>}
        </>)}
      </div>
    </Card>
  );
}

function Domains() {
  const { domains } = useApp();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [parked, setParked] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["domains"] });
  const add = useMutation({ mutationFn: () => post("/api/domains", { name, parked }), onSuccess: () => { setName(""); refresh(); } });
  const toggle = useMutation({ mutationFn: (d: { name: string; parked: boolean }) => patch(`/api/domains/${d.name}`, { parked: d.parked }), onSuccess: refresh });
  const remove = useMutation({ mutationFn: (n: string) => del(`/api/domains/${n}`), onSuccess: refresh });
  return (
    <Card title="Monitored domains">
      <div className="table-wrap"><table>
        <thead><tr><th>Domain</th><th>Policy</th><th className="num">Messages (30 d)</th><th>Parked</th><th>DNS</th><th></th></tr></thead>
        <tbody>{domains.map((d) => (
          <tr key={d.name}>
            <td>{d.name}</td><td><PolicyPill policy={d.policy} /></td><td className="num">{num(d.messages)}</td>
            <td><label className="row"><input type="checkbox" checked={d.parked} onChange={(e) => toggle.mutate({ name: d.name, parked: e.target.checked })} /> does not send mail</label></td>
            <td>{d.dns_errors === null ? "not checked" : `${d.dns_errors} errors, ${d.dns_warnings} warnings`}</td>
            <td><button className="btn btn-ghost btn-danger" onClick={() => confirm(`Stop monitoring ${d.name}? Report data is kept.`) && remove.mutate(d.name)}>Remove</button></td>
          </tr>
        ))}</tbody>
      </table></div>
      <form className="filters" style={{ marginTop: 12 }} onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
        <label className="field">Add domain<input value={name} onChange={(e) => setName(e.target.value)} placeholder="example.com" required /></label>
        <label className="row"><input type="checkbox" checked={parked} onChange={(e) => setParked(e.target.checked)} /> parked (never sends mail)</label>
        <button className="btn btn-primary" type="submit" disabled={add.isPending}>Add</button>
      </form>
      {add.isError && <ErrorBox error={add.error} />}
    </Card>
  );
}

function About({ settings }: { settings: Record<string, SettingEntry> }) {
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const [copied, setCopied] = useState(false);
  const q = useQuery({ queryKey: ["about"], queryFn: () => api<AboutInfo>("/api/about"),
                       refetchInterval: (query) => (query.state.data?.check_pending ? 3000 : false) });
  const set = (data: AboutInfo) => qc.setQueryData(["about"], data);
  const check = useMutation({ mutationFn: () => post<AboutInfo>("/api/about/check"), onSuccess: set });
  const save = useMutation({ mutationFn: () => put<AboutInfo>("/api/about/token", { value: token }),
                             onSuccess: (d) => { setToken(""); set(d); } });
  const remove = useMutation({ mutationFn: () => del<AboutInfo>("/api/about/token"), onSuccess: set });
  useEffect(() => { if (window.location.hash === "#about") document.getElementById("about")?.scrollIntoView(); }, [q.isSuccess]);
  if (q.isPending) return <Card title="About"><Loading /></Card>;
  if (q.isError) return <ErrorBox error={q.error} />;
  const a = q.data!;
  const copy = async () => {
    try { await navigator.clipboard.writeText(a.update_command); setCopied(true); setTimeout(() => setCopied(false), 2000); }
    catch { /* clipboard refused: the command is visible to copy by hand */ }
  };

  return (
    <div id="about">
      <Card title="About" actions={<button className="btn" onClick={() => check.mutate()} disabled={check.isPending || a.check_pending}>
        {a.check_pending ? "Checking…" : "Check now"}</button>}>
        <div className="about-head">
          <div><div className="muted small">Running</div><div className="about-version">{a.product} {a.current}</div></div>
          <div>
            <div className="muted small">Latest release</div>
            <div className="about-version">{a.latest ?? "–"}</div>
          </div>
          <div className="about-status">
            {a.available ? <Pill tone="warning">update available</Pill>
              : a.checked_at ? <Pill tone="good">up to date</Pill> : <Pill tone="info">not checked yet</Pill>}
            <span className="muted small">
              {a.checked_at ? <>Checked {ago(a.checked_at)}</> : a.check_enabled ? "The worker checks once a day." : "The daily check is off."}
              {" · "}{a.repo}
            </span>
          </div>
        </div>
        {a.last_error && (
          <div className="alert alert-warning" style={{ marginTop: 12 }}>
            The last check failed {ago(a.last_error_at)}: {a.last_error.replace(/^UpdateCheckError: /, "")}
          </div>
        )}
        {a.available && (
          <div className="stack" style={{ marginTop: 16, gap: 10 }}>
            <p style={{ margin: 0 }}>
              To install {a.tag ?? a.latest}, run this on the server. It shows the release notes, makes a verified backup,
              and rolls back automatically if the new version does not start.
            </p>
            <div className="row">
              <code className="command">{a.update_command}</code>
              <button className="btn" type="button" onClick={copy}>{copied ? "Copied" : "Copy"}</button>
              {a.url && <a href={a.url} target="_blank" rel="noreferrer">Release on GitHub</a>}
            </div>
            {a.notes && (
              <details open>
                <summary>Release notes{a.published_at ? ` · ${dateTime(a.published_at)}` : ""}</summary>
                <pre className="release-notes">{a.notes}</pre>
                {a.notes_truncated && <span className="muted small">Shortened; the full text is on GitHub.</span>}
              </details>
            )}
          </div>
        )}
        {check.isError && <div style={{ marginTop: 12 }}><ErrorBox error={check.error} /></div>}
        <div className="stack" style={{ gap: 12, marginTop: 16 }}>
          {settings["updates.check_enabled"] && <SettingRow k="updates.check_enabled" entry={settings["updates.check_enabled"]} type="bool"
            help="Only reads the public releases list on api.github.com. Check now works also when this is off." />}
          {settings["updates.notify_email"] && <SettingRow k="updates.notify_email" entry={settings["updates.notify_email"]} type="bool"
            help="Once per new version, in the daily summary (needs notifications on)." />}
          <form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <label className="field" htmlFor="github-token"><span><strong style={{ color: "var(--text)" }}>GitHub token</strong> <span className="mono">updates.github_token</span></span></label>
            {a.github_token.stored
              ? <div className="row"><Pill tone="good">stored</Pill><span className="muted small">set by {a.github_token.updated_by ?? "?"} {ago(a.github_token.updated_at)} · it cannot be displayed again</span></div>
              : <span className="muted small">Not needed while the repository is public.</span>}
            <div className="row">
              <input id="github-token" type="password" autoComplete="new-password" value={token} onChange={(e) => setToken(e.target.value)}
                     placeholder="Fine-grained token, read-only access to Contents" style={{ minWidth: 340 }} />
              <button className="btn btn-primary" type="submit" disabled={!token.trim() || save.isPending}>{a.github_token.stored ? "Replace" : "Save"}</button>
              {a.github_token.stored && <button className="btn btn-ghost btn-danger" type="button" disabled={remove.isPending}
                onClick={() => confirm("Remove the stored GitHub token?") && remove.mutate()}>Remove</button>}
            </div>
            {save.isError && <ErrorBox error={save.error} />}
          </form>
          <p className="muted small" style={{ margin: 0 }}>
            The portal only checks for updates. No container can update itself: {a.deployment === "containerapps"
              ? <>install with <span className="mono">deploy/azure/update.sh</span> from Azure Cloud Shell (docs/azure-container-apps.md).</>
              : <>install on the server with <span className="mono">sudo signet update</span> (docs/updaten.md).</>}
          </p>
        </div>
      </Card>
    </div>
  );
}

export function Settings() {
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api<Record<string, SettingEntry>>("/api/settings") });
  return (
    <>
      <div className="page-head"><h1>Settings</h1></div>
      <Domains />
      <GraphConnection />
      <Card title="Mailbox">
        {q.isPending ? <Loading /> : q.isError ? <ErrorBox error={q.error} /> : (
          <div className="stack" style={{ gap: 12 }}>
            {FIELDS.map((f) => q.data![f.key] && <SettingRow key={f.key} k={f.key} entry={q.data![f.key]} type={f.type} help={f.help} />)}
          </div>
        )}
      </Card>
      {q.data && <Notifications settings={q.data} />}
      {q.data && <About settings={q.data} />}
    </>
  );
}
