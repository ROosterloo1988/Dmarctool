import { useEffect, useRef, useState } from "react";
import { refreshCsrf } from "../api";
import { BRAND } from "../brand";
import { useApp } from "../context";
import { AUTH_CHANNEL, reauthCancelled, reauthSucceeded, subscribe, type SessionProblem } from "../session";

// Shown when the session must be confirmed again. Sign-in happens in a separate window so the
// current page — including anything typed into a form — stays as it is; the interrupted request
// is retried afterwards. When access was withdrawn there is nothing to keep: only the sign-in page.
export function SessionDialog() {
  const { me } = useApp();
  const [problem, setProblem] = useState<SessionProblem | null>(null);
  const [blocked, setBlocked] = useState(false);
  const popup = useRef<Window | null>(null);

  useEffect(() => subscribe(setProblem), []);

  useEffect(() => {
    if (problem !== "reauth" && problem !== "expired") return;
    let done = false;
    const finish = async () => {
      if (done) return;
      const fresh = await refreshCsrf();
      if (!fresh) return;
      done = true;
      try { popup.current?.close(); } catch { /* cross-origin */ }
      if (fresh.id !== me.id) { window.location.reload(); return; } // someone else signed in
      reauthSucceeded();
    };
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(AUTH_CHANNEL) : null;
    if (channel) channel.onmessage = () => void finish();
    const timer = window.setInterval(() => void finish(), 3000); // fallback when messages do not arrive
    return () => { done = true; channel?.close(); window.clearInterval(timer); };
  }, [problem, me.id]);

  if (!problem) return null;
  const here = location.pathname + location.search;

  if (problem === "revoked") {
    return (
      <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="session-title">
        <div className="card modal">
          <h2 id="session-title">Access withdrawn</h2>
          <p>Your access to {BRAND.name} has been withdrawn or your account was disabled.
            Contact an administrator if you think this is a mistake.</p>
          <div className="row"><a className="btn btn-primary" href="/login?error=session_revoked">Go to the sign-in page</a></div>
        </div>
      </div>
    );
  }

  const target = me.is_local ? "/login?popup=1" : "/auth/login?next=/auth-complete";
  const open = () => {
    setBlocked(false);
    popup.current = window.open(target, "dmarc-signin", "width=520,height=680");
    if (!popup.current) setBlocked(true);
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="session-title">
      <div className="card modal">
        <h2 id="session-title">{problem === "expired" ? "Your session has expired" : "Please confirm your sign-in"}</h2>
        <p>
          {problem === "expired"
            ? "Sign in again to continue."
            : "Microsoft Entra ID asks you to sign in again (for example for multi-factor authentication)."}{" "}
          This page stays open, so nothing you have entered is lost.
        </p>
        {blocked && <div className="alert alert-critical">The sign-in window was blocked by the browser. Allow pop-ups for this site, or sign in in this tab.</div>}
        <div className="row">
          <button className="btn btn-primary" onClick={open}>Sign in again</button>
          <a className="btn btn-ghost" href={`/login?next=${encodeURIComponent(here)}`}>Sign in in this tab</a>
          <button className="btn btn-ghost" onClick={reauthCancelled}>Cancel</button>
        </div>
        <p className="muted small" style={{ marginBottom: 0 }}>"Sign in in this tab" leaves this page: unsaved input is lost.</p>
      </div>
    </div>
  );
}
