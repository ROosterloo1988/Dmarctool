import { useEffect, useState } from "react";
import { BRAND } from "../brand";
import { AUTH_CHANNEL } from "../session";

// Landing page of the sign-in window: tells the original tab that the session is back, then closes.
export function AuthComplete() {
  const [closed, setClosed] = useState(true);
  useEffect(() => {
    if (typeof BroadcastChannel !== "undefined") {
      const ch = new BroadcastChannel(AUTH_CHANNEL);
      ch.postMessage("signed-in");
      ch.close();
    }
    window.close();
    // Browsers may refuse to close a window after a cross-site sign-in: offer a way out.
    const t = window.setTimeout(() => setClosed(false), 400);
    return () => window.clearTimeout(t);
  }, []);
  if (closed) return null;
  return (
    <div className="login">
      <div className="card login-card">
        <h1>Signed in</h1>
        <p>You can close this window and continue in the original tab.</p>
        <a className="btn" href="/">Open {BRAND.name} here instead</a>
      </div>
    </div>
  );
}
