// Thin fetch wrapper: same-origin cookies, CSRF header on unsafe methods, and session handling:
// an expired or to-be-confirmed session opens the sign-in dialog and retries the request once.
import { reportRevoked, waitForReauth } from "./session";

let csrfToken: string | null = null;

export function setCsrf(token: string | null) {
  csrfToken = token;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function refreshCsrf(): Promise<{ id: number } | null> {
  const res = await fetch("/api/me", { credentials: "same-origin" });
  if (!res.ok) return null;
  const me = await res.json();
  setCsrf(me.csrf);
  return me;
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (method !== "GET" && csrfToken) headers.set("X-CSRF-Token", csrfToken);
  return fetch(path, { ...init, method, headers, credentials: "same-origin" });
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res = await send(path, init);
  if (res.status === 401 && !path.startsWith("/auth/") && path !== "/api/me") {
    const status = res.headers.get("X-Session-Status");
    if (status === "revoked") {
      reportRevoked();
    } else if (status === "expired" || status === "reauth") {
      await waitForReauth(status); // rejects when the user cancels: the error propagates as usual
      await refreshCsrf(); // the new session has a new CSRF token
      res = await send(path, init);
    } else {
      window.location.assign(`/login?next=${encodeURIComponent(location.pathname + location.search)}`);
    }
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const body = await res.json();
      msg = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body);
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const post = <T,>(path: string, body?: unknown) =>
  api<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
export const put = <T,>(path: string, body: unknown) => api<T>(path, { method: "PUT", body: JSON.stringify(body) });
export const patch = <T,>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body: JSON.stringify(body) });
export const del = <T,>(path: string) => api<T>(path, { method: "DELETE" });

export function qs(params: Record<string, string | number | null | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}
