// Coordination between API calls and the session dialog.
//
// When the server answers 401 with X-Session-Status "expired" or "reauth", the API client waits
// here until the user has signed in again (in a separate window, so the current page and any
// half-filled form stay intact) and then retries the request once. "revoked" means access was
// withdrawn: the dialog only offers the sign-in page.

export type SessionProblem = "reauth" | "expired" | "revoked";
type Listener = (problem: SessionProblem | null) => void;

const listeners = new Set<Listener>();
let current: SessionProblem | null = null;
let waiting: { promise: Promise<void>; resolve: () => void; reject: (e: Error) => void } | null = null;

export const AUTH_CHANNEL = "dmarc-auth";

export function subscribe(fn: Listener): () => void {
  listeners.add(fn);
  fn(current);
  return () => listeners.delete(fn);
}

function emit(problem: SessionProblem | null) {
  current = problem;
  listeners.forEach((fn) => fn(problem));
}

/** Called by the API client: resolves when the user signed in again, rejects when they give up. */
export function waitForReauth(problem: "reauth" | "expired"): Promise<void> {
  if (!waiting) {
    let resolve!: () => void;
    let reject!: (e: Error) => void;
    const promise = new Promise<void>((res, rej) => { resolve = res; reject = rej; });
    waiting = { promise, resolve, reject };
    emit(problem);
  }
  return waiting.promise;
}

export function reportRevoked() {
  if (waiting) { waiting.reject(new Error("access withdrawn")); waiting = null; }
  emit("revoked");
}

/** The dialog calls this once /api/me works again. */
export function reauthSucceeded() {
  waiting?.resolve();
  waiting = null;
  emit(null);
}

export function reauthCancelled() {
  waiting?.reject(new Error("sign-in cancelled"));
  waiting = null;
  emit(null);
}
