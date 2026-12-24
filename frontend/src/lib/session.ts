// The login for reading (auth.read: login). The session is a cookie that only opens reading;
// the admin token stays in this browser for the buttons, so it is typed only once.

import { useEffect, useSyncExternalStore } from "react";
import { api, getToken, onLoginRequired, setToken } from "./api";
import { closeLive } from "./live";
import type { SessionInfo } from "./types";

const NOT_KEPT =
  "The token is right, but the browser did not keep the login. This happens inside a frame on another page, or with cookies turned off. Open the dashboard in a tab of its own.";

interface State {
  info: SessionInfo | null;
  needsLogin: boolean;
  notice: string | null; // said on the login page
  epoch: number; // the pages are built again when it changes, so that they fetch again
}

const FRESH: State = { info: null, needsLogin: false, notice: null, epoch: 0 };
let state = FRESH;
const listeners = new Set<() => void>();
let busy = false; // one login by itself at a time
let started = false;

function set(next: Partial<State>) {
  state = { ...state, ...next };
  listeners.forEach((l) => l());
}

function showLogin(notice: string | null = null) {
  closeLive();
  set({ needsLogin: true, notice });
}

export async function refreshSession(): Promise<SessionInfo> {
  const info = await api.get<SessionInfo>("/api/session");
  set({ info });
  return info;
}

/** Start a session with the admin token, and keep the token for the buttons. */
export async function signIn(token: string): Promise<void> {
  const already = !state.needsLogin && state.info?.signed_in;
  await api.post("/api/session", { token: token.trim() });
  if (!(await refreshSession()).signed_in) throw new Error(NOT_KEPT);
  setToken(token);
  // Pages that showed what a visitor sees are built again; else they stay as they are.
  if (already) return;
  closeLive();
  set({ needsLogin: false, notice: null, epoch: state.epoch + 1 });
}

export async function signOut(): Promise<void> {
  await api.del("/api/session");
  setToken("");
  const info = await refreshSession();
  if (info.read === "login" && !info.signed_in) showLogin();
  else {
    closeLive();
    set({ epoch: state.epoch + 1 });
  }
}

/** Log in with the token that this browser has already, if it has one. */
async function byItself(): Promise<void> {
  const stored = getToken();
  if (!stored) return showLogin();
  try {
    await signIn(stored);
  } catch (e) {
    showLogin(e instanceof Error && e.message === NOT_KEPT ? NOT_KEPT : null);
  }
}

async function once(work: () => Promise<void>) {
  if (busy || state.needsLogin) return;
  busy = true;
  try {
    await work();
  } finally {
    busy = false;
  }
}

onLoginRequired(() => void once(byItself));

/** Once for each load of the dashboard: a stored token that is wrong must not be tried
 * again with every page. */
async function start() {
  if (started) return;
  started = true;
  let info: SessionInfo;
  try {
    info = await refreshSession();
  } catch {
    return; // the pages say what is wrong
  }
  if (info.signed_in) return;
  if (info.read === "login") await once(byItself);
  else if (getToken()) await once(() => signIn(getToken()).catch(() => {}));
}

export function resetSession() {
  state = FRESH;
  busy = false;
  started = false;
}

export function useSession(): State {
  const current = useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
  useEffect(() => {
    void start();
  }, []);
  return current;
}
