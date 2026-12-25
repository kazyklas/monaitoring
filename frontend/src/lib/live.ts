import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, loginRequired } from "./api";
import type { SessionInfo } from "./types";

// One EventSource for the whole app; components subscribe to event kinds.
type Listener = (kind: string, data: Record<string, unknown>) => void;
const listeners = new Set<Listener>();
let source: EventSource | null = null;
let connected = false;
const statusListeners = new Set<(up: boolean) => void>();

const KINDS = [
  "signal",
  "incident",
  "diagnosis",
  "message",
  "vitals",
  "digest",
  "services",
  "images",
  "jobs",
  "settle",
  "resync",
];

function ensureSource() {
  if (source) return;
  source = new EventSource("/api/stream");
  source.onopen = () => {
    connected = true;
    statusListeners.forEach((l) => l(true));
    // Anything may have changed while we were away.
    listeners.forEach((l) => l("resync", {}));
  };
  const mine = source;
  source.onerror = () => {
    connected = false;
    statusListeners.forEach((l) => l(false));
    // 2: closed for good, which is what a refusal does. It may be the end of the session.
    if (mine.readyState === 2) void checkLogin();
  };
  for (const kind of KINDS) {
    source.addEventListener(kind, (e) => {
      let data: Record<string, unknown> = {};
      try {
        data = JSON.parse((e as MessageEvent).data);
      } catch {
        /* ignore */
      }
      listeners.forEach((l) => l(kind, data));
    });
  }
}

async function checkLogin() {
  try {
    const session = await api.get<SessionInfo>("/api/session");
    if (session.read === "login" && !session.signed_in) loginRequired();
  } catch {
    /* not reachable: the pages say so */
  }
}

/** Forget the stream; the next page that listens opens a new one. */
export function closeLive() {
  source?.close?.();
  source = null;
  connected = false;
  statusListeners.forEach((l) => l(false));
}

export function useLive(listener: Listener) {
  const ref = useRef(listener);
  ref.current = listener;
  useEffect(() => {
    ensureSource();
    const l: Listener = (k, d) => ref.current(k, d);
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  }, []);
}

export function useConnection(): boolean {
  const [up, setUp] = useState(connected);
  useEffect(() => {
    ensureSource();
    statusListeners.add(setUp);
    return () => {
      statusListeners.delete(setUp);
    };
  }, []);
  return up;
}

/**
 * Fetch `path`, and refetch (debounced) whenever a live event matches `kinds` and
 * `filter`. Returns data, error and a manual reload.
 */
export function useLiveQuery<T>(
  path: string | null,
  kinds: string[],
  filter?: (data: Record<string, unknown>) => boolean,
  /** How to fetch `path`, when one request is not enough. */
  get: (path: string) => Promise<T> = (p) => api.get<T>(p),
) {
  const getRef = useRef(get);
  getRef.current = get;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<number | null>(null); // HTTP status of `error`
  const timer = useRef<number | null>(null);
  // Refetches overlap (live events, actions, navigation); only the newest may land, or a
  // slow older response would overwrite fresh data, or show the previous page's data.
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (!path) return;
    const mine = ++seq.current;
    try {
      const result = await getRef.current(path);
      if (mine !== seq.current) return;
      setData(result);
      setError(null);
    } catch (e) {
      if (mine !== seq.current) return;
      setError(e instanceof Error ? e.message : String(e));
      setStatus(e instanceof ApiError ? e.status : null);
    }
  }, [path]);

  useEffect(() => {
    setData(null);
    setError(null); // the previous page's error says nothing about this one
    void load();
  }, [load]);

  useLive((kind, d) => {
    if (kind !== "resync" && !kinds.includes(kind)) return;
    if (kind !== "resync" && filter && !filter(d)) return;
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => void load(), 250);
  });

  return { data, error, status, reload: load };
}
