import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { IncidentItem } from "@/components/incident-list";
import { Button } from "@/components/ui/button";
import { api, ApiError } from "@/lib/api";
import { useLiveQuery } from "@/lib/live";
import type { IncidentRow, Severity } from "@/lib/types";

const STATES = ["", "open", "diagnosed", "recovered", "resolved"] as const;
const SEVERITIES: Severity[] = ["critical", "major", "minor", "info"];
const PAGE = 200; // what the server answers at most: a full page means that there may be more
const UNDO_MS = 10_000;

interface Loaded {
  rows: IncidentRow[];
  more: boolean;
  /** A page was full of severity info, so there may be more of them than are counted. */
  infoCut: boolean;
}

/** The first `pages` pages of the list, newest first. All are asked again on every change,
 * so that none goes stale and none is lost between two of them. */
async function load(path: string, pages: number, severity: string): Promise<Loaded> {
  const rows = new Map<number, IncidentRow>();
  let before = "";
  let more = false;
  let infoCut = false;
  for (let i = 0; i < pages; i++) {
    const page = await api.get<IncidentRow[]>(path + before);
    for (const r of page) rows.set(r.id, r);
    // Without a severity the server adds a list of severity info of its own: it does not count.
    const counted = severity ? page : page.filter((r) => r.severity !== "info");
    infoCut ||= page.filter((r) => r.severity === "info").length >= PAGE;
    more = counted.length >= PAGE;
    if (!more) break;
    before = `&before=${Math.min(...counted.map((r) => r.id))}`;
  }
  return { rows: [...rows.values()].sort((a, b) => b.id - a.id), more, infoCut };
}

const RANGES: Record<string, number | null> = { "24h": 1, "7d": 7, "30d": 30, all: null };

export function IncidentsPage() {
  const [params, setParams] = useSearchParams();
  const state = params.get("state") ?? "";
  const service = params.get("service") ?? "";
  const asked = params.get("severity") as Severity;
  const severity = SEVERITIES.includes(asked) ? asked : "";
  const range = params.get("range") ?? "7d";
  const since = useMemo(() => {
    const days = RANGES[range];
    return days ? new Date(Date.now() - days * 86400e3).toISOString() : null;
  }, [range]);
  const query = new URLSearchParams();
  if (state) query.set("state", state);
  if (service) query.set("service", service);
  if (since) query.set("since", since);
  if (severity) query.set("severity", severity);
  const path = `/api/incidents?${query}`;
  // How many pages of which list: another filter begins with one again.
  const pages = useRef({ path, n: 1 });
  if (pages.current.path !== path) pages.current = { path, n: 1 };
  const { data, error, reload } = useLiveQuery<Loaded>(
    path,
    ["incident", "diagnosis"],
    undefined,
    (p) => load(p, pages.current.n, severity),
  );
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);
  const [undo, setUndo] = useState<number[]>([]); // the incidents that "Undo" unmutes
  useEffect(() => {
    const timer = window.setTimeout(() => setUndo([]), UNDO_MS);
    return () => window.clearTimeout(timer);
  }, [undo]);

  // Severity info is mostly known log noise: shown only when chosen.
  const all = data?.rows ?? [];
  const rows = all.filter((r) => (severity ? r.severity === severity : r.severity !== "info"));
  const hidden = severity ? 0 : all.length - rows.length;
  // The buttons act only on what one can see: a tick stays when a filter hides its problem.
  const picked = rows.filter((r) => selected.has(r.id) && r.state !== "resolved");

  function set(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  /** `work` for each of them; the ids it worked for, and a line for each that it did not. */
  async function forEach(ids: number[], work: (id: number) => Promise<unknown>) {
    const done: number[] = [];
    const failures: string[] = [];
    for (const id of ids) {
      try {
        await work(id);
        done.push(id);
      } catch (e) {
        failures.push(`#${id}: ${e instanceof ApiError ? e.message : e}`);
      }
    }
    return { done, failures };
  }

  async function bulk(action: "resolve" | "mute") {
    setUndo([]);
    // A muted one stays as it is: 24 h would cut a longer mute, and Undo would lift it.
    const wanted = picked.filter((r) => action === "resolve" || !r.muted).map((r) => r.id);
    const muted = picked.length - wanted.length;
    const { done, failures } = await forEach(wanted, (id) =>
      action === "resolve"
        ? api.post(`/api/incidents/${id}/resolve`)
        : api.post(`/api/incidents/${id}/mute`, { hours: 24 }),
    );
    let said =
      action === "resolve"
        ? `Resolved ${done.length}. What still fails opens again.`
        : `Muted ${done.length}.`;
    if (muted) said += ` ${muted} ${muted === 1 ? "was" : "were"} muted already.`;
    setMsg([said, ...failures].join("\n"));
    if (action === "mute") setUndo(done);
    setSelected(new Set());
    await reload();
  }

  async function unmute() {
    const ids = undo;
    setUndo([]);
    const { done, failures } = await forEach(ids, (id) => api.del(`/api/incidents/${id}/mute`));
    setMsg([`Unmuted ${done.length}.`, ...failures].join("\n"));
    await reload();
  }

  async function older() {
    pages.current.n += 1;
    await reload();
  }

  const select = "h-9 rounded-full border border-border bg-surface-solid px-3 text-sm";
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-2 text-2xl font-semibold tracking-tight">Incidents</h1>
        <select className={select} value={state} onChange={(e) => set("state", e.target.value)} aria-label="State">
          {STATES.map((s) => (
            <option key={s} value={s}>
              {s || "any state"}
            </option>
          ))}
        </select>
        <select className={select} value={severity} onChange={(e) => set("severity", e.target.value)} aria-label="Severity">
          <option value="">any severity</option>
          <option value="critical">critical</option>
          <option value="major">major</option>
          <option value="minor">minor</option>
          <option value="info">info</option>
        </select>
        <input
          className={`${select} w-40`}
          placeholder="service"
          defaultValue={service}
          onKeyDown={(e) => e.key === "Enter" && set("service", e.currentTarget.value.trim())}
          onBlur={(e) => set("service", e.currentTarget.value.trim())}
          aria-label="Service"
        />
        <div className="flex gap-1 rounded-full border border-border bg-surface-2/50 p-1" role="group" aria-label="Time range">
          {Object.keys(RANGES).map((r) => (
            <button
              key={r}
              onClick={() => set("range", r)}
              aria-pressed={range === r}
              className={`rounded-full px-3 py-1 text-sm transition-colors ${range === r ? "bg-accent-soft text-fg shadow-glow" : "text-fg-2 hover:text-fg"}`}
            >
              {r}
            </button>
          ))}
        </div>
        {picked.length > 0 && (
          <div className="ml-auto flex gap-2">
            <Button size="sm" onClick={() => void bulk("resolve")}>
              Resolve {picked.length}
            </Button>
            <Button size="sm" onClick={() => void bulk("mute")}>
              Mute {picked.length} for 24 h
            </Button>
          </div>
        )}
      </div>
      {msg && (
        <div className="flex flex-wrap items-center gap-2">
          <pre role="status" className="min-w-0 text-xs whitespace-pre-wrap text-fg-2">
            {msg}
          </pre>
          {undo.length > 0 && (
            <Button size="sm" onClick={() => void unmute()}>
              Undo
            </Button>
          )}
        </div>
      )}
      {error && <p className="text-bad">{error}</p>}
      {hidden > 0 && (
        <p className="text-xs text-fg-2">
          {data?.infoCut && "At least "}
          <span className="num">{hidden}</span> of severity info {hidden === 1 ? "is" : "are"} hidden.{" "}
          <button className="font-medium text-accent hover:underline" onClick={() => set("severity", "info")}>
            Show {hidden === 1 ? "it" : "them"}
          </button>
        </p>
      )}
      {!data ? (
        <p className="text-fg-2">Loading...</p>
      ) : rows.length === 0 ? (
        <p className="text-fg-2">No incidents match.</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {rows.map((inc) => (
            <li key={inc.id} className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-3 accent-[var(--accent)]"
                aria-label={`Select incident ${inc.id}`}
                checked={picked.includes(inc)}
                disabled={inc.state === "resolved"}
                onChange={(e) => {
                  const next = new Set(selected);
                  if (e.target.checked) next.add(inc.id);
                  else next.delete(inc.id);
                  setSelected(next);
                }}
              />
              <div className="min-w-0 flex-1">
                <IncidentItem inc={inc} />
              </div>
            </li>
          ))}
        </ul>
      )}
      {data?.more && (
        <Button size="sm" className="self-center" onClick={() => void older()}>
          Show older
        </Button>
      )}
    </div>
  );
}
