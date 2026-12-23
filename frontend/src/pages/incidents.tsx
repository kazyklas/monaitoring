import { useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { IncidentItem } from "@/components/incident-list";
import { Button } from "@/components/ui/button";
import { api, ApiError } from "@/lib/api";
import { useLiveQuery } from "@/lib/live";
import type { IncidentRow, Severity } from "@/lib/types";

const STATES = ["", "open", "diagnosed", "recovered", "resolved"] as const;
const RANGES: Record<string, number | null> = { "24h": 1, "7d": 7, "30d": 30, all: null };

export function IncidentsPage() {
  const [params, setParams] = useSearchParams();
  const state = params.get("state") ?? "";
  const service = params.get("service") ?? "";
  const severity = (params.get("severity") ?? "") as Severity | "";
  const range = params.get("range") ?? "7d";
  const since = useMemo(() => {
    const days = RANGES[range];
    return days ? new Date(Date.now() - days * 86400e3).toISOString() : null;
  }, [range]);
  const query = new URLSearchParams();
  if (state) query.set("state", state);
  if (service) query.set("service", service);
  if (since) query.set("since", since);
  const { data, error, reload } = useLiveQuery<IncidentRow[]>(`/api/incidents?${query}`, [
    "incident",
    "diagnosis",
  ]);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);

  // Severity info is mostly known log noise: shown only when chosen.
  const rows = (data ?? []).filter((r) => (severity ? r.severity === severity : r.severity !== "info"));
  const hidden = severity ? 0 : (data ?? []).length - rows.length;

  function set(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  async function bulk(action: "resolve" | "mute") {
    const failures: string[] = [];
    for (const id of selected) {
      try {
        if (action === "resolve") await api.post(`/api/incidents/${id}/resolve`);
        else await api.post(`/api/incidents/${id}/mute`, { hours: 24 });
      } catch (e) {
        failures.push(`#${id}: ${e instanceof ApiError ? e.message : e}`);
      }
    }
    setMsg(failures.length ? failures.join("\n") : `${action === "resolve" ? "Resolved" : "Muted"} ${selected.size}.`);
    setSelected(new Set());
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
        {selected.size > 0 && (
          <div className="ml-auto flex gap-2">
            <Button size="sm" onClick={() => void bulk("resolve")}>
              Resolve {selected.size}
            </Button>
            <Button size="sm" onClick={() => void bulk("mute")}>
              Mute {selected.size} for 24 h
            </Button>
          </div>
        )}
      </div>
      {msg && <pre className="text-xs whitespace-pre-wrap text-fg-2">{msg}</pre>}
      {error && <p className="text-bad">{error}</p>}
      {hidden > 0 && (
        <p className="text-xs text-fg-2">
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
                checked={selected.has(inc.id)}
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
    </div>
  );
}
