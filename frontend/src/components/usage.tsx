import { useCallback, useEffect, useState } from "react";
import { Tabs } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { bytes } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { UsageEntry, UsageReport } from "@/lib/types";

const FIRST = 5;
type By = "memory" | "cpu";

/** Read while the page is looked at: when it opens, and with every `vitals` event. */
function useUsage() {
  const [data, setData] = useState<UsageReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    if (document.hidden) return;
    try {
      setData(await api.get<UsageReport>("/api/usage"));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);
  useEffect(() => {
    void load();
    document.addEventListener("visibilitychange", load);
    return () => document.removeEventListener("visibilitychange", load);
  }, [load]);
  useLive((kind) => {
    if (kind === "vitals" || kind === "resync") void load();
  });
  return { data, error };
}

function value(entry: UsageEntry, by: By) {
  return (by === "memory" ? entry.memory : entry.cpu) ?? 0;
}

export function UsageList() {
  const { data, error } = useUsage();
  const [by, setBy] = useState<By>("memory");
  const [all, setAll] = useState(false);
  // The same limits as the server: less than this would be shown as nothing.
  const least = by === "memory" ? 2 ** 20 : 0.05;
  const rows = (data?.entries ?? [])
    .filter((e) => value(e, by) >= least)
    .sort((a, b) => value(b, by) - value(a, by));
  const shown = all ? rows : rows.slice(0, FIRST);

  let empty: string | null = null;
  if (!data) empty = error ? `Cannot read this: ${error}. Reload the page to try again.` : "Reading...";
  else if (data.reason) empty = data.reason;
  else if (rows.length === 0)
    empty =
      by === "memory"
        ? "The memory of each service is not known here. Turn on memory accounting in systemd."
        : "No service or container uses a noticeable share of the processor right now.";

  return (
    <section aria-label="What uses it" className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium">What uses it</h3>
        <Tabs
          value={by}
          onChange={setBy}
          items={[
            { value: "memory", label: "Memory" },
            { value: "cpu", label: "Processor" },
          ]}
        />
      </div>
      {empty ? (
        <p className="text-sm break-words text-fg-2">{empty}</p>
      ) : (
        <ul className="flex flex-col gap-1.5">
          {shown.map((e) => (
            <li key={e.name} className="text-xs">
              <div className="flex items-start justify-between gap-3">
                <span className="min-w-0 [overflow-wrap:anywhere]">{e.name}</span>
                <span className="num shrink-0 whitespace-nowrap">
                  {by === "memory"
                    ? bytes(e.memory)
                    : `${(e.cpu ?? 0).toFixed(1)} of ${data!.processors} processors`}
                </span>
              </div>
              {by === "memory" && !!e.cache && (
                <div className="num text-right text-fg-2">+ {bytes(e.cache)} file cache</div>
              )}
            </li>
          ))}
        </ul>
      )}
      {!empty && rows.length > FIRST && (
        <button
          type="button"
          onClick={() => setAll(!all)}
          className="self-start text-xs font-medium text-accent hover:underline"
        >
          {all ? "Show less" : `Show all ${rows.length}`}
        </button>
      )}
    </section>
  );
}
