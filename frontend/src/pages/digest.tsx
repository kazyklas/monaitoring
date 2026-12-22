import { useMemo } from "react";
import { IncidentItem } from "@/components/incident-list";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useLiveQuery } from "@/lib/live";
import type { Digest, IncidentRow } from "@/lib/types";

/** One card per day: what happened, newest day first. */
export function DigestPage() {
  const since = useMemo(() => new Date(Date.now() - 14 * 86400e3).toISOString(), []);
  const { data, error } = useLiveQuery<IncidentRow[]>(
    `/api/incidents?since=${encodeURIComponent(since)}`,
    ["incident"],
  );
  const digests = useLiveQuery<Digest[]>("/api/digests", ["digest"]).data ?? [];
  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;
  const days = new Map<string, IncidentRow[]>();
  for (const inc of data) {
    const day = new Date(inc.opened_at).toLocaleDateString([], {
      weekday: "long",
      month: "short",
      day: "numeric",
    });
    days.set(day, [...(days.get(day) ?? []), inc]);
  }
  return (
    <div className="flex flex-col gap-4">
      {digests.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Daily digests</CardTitle>
            <span className="text-xs text-fg-2">as they were sent</span>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {digests.slice(0, 7).map((d) => (
              <div key={d.id} className="border-b border-border pb-2 last:border-0">
                <div className="flex justify-between gap-2 text-sm font-medium">
                  <span>{d.title}</span>
                  <span className="num text-xs text-fg-2">
                    {new Date(d.ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}
                  </span>
                </div>
                <pre className="mt-1 text-xs whitespace-pre-wrap text-fg-2">{d.body}</pre>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
      <h1 className="text-2xl font-semibold tracking-tight">Digest, last 14 days</h1>
      {days.size === 0 && <p className="text-fg-2">A quiet two weeks: no incidents.</p>}
      {[...days.entries()].map(([day, incs]) => {
        const crit = incs.filter((i) => i.severity === "critical").length;
        return (
          <Card key={day}>
            <CardHeader>
              <CardTitle>{day}</CardTitle>
              <span className="text-xs text-fg-2">
                <span className="num">{incs.length}</span> incident{incs.length === 1 ? "" : "s"}
                {crit > 0 && (
                  <>
                    , <span className="num text-bad">{crit}</span> critical
                  </>
                )}
              </span>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              {incs.map((inc) => (
                <IncidentItem key={inc.id} inc={inc} />
              ))}
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}
