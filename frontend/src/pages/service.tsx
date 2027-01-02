import { BellOff, ExternalLink } from "lucide-react";
import { Fragment, useState } from "react";
import { useLocation } from "react-router";
import { LatencyChart, UptimeBar } from "@/components/charts";
import { NotFound, Part } from "@/components/errors";
import { MemoryCard } from "@/components/history";
import { IncidentItem } from "@/components/incident-list";
import { linkLabel, linkSource, safeHref } from "@/components/links";
import { StatusMark } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table } from "@/components/ui/table";
import { api } from "@/lib/api";
import { clock, full, ms, pct } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import { serviceName } from "@/lib/service-path";
import type { ServiceDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

export function ServicePage() {
  const key = serviceName(useLocation().pathname);
  const { data, error, status, reload } = useLiveQuery<ServiceDetail>(
    key ? `/api/services/${encodeURIComponent(key)}` : null,
    ["signal", "incident"],
  );
  const [msg, setMsg] = useState<string | null>(null);
  if (!key || (!data && status === 404 && error === "no such service")) {
    return (
      <NotFound title="Service not found">
        {key && `monaitoring knows no service called "${key}".`}
      </NotFound>
    );
  }
  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;
  const s = data.service;

  async function mute(forever = false) {
    if (forever && !window.confirm(`Never notify about ${s.name} again?`)) return;
    try {
      await api.post("/api/mutes", forever ? { key: s.key, forever: true } : { key: s.key, hours: 24 });
      setMsg(forever ? "Muted until you clear it in Settings." : "Muted for 24 h.");
      await reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{s.name}</h1>
        <StatusMark
          status={s.status}
          label={s.status === "ok" && !s.own_check ? "No open problem" : undefined}
        />
        <span className="text-xs text-fg-2">
          {s.kind} · <span className="num">{s.key}</span>
        </span>
        {s.url && <span className="num min-w-0 text-xs text-fg-2 sm:truncate">{s.url}</span>}
        <Button
          size="sm"
          className="ml-auto"
          title="No messages for 24 hours, unless it becomes critical. Not for a problem that is critical already."
          onClick={() => void mute()}
          disabled={s.status === "muted"}
        >
          <BellOff /> Mute 24 h
        </Button>
        <Button size="sm" onClick={() => void mute(true)} disabled={s.status === "muted"}>
          <BellOff /> Mute forever
        </Button>
      </div>
      {msg && <p className="text-sm text-fg-2">{msg}</p>}
      {s.restarts_24h != null && (
        <p className="text-sm text-fg-2">
          Automatic restarts by systemd in the last 24 h: <span className="num text-fg">{s.restarts_24h}</span>
        </p>
      )}

      {s.links.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Open</CardTitle>
            <span className="text-xs text-fg-2">opens in a new tab</span>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2">
              {s.links.map((link) => {
                const href = safeHref(link.url);
                return (
                  <li key={link.url} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    {href ? (
                      <a
                        href={href}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="num inline-flex min-w-0 items-center gap-1.5 break-all text-sm font-medium text-accent hover:underline"
                      >
                        <ExternalLink className="size-3.5 shrink-0" aria-hidden />
                        {linkLabel(link.url)}
                      </a>
                    ) : (
                      <span className="num break-all text-sm text-fg-2">{link.url}</span>
                    )}
                    <span className="rounded-full bg-surface-2/70 px-2 py-0.5 text-[11px] text-fg-2">
                      {linkSource(link)}
                    </span>
                  </li>
                );
              })}
            </ul>
          </CardContent>
        </Card>
      )}

      {s.kind === "probe" && (
        <Part>
          <History data={data} />
        </Part>
      )}

      {data.memory_key && (
        <Part>
          <MemoryCard key={data.memory_key} k={data.memory_key} />
        </Part>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {s.kind === "probe" && (
          <Card>
            <CardHeader>
              <CardTitle>Recent checks</CardTitle>
            </CardHeader>
            <CardContent>
              <Table className="text-xs">
                <thead className="text-left text-fg-2">
                  <tr>
                    <th className="py-1 font-normal">Time</th>
                    <th className="font-normal">Result</th>
                    <th className="px-2 font-normal">Status</th>
                    <th className="text-right font-normal">Latency</th>
                  </tr>
                </thead>
                <tbody className="num">
                  {data.probes.slice(0, 30).map((p) => (
                    <Fragment key={p.ts}>
                      <tr className="border-t border-border">
                        <td className="py-1 pr-2 max-sm:w-18 sm:whitespace-nowrap" title={full(p.ts)}>
                          {clock(p.ts)}
                        </td>
                        <td>
                          <StatusMark status={p.ok ? "ok" : "down"} />
                          {p.error && (
                            <span className="ml-1 text-fg-2 wrap-anywhere max-sm:hidden">{p.error}</span>
                          )}
                        </td>
                        <td className="px-2 whitespace-nowrap">{p.status_code ?? "-"}</td>
                        <td className="text-right whitespace-nowrap">{ms(p.latency_ms)}</td>
                      </tr>
                      {p.error && ( // on a phone the columns leave no room for it
                        <tr className="sm:hidden">
                          <td colSpan={4} className="pb-1 text-fg-2 wrap-anywhere">
                            {p.error}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </Table>
            </CardContent>
          </Card>
        )}
        <Card>
          <CardHeader>
            <CardTitle>Incidents</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {data.incidents.length === 0 ? (
              <p className="text-sm text-fg-2">None recorded.</p>
            ) : (
              data.incidents.map((inc) => <IncidentItem key={inc.id} inc={inc} />)
            )}
          </CardContent>
        </Card>
        {data.logs && (
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Logs, last 200 lines</CardTitle>
              <span className="text-xs text-fg-2">redacted</span>
            </CardHeader>
            <CardContent>
              <pre className="num max-h-[480px] overflow-auto rounded-xl border border-border bg-bg/50 p-3 text-xs">
                {data.logs.map((ln, i) => (
                  <div key={i} className={cn("whitespace-pre-wrap wrap-anywhere", /error|fail/i.test(ln) && "text-bad")}>
                    {ln}
                  </div>
                ))}
              </pre>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

function History({ data }: { data: ServiceDetail }) {
  const checks = data.daily.reduce((a, b) => a + b.checks, 0);
  const ok = data.daily.reduce((a, b) => a + b.ok, 0);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Last 30 days</CardTitle>
        <span className="text-xs text-fg-2">
          uptime <span className="num text-fg">{checks ? pct((100 * ok) / checks, 2) : "-"}</span>
        </span>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div>
          <div className="mb-1 text-xs text-fg-2">Uptime per day</div>
          <UptimeBar buckets={data.daily} height={28} daily />
        </div>
        <div>
          <div className="mb-1 text-xs text-fg-2">Average latency per day</div>
          <LatencyChart
            points={data.daily.map((b) => ({
              t: b.start,
              v: b.avg_latency_ms,
              label: new Date(b.start).toLocaleDateString([], { month: "short", day: "numeric" }),
            }))}
          />
        </div>
        <div>
          <div className="mb-1 text-xs text-fg-2">Last 24 hours</div>
          <UptimeBar buckets={data.service.buckets} height={20} />
        </div>
      </CardContent>
    </Card>
  );
}
