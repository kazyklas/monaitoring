import { CheckCircle2, XCircle } from "lucide-react";
import { Link } from "react-router";
import { UptimeBar, Meter } from "@/components/charts";
import { IncidentItem } from "@/components/incident-list";
import { StatusMark } from "@/components/status";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ago, bytes, duration, ms, pct } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { Overview, Service, Vitals } from "@/lib/types";
import { cn } from "@/lib/utils";

export function OverviewPage() {
  const { data, error } = useLiveQuery<Overview>("/api/overview", [
    "signal",
    "incident",
    "diagnosis",
    "vitals",
    "services",
  ]);
  if (error && !data) return <p className="text-bad">Cannot reach monaitoring: {error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;

  const down = data.services.filter((s) => s.status === "down").length;
  return (
    <div className="flex flex-col gap-4">
      <Banner data={data} />
      <div className="grid gap-4 lg:grid-cols-[1fr_340px]">
        <div className="flex min-w-0 flex-col gap-4">
          {data.incidents.length > 0 && (
            <section aria-labelledby="open-h" className="lg:hidden">
              <OpenIncidents data={data} />
            </section>
          )}
          <Card>
            <CardHeader>
              <CardTitle>Services</CardTitle>
              <span className="text-xs text-fg-2">
                <span className="num">{data.services.length}</span> watched
                {down > 0 && (
                  <>
                    {" "}· <span className="num text-bad">{down}</span> down
                  </>
                )}
              </span>
            </CardHeader>
            <CardContent>
              {data.services.length === 0 ? (
                <p className="text-sm text-fg-2">
                  Nothing watched yet. Add <code className="num">probes:</code> to the config, or
                  wait for systemd to report a unit.
                </p>
              ) : (
                <div className="grid grid-cols-[repeat(auto-fill,minmax(180px,1fr))] gap-2">
                  {data.services.map((s) => (
                    <ServiceTile key={s.key} s={s} />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
        <div className="flex flex-col gap-4">
          {data.incidents.length > 0 && (
            <section className="hidden lg:block">
              <OpenIncidents data={data} />
            </section>
          )}
          <HostPanel vitals={data.vitals} host={data.host} />
          {!data.diagnosis_enabled && (
            <p className="text-xs text-fg-2">
              AI diagnosis is off: set <code className="num">models.default</code> in the config.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function Banner({ data }: { data: Overview }) {
  const ok = data.status === "ok";
  const first = data.incidents[0];
  const Icon = ok ? CheckCircle2 : XCircle;
  const body = (
    <div
      className={cn(
        "status-mark flex items-start gap-3 rounded-lg border px-4 py-3",
        ok ? "border-ok/40 bg-ok/5" : "border-bad/50 bg-bad/10",
      )}
    >
      <Icon className={cn("mt-0.5 size-5 shrink-0", ok ? "text-ok" : "text-bad")} aria-hidden />
      <div className="min-w-0">
        <div className="font-semibold">
          {ok
            ? "All good"
            : `${data.open_count} open incident${data.open_count === 1 ? "" : "s"}`}
          <span className="ml-2 text-sm font-normal text-fg-2">{data.host}</span>
        </div>
        {!ok && data.headline && (
          <div className="mt-0.5 text-sm">
            {first?.affected[0] && <span className="font-medium">{first.affected[0]}: </span>}
            {data.headline}
          </div>
        )}
        {ok && <div className="text-sm text-fg-2">Nothing is failing right now.</div>}
      </div>
    </div>
  );
  return !ok && first ? <Link to={`/incidents/${first.id}`}>{body}</Link> : body;
}

function OpenIncidents({ data }: { data: Overview }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Open incidents</CardTitle>
        <Link to="/incidents" className="text-xs text-accent hover:underline">
          all incidents
        </Link>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {data.incidents.map((inc) => (
          <IncidentItem key={inc.id} inc={inc} />
        ))}
      </CardContent>
    </Card>
  );
}

function ServiceTile({ s }: { s: Service }) {
  return (
    <Link
      to={`/services/${encodeURIComponent(s.key)}`}
      className={cn(
        "flex flex-col gap-1.5 rounded-md border bg-bg px-2.5 py-2 hover:border-fg-2/40",
        s.status === "down" ? "border-bad/50" : "border-border",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-sm font-medium" title={s.name}>
          {s.name}
        </span>
        <StatusMark status={s.status} showLabel={s.status !== "ok"} />
      </div>
      <div className="flex justify-between text-xs text-fg-2">
        <span>{s.kind}</span>
        <span className="num">
          {s.latency_ms != null && ms(s.latency_ms)}
          {s.uptime_24h != null && ` · ${pct(s.uptime_24h, s.uptime_24h < 100 ? 1 : 0)}`}
        </span>
      </div>
      {s.buckets.length > 0 && <UptimeBar buckets={s.buckets} height={14} />}
    </Link>
  );
}

function HostPanel({ vitals, host }: { vitals: Vitals | null; host: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Host</CardTitle>
        <span className="text-xs text-fg-2">{host}</span>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {!vitals ? (
          <p className="text-sm text-fg-2">Collecting...</p>
        ) : (
          <>
            <Meter
              label="CPU"
              value={vitals.cpu_percent}
              sub={
                vitals.load
                  ? `load ${vitals.load.map((l) => l.toFixed(2)).join(" ")} · ${vitals.cpu_count} cores`
                  : undefined
              }
            />
            <Meter
              label="Memory"
              value={vitals.memory_percent}
              sub={`${bytes(vitals.memory_used_bytes)} of ${bytes(vitals.memory_total_bytes)}`}
            />
            {vitals.disks.map((d) => (
              <Meter
                key={d.path}
                label={`Disk ${d.path}`}
                value={d.percent}
                sub={`${bytes(d.used_bytes)} of ${bytes(d.total_bytes)}`}
              />
            ))}
            {vitals.gpus.map((g, i) => (
              <div key={i} className="flex flex-col gap-3">
                <Meter
                  label={`GPU temp${vitals.gpus.length > 1 ? ` ${i}` : ""}`}
                  value={g.temperature_c}
                  display={g.temperature_c != null ? `${g.temperature_c} °C` : "-"}
                  warn={75}
                  bad={85}
                  sub={g.name}
                />
                <Meter
                  label="VRAM"
                  value={
                    g.memory_used_mb != null && g.memory_total_mb
                      ? (100 * g.memory_used_mb) / g.memory_total_mb
                      : null
                  }
                  sub={
                    g.memory_used_mb != null
                      ? `${bytes(g.memory_used_mb * 2 ** 20)} of ${bytes((g.memory_total_mb ?? 0) * 2 ** 20)}`
                      : undefined
                  }
                />
              </div>
            ))}
            <dl className="grid grid-cols-2 gap-x-2 gap-y-1 border-t border-border pt-2 text-xs">
              {vitals.uptime_s != null && (
                <>
                  <dt className="text-fg-2">Up for</dt>
                  <dd className="num text-right">
                    {duration(new Date(Date.now() - vitals.uptime_s * 1000).toISOString())}
                  </dd>
                </>
              )}
              {vitals.last_switch && (
                <>
                  <dt className="text-fg-2">Last NixOS switch</dt>
                  <dd className="num text-right">{ago(vitals.last_switch)}</dd>
                </>
              )}
            </dl>
          </>
        )}
      </CardContent>
    </Card>
  );
}
