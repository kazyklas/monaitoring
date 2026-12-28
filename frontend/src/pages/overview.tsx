import { AlertTriangle, CheckCircle2, ChevronRight, Clock, Gauge, Server, Siren, XCircle, type LucideIcon } from "lucide-react";
import { Fragment, type ReactNode, useState } from "react";
import { Link } from "react-router";
import { Meter, RadialGauge, UptimeBar } from "@/components/charts";
import { byUrgency, Disks } from "@/components/disks";
import { DrivesCard } from "@/components/drives";
import { Part } from "@/components/errors";
import { BrokenChecks, FailingChannels, SetupHints } from "@/components/failing";
import { WatchingLine } from "@/components/coverage";
import { GraphicsCard } from "@/components/graphics";
import { HistoryLine, HistoryNotice, HistoryProvider, NetworkRow } from "@/components/history";
import { Temperatures } from "@/components/temperatures";
import { PressureValuesRow, SwapMeter } from "@/components/pressure";
import { IncidentItem } from "@/components/incident-list";
import { OpenLinkButton } from "@/components/links";
import { JobsCard } from "@/components/jobs";
import { StatusMark } from "@/components/status";
import { UpsCard } from "@/components/ups";
import { UsageList } from "@/components/usage";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ago, bytes, clock, duration, ms, pct } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { ImagesReport, Overview, Service, Vitals } from "@/lib/types";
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
    <div className="flex flex-col gap-5">
      <Part>
        <SetupHints hints={data.hints} />
      </Part>
      <Part>
        <FailingChannels failing={data.failing} />
      </Part>
      <Part>
        <BrokenChecks checks={data.checks} />
      </Part>
      <Part>
        <Hero data={data} />
      </Part>
      <Part>
        <UpsCard ups={data.ups ?? []} />
      </Part>
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-5">
          {data.incidents.length > 0 && (
            <section className="xl:hidden">
              <Part>
                <OpenIncidents data={data} />
              </Part>
            </section>
          )}
          <Card>
            <CardHeader>
              <CardTitle>Services</CardTitle>
              {down > 0 && (
                <span className="rounded-full bg-bad/10 px-2.5 py-1 text-xs text-bad">
                  <span className="num">{down}</span> down
                </span>
              )}
            </CardHeader>
            <CardContent>
              <ServiceGrid services={data.services} problems={data.open_count > 0} />
            </CardContent>
          </Card>
          <Part>
            <GraphicsCard gpus={data.vitals?.gpus ?? []} />
          </Part>
          <Part>
            <DrivesCard />
          </Part>
          <Part>
            <JobsCard />
          </Part>
        </div>
        <div className="flex flex-col gap-5">
          {data.incidents.length > 0 && (
            <section className="hidden xl:block">
              <Part>
                <OpenIncidents data={data} />
              </Part>
            </section>
          )}
          <Part>
            <HostPanel vitals={data.vitals} host={data.host} restart={data.restart} support={data.support} updates={data.updates} />
          </Part>
          <Part>
            <ImagesCard />
          </Part>
          {!data.diagnosis_enabled && (
            <p className="px-1 text-xs text-fg-2">
              AI diagnosis is off: set <code className="num">models.default</code> in the config.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

const SHOWN = 24;
const DOCS = "https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/";

/** The tiles come ordered by group, so each group is one stretch; "" is those without. */
function grouped(services: Service[]): [string, Service[]][] {
  const out: [string, Service[]][] = [];
  for (const s of services) {
    const group = s.group ?? "";
    const last = out[out.length - 1];
    if (last && last[0] === group) last[1].push(s);
    else out.push([group, [s]]);
  }
  return out;
}

/** The tiles come ordered, the good ones last within a group. Only good ones are folded. */
function ServiceGrid({ services, problems }: { services: Service[]; problems: boolean }) {
  const [all, setAll] = useState(false);
  const good = services.filter((s) => s.status === "ok");
  const folded = new Set(good.slice(SHOWN).map((s) => s.key));
  if (services.length === 0) {
    return (
      <div className="flex flex-col gap-1.5 text-sm text-fg-2">
        <p className="text-fg">
          {problems ? "No service or website has a problem right now." : "Nothing has a problem right now."}
        </p>
        <p>
          Websites that you add under <code className="num">probes:</code> get a tile here (
          <a href={`${DOCS}#cfg-probes`} target="_blank" rel="noopener noreferrer" className="font-medium text-accent hover:underline">
            how to add one
          </a>
          ).
        </p>
        <Link to="/settings#watching" className="font-medium text-accent hover:underline">
          What is watched
        </Link>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-3">
      {grouped(services.filter((s) => all || !folded.has(s.key))).map(([group, tiles]) => (
        <Fragment key={group}>
          {group && <h3 className="mt-2 text-sm font-medium break-words text-fg-2">{group}</h3>}
          <div className="grid grid-cols-[repeat(auto-fill,minmax(220px,1fr))] gap-3">
            {tiles.map((s) => (
              <Part key={s.key}>
                <ServiceTile s={s} />
              </Part>
            ))}
          </div>
        </Fragment>
      ))}
      {folded.size > 0 && (
        <Button size="sm" className="self-start" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${services.length}`}
        </Button>
      )}
    </div>
  );
}

// No alarm is there for a busy processor: never red.
const CPU_LIMITS = { warn: 90, bad: 101 };

/** Red where the alarm is, yellow 10 points below; without an alarm never red. */
function memoryLimits(v: Vitals) {
  const limit = v.memory_limit_percent;
  return { warn: (limit ?? 100) - 10, bad: limit ?? 101 };
}

function Hero({ data }: { data: Overview }) {
  const ok = data.status === "ok";
  // Nothing is open, but a box above says that something is not watched or does not arrive.
  const look = ok && !!(data.checks?.length || data.failing?.length || data.hints?.length);
  const worst = data.incidents.find((i) => i.id === data.headline_id) ?? data.incidents[0];
  const Icon = look ? AlertTriangle : ok ? CheckCircle2 : XCircle;
  const v = data.vitals;
  const withUptime = data.services.filter((s) => s.uptime_24h != null);
  const avgUptime = withUptime.length
    ? withUptime.reduce((a, s) => a + (s.uptime_24h ?? 0), 0) / withUptime.length
    : null;
  const withLatency = data.services.filter((s) => s.latency_ms != null);
  const avgLatency = withLatency.length
    ? withLatency.reduce((a, s) => a + (s.latency_ms ?? 0), 0) / withLatency.length
    : null;
  // Only what has a check of its own can be OK; a disk or a service is listed while it fails.
  const checked = data.services.filter((s) => s.own_check);
  const healthy = checked.filter((s) => s.status === "ok").length;

  const status = (
    <div
      className={cn(
        "status-mark group flex items-start gap-3 rounded-2xl border p-4 transition-colors",
        look
          ? "border-warn/40 bg-warn/10"
          : ok
            ? "border-ok/25 bg-ok/[0.07]"
            : "border-bad/40 bg-bad/10 hover:bg-bad/15",
      )}
    >
      <span
        className={cn(
          "grid size-10 shrink-0 place-items-center rounded-xl",
          look ? "bg-warn/15 text-warn" : ok ? "bg-ok/15 text-ok" : "bg-bad/15 text-bad",
        )}
      >
        <Icon className="size-5" aria-hidden />
      </span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold">
          {look
            ? "No open incidents, but monaitoring needs a look"
            : ok
              ? "All systems operational"
              : `${data.open_count} open incident${data.open_count === 1 ? "" : "s"}`}
        </div>
        {!ok && data.headline ? (
          <div className="mt-0.5 line-clamp-2 text-sm">
            {/* A title begins with its source already. */}
            {worst?.affected[0] && !data.headline.startsWith(`${worst.affected[0]}:`) && (
              <span className="font-medium">{worst.affected[0]}: </span>
            )}
            {data.headline}
          </div>
        ) : (
          <div className="text-sm text-fg-2">{look ? "See the box above." : "Nothing is failing right now."}</div>
        )}
      </div>
      {!ok && worst && (
        <ChevronRight className="mt-2 size-4 shrink-0 text-fg-2 group-hover:text-fg" aria-hidden />
      )}
    </div>
  );

  const firstDisk = v ? byUrgency(v.disks)[0] : undefined;
  return (
    <Card className="relative overflow-hidden">
      <div
        aria-hidden
        className="pointer-events-none absolute -top-24 -right-24 size-72 rounded-full bg-accent/10 blur-3xl"
      />
      <div className="relative grid grid-cols-1 gap-6 p-5 lg:grid-cols-[minmax(0,1fr)_auto] lg:p-6">
        <div className="flex min-w-0 flex-col gap-5">
          <div>
            <div className="flex items-center gap-2 text-xs text-fg-2">
              <Server className="size-3.5" aria-hidden />
              <span className="min-w-0">{data.host}</span>
              <span className="text-fg-2/50">·</span>
              <span className="num shrink-0">v{data.version}</span>
            </div>
            <h1 className="mt-1 text-3xl font-semibold tracking-tight">Overview</h1>
          </div>
          {!ok && worst ? <Link to={`/incidents/${worst.id}`}>{status}</Link> : status}
          <QuietLines data={data} />
          <Part>
            <WatchingLine />
          </Part>
          <div className={cn("grid grid-cols-2 gap-3", checked.length > 0 ? "sm:grid-cols-4" : "sm:grid-cols-3")}>
            {checked.length > 0 && (
              <Kpi
                icon={Server}
                label="Checks OK"
                value={
                  <>
                    {healthy}
                    <span className="text-fg-2">/{checked.length}</span>
                  </>
                }
              />
            )}
            <Kpi
              icon={Siren}
              label="Open incidents"
              value={data.open_count}
              tone={data.open_count > 0 ? "bad" : undefined}
            />
            <Kpi
              icon={Gauge}
              label="Uptime 24h"
              value={avgUptime == null ? "-" : pct(avgUptime, avgUptime < 100 ? 1 : 0)}
            />
            <Kpi icon={Clock} label="Avg latency" value={avgLatency == null ? "-" : ms(avgLatency)} />
          </div>
        </div>
        {v && (
          <div className="flex flex-wrap items-start justify-center gap-2 rounded-2xl border border-border bg-bg/30 p-3 sm:items-center sm:gap-6 sm:p-4">
            <RadialGauge
              label="CPU"
              value={v.cpu_percent}
              {...CPU_LIMITS}
              sub={v.load ? `load ${v.load[0].toFixed(2)}` : `${v.cpu_count} cores`}
            />
            <RadialGauge
              label="Memory"
              value={v.memory_percent}
              {...memoryLimits(v)}
              sub={v.memory_used_bytes != null ? bytes(v.memory_used_bytes) : undefined}
            />
            {firstDisk && (
              <RadialGauge
                label="Disk"
                value={firstDisk.percent}
                // Room for one line: when something is wrong, which disk it is matters most.
                sub={firstDisk.problem ? firstDisk.path : `${bytes(firstDisk.free_bytes)} free · ${firstDisk.path}`}
                problem={!!firstDisk.problem}
              />
            )}
          </div>
        )}
      </div>
    </Card>
  );
}

/** What sends no message: log errors of severity info, and the learning time. */
function QuietLines({ data }: { data: Overview }) {
  const sources = data.quiet_log_sources ?? 0;
  const until = data.log_learning_until;
  if (!sources && !until) return null;
  return (
    <div className="-mt-3 flex min-w-0 flex-col gap-1 px-1 text-xs break-words text-fg-2">
      {sources > 0 && (
        <p>
          Errors from <span className="num">{sources}</span> source{sources === 1 ? "" : "s"} in the
          system log are not counted here.{" "}
          <Link to="/incidents?severity=info&range=all" className="font-medium text-accent hover:underline">
            Show them
          </Link>
        </p>
      )}
      {until && (
        <p>
          Learning what is usual in the system log until {clock(until)}. Until then, the number of
          errors alone sends no message.
        </p>
      )}
    </div>
  );
}

function Kpi({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: LucideIcon;
  label: string;
  value: ReactNode;
  tone?: "bad";
}) {
  return (
    <div className="rounded-xl border border-border bg-bg/30 px-3.5 py-3">
      <div className="flex items-center gap-1.5 text-xs text-fg-2">
        <Icon className="size-3.5" aria-hidden />
        {label}
      </div>
      <div className={cn("num mt-1 text-2xl font-semibold tracking-tight", tone === "bad" && "text-bad")}>
        {value}
      </div>
    </div>
  );
}

function OpenIncidents({ data }: { data: Overview }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Open incidents</CardTitle>
        <Link to="/incidents" className="text-xs font-medium text-accent hover:underline">
          View all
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
  const link = s.links[0];
  // The whole tile opens the detail page through the name's link, stretched over the tile
  // (::after), so the "open" button can sit inside it without nesting one <a> in another.
  return (
    <div
      className={cn(
        "group relative flex flex-col gap-2.5 rounded-xl border bg-bg/40 p-3.5 transition-all focus-within:border-accent/60 hover:-translate-y-px hover:bg-surface-2/50",
        s.status === "down"
          ? "border-bad/40 shadow-[0_0_24px_-8px_var(--bad)]"
          : "border-border hover:border-fg-2/30",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <Link
          to={`/services/${encodeURIComponent(s.key)}`}
          className="truncate font-medium outline-none after:absolute after:inset-0 after:rounded-xl after:content-['']"
          title={s.name}
        >
          {s.name}
        </Link>
        <StatusMark status={s.status} showLabel={s.status !== "ok"} />
      </div>
      <div className="flex items-end justify-between gap-2">
        <span className="flex items-center gap-1">
          <span className="rounded-full bg-surface-2/70 px-2 py-0.5 text-[11px] text-fg-2">{s.kind}</span>
          {link && <OpenLinkButton link={link} name={s.name} />}
        </span>
        <span className="text-right">
          {s.status === "unknown" && s.own_check ? (
            <span className="block text-[11px] text-fg-2">
              {s.last_checked ? `checked ${ago(s.last_checked)}` : "not checked yet"}
            </span>
          ) : s.latency_ms != null && (
            <span className="num block text-base leading-tight font-semibold">{ms(s.latency_ms)}</span>
          )}
          {s.uptime_24h != null && (
            <span className="num block text-[11px] text-fg-2">
              {pct(s.uptime_24h, s.uptime_24h < 100 ? 1 : 0)} up
            </span>
          )}
        </span>
      </div>
      {s.buckets.length > 0 && (
        // The bar sits above the stretched link (for its hover tips), so it links on its own.
        <Link to={`/services/${encodeURIComponent(s.key)}`} tabIndex={-1} aria-hidden className="block">
          <UptimeBar buckets={s.buckets} height={18} />
        </Link>
      )}
    </div>
  );
}

function HostPanel({
  vitals,
  host,
  restart,
  support,
  updates,
}: {
  vitals: Vitals | null;
  host: string;
  restart?: string;
  support?: string;
  updates?: string;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Host</CardTitle>
        <span className="truncate text-xs text-fg-2" title={host}>{host}</span>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {!vitals ? (
          <p className="text-sm text-fg-2">Collecting...</p>
        ) : (
          <HistoryProvider>
            <HistoryNotice />
            <div className="min-w-0">
              <Meter
                label="CPU"
                value={vitals.cpu_percent}
                {...CPU_LIMITS}
                sub={
                  vitals.load
                    ? `load ${vitals.load.map((l) => l.toFixed(2)).join(" ")} · ${vitals.cpu_count} cores`
                    : undefined
                }
              />
              <HistoryLine k="cpu" now={vitals.cpu_percent} />
              <HistoryLine k="load" now={vitals.load?.[0]} caption="Load" atLeast={vitals.cpu_count} />
            </div>
            <div className="min-w-0">
              <Meter
                label="Memory"
                value={vitals.memory_percent}
                {...memoryLimits(vitals)}
                sub={`${bytes(vitals.memory_used_bytes)} of ${bytes(vitals.memory_total_bytes)}`}
              />
              <HistoryLine k="memory" now={vitals.memory_percent} />
            </div>
            <Part>
              <SwapMeter vitals={vitals} />
              <PressureValuesRow pressure={vitals.pressure} />
              <NetworkRow net={vitals.net} />
            </Part>
            <Part>
              <Temperatures sensors={vitals.sensors ?? []} fans={vitals.fans ?? []} />
            </Part>
            <Part>
              <UsageList />
            </Part>
            <Part>
              <Disks disks={vitals.disks} />
            </Part>
            {(vitals.disk_problems ?? []).map((p) => (
              <div key={p.path} className="min-w-0 text-xs break-words text-fg-2">
                <div>Disk {p.path}</div>
                <div className={cn("mt-0.5", p.kind !== "waiting" && "text-bad")}>{p.reason}</div>
              </div>
            ))}
            <dl className="grid grid-cols-2 gap-2 text-xs">
              {vitals.uptime_s != null && (
                <div className="rounded-xl border border-border bg-bg/30 px-3 py-2">
                  <dt className="text-fg-2">Up for</dt>
                  <dd className="num mt-0.5 text-sm text-fg">
                    {duration(new Date(Date.now() - vitals.uptime_s * 1000).toISOString())}
                  </dd>
                </div>
              )}
              {vitals.last_switch && (
                <div className="rounded-xl border border-border bg-bg/30 px-3 py-2">
                  <dt className="text-fg-2">Last NixOS switch</dt>
                  <dd className="num mt-0.5 text-sm text-fg">{ago(vitals.last_switch)}</dd>
                </div>
              )}
            </dl>
            {[restart, updates, support].filter(Boolean).map((line) => (
              <p
                key={line}
                className="min-w-0 rounded-xl border border-warn/30 bg-warn/10 px-3 py-2 text-xs break-words"
              >
                {line}
              </p>
            ))}
          </HistoryProvider>
        )}
      </CardContent>
    </Card>
  );
}

function ImagesCard() {
  const { data } = useLiveQuery<ImagesReport>("/api/images", ["images"]);
  if (!data?.enabled) return null;
  // A tag that moved, or a version tag with a newer version: either way, something to pull.
  const updates = data.images.filter(
    (r) => r.status === "update_available" || r.newer != null || r.newer_major != null,
  ).length;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Images</CardTitle>
        <Link to="/images" className="text-xs font-medium text-accent hover:underline">
          View all
        </Link>
      </CardHeader>
      <CardContent>
        {data.error ? (
          <p className="text-sm text-bad">{data.error}</p>
        ) : (
          <dl className="grid grid-cols-3 gap-2 text-xs">
            <div className="rounded-xl border border-border bg-bg/30 px-3 py-2">
              <dt className="text-fg-2">Images</dt>
              <dd className="num mt-0.5 text-sm text-fg">{data.images.length}</dd>
            </div>
            <div className="rounded-xl border border-border bg-bg/30 px-3 py-2">
              <dt className="text-fg-2">Updates</dt>
              <dd className={cn("num mt-0.5 text-sm", updates > 0 ? "text-warn" : "text-fg")}>
                {data.registry_check ? updates : "-"}
              </dd>
            </div>
            <div className="rounded-xl border border-border bg-bg/30 px-3 py-2">
              <dt className="text-fg-2">Recreate</dt>
              <dd className={cn("num mt-0.5 text-sm", data.recreate_count > 0 ? "text-warn" : "text-fg")}>
                {data.recreate_count}
              </dd>
            </div>
          </dl>
        )}
      </CardContent>
    </Card>
  );
}
