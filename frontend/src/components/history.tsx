// The history of the values of the host: small lines, a larger chart, and the card on the
// page of a problem. Read when a page opens and then every 5 minutes: not with live events,
// as the current values come every 15 seconds.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { clock, full } from "@/lib/format";
import type { HistorySeries, HostHistory, Incident, IncidentDetail, Vitals } from "@/lib/types";
import { cn } from "@/lib/utils";

const REFRESH_MS = 5 * 60_000;
/** Percent. Below it the pressure says nothing. */
export const HIGH_PRESSURE = 10;
type Point = HistorySeries["points"][number];

/** `path`, read now and every 5 minutes. A failure leaves what is there. */
function usePolled<T>(path: string | null): T | null {
  const [found, setFound] = useState<{ path: string; data: T } | null>(null);
  useEffect(() => {
    if (!path) return;
    let gone = false;
    const load = () =>
      api.get<T>(path).then(
        (data) => !gone && setFound({ path, data }),
        () => {},
      );
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => {
      gone = true;
      window.clearInterval(timer);
    };
  }, [path]);
  return found && found.path === path ? found.data : null;
}

/** The memory of a service or container, in MiB. */
const isMemory = (key: string) => /^(service|container):.*:memory$/s.test(key);
const isNet = (key: string) => key.startsWith("net:");
const isShare = (key: string) =>
  !(isMemory(key) || isNet(key) || key === "load" || key.startsWith("temp:") || key.endsWith(":temp"));
const unit = (key: string) => (key === "load" ? "" : isNet(key) ? " Mbit/s" : isShare(key) ? " %" : " °C");
function amount(key: string, value: number): string {
  if (isMemory(key)) return value >= 1024 ? `${(value / 1024).toFixed(1)} GiB` : `${Math.round(value)} MiB`;
  const digits = key === "load" ? 2 : isNet(key) ? 1 : 0;
  return `${value.toFixed(digits)}${unit(key)}`;
}

export function keyLabel(key: string): string {
  const [kind, ...rest] = key.split(":");
  const name = rest.join(":");
  if (isMemory(key)) {
    const of = rest.slice(0, -1).join(":").replace(/\.service(?=$| \(user )/, "");
    return kind === "container" ? `Memory of container ${of}` : `Memory of ${of}`;
  }
  if (kind === "cpu") return "Processor";
  if (kind === "memory") return "Memory";
  if (kind === "swap") return "Swap";
  if (kind === "load") return "Load";
  if (kind === "disk") return `Disk ${name}`;
  if (kind === "temp") return `Temperature ${name}`;
  if (kind === "net") {
    const way = rest.pop() === "rx" ? "received" : "sent";
    return `Network ${rest.join(":")} ${way}`;
  }
  if (kind === "pressure") return name === "io" ? "Drive pressure" : "Memory pressure";
  const what = rest.pop();
  return `Graphics card ${rest.join(":")} ${what === "temp" ? "temperature" : what}`;
}

/** The bottom and the top of the scale: fixed for shares, fitted to the values else. */
function scale(key: string, points: Point[]): [number, number] {
  if (isShare(key)) return [0, 100];
  if (isMemory(key) || isNet(key)) return [0, Math.max(...points.map((p) => p[2])) * 1.1 || 1];
  const low = Math.min(...points.map((p) => p[1]));
  const high = Math.max(...points.map((p) => p[2]));
  const room = Math.max((high - low) * 0.1, 1);
  return [Math.max(0, low - room), high + room];
}

/** SVG paths, one for each unbroken piece: a gap stays a gap. */
function paths(
  points: Point[],
  column: 1 | 2,
  step: number,
  x: (t: number) => number,
  y: (v: number) => number,
): string[] {
  const out: string[] = [];
  let before: number | null = null;
  for (const p of points) {
    const at = `${x(p[0]).toFixed(1)},${y(p[column]).toFixed(1)}`;
    if (before == null || p[0] - before > step * 1.5) out.push(`M${at}h0`);
    else out[out.length - 1] += `L${at}`;
    before = p[0];
  }
  return out;
}

function range(key: string, points: Point[]): string {
  const low = Math.min(...points.map((p) => p[1]));
  const high = Math.max(...points.map((p) => p[2]));
  // MiB and GiB can both be there: then each number says its own.
  const first = isMemory(key) ? amount(key, low) : amount(key, low).replace(unit(key), "");
  return `${first} to ${amount(key, high)}`;
}

function Line({ d, width = 1.5, dashed }: { d: string; width?: number; dashed?: boolean }) {
  return (
    <path
      d={d}
      fill="none"
      stroke={dashed ? "var(--text-2)" : "var(--accent)"}
      strokeWidth={width}
      strokeDasharray={dashed ? "3 3" : undefined}
      strokeLinecap="round"
      strokeLinejoin="round"
      vectorEffect="non-scaling-stroke"
    />
  );
}

const W = 600;
const LEGEND = "Solid line: average. Dashed line: highest.";
const MARK = " Upright line: a problem began.";

/** Average (solid) and highest (dashed), with the times below and marks of problems. */
export function HistoryGraph({
  name,
  series,
  answer,
  marks = [],
  height = 140,
  legend = true,
}: {
  name: string;
  series: HistorySeries;
  answer: HostHistory;
  marks?: { at: number; label: string; to?: string }[];
  height?: number;
  /** Off where the card says once what the two lines are. */
  legend?: boolean;
}) {
  const [hover, setHover] = useState<Point | null>(null);
  const { key, points } = series;
  const { start, end, step_s } = answer;
  if (!points.length) return <p className="text-xs text-fg-2">No values in this time.</p>;
  const [bottom, top] = scale(key, points);
  const H = height;
  const x = (t: number) => ((t - start) / Math.max(1, end - start)) * W;
  const y = (v: number) => 4 + (1 - (v - bottom) / (top - bottom)) * (H - 8);
  const long = end - start > 2 * 86400;
  const time = (t: number) => {
    const date = new Date(t * 1000);
    return long
      ? date.toLocaleDateString([], { month: "short", day: "numeric" })
      : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  };
  const point = (clientX: number, box: DOMRect) => {
    const t = start + ((clientX - box.left) / Math.max(1, box.width)) * (end - start);
    setHover(points.reduce((a, b) => (Math.abs(b[0] - t) < Math.abs(a[0] - t) ? b : a)));
  };
  const shown = marks.filter((m) => m.at >= start && m.at <= end);
  return (
    <div className="min-w-0">
      <div className="flex gap-1.5">
        <div className="num flex shrink-0 flex-col justify-between text-[10px] text-fg-2" style={{ height: H }}>
          <span>{amount(key, top)}</span>
          <span>{amount(key, bottom)}</span>
        </div>
        <div className="relative min-w-0 flex-1">
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="w-full touch-pan-y"
            style={{ height: H }}
            preserveAspectRatio="none"
            role="img"
            aria-label={`${name}: ${range(key, points)}`}
            onPointerMove={(e) => point(e.clientX, e.currentTarget.getBoundingClientRect())}
            onPointerDown={(e) => point(e.clientX, e.currentTarget.getBoundingClientRect())}
            onPointerLeave={(e) => e.pointerType === "mouse" && setHover(null)}
          >
            {[0, 0.5, 1].map((f) => (
              <line
                key={f}
                x1={0}
                x2={W}
                y1={y(bottom + (top - bottom) * f)}
                y2={y(bottom + (top - bottom) * f)}
                stroke="var(--border)"
                vectorEffect="non-scaling-stroke"
              />
            ))}
            {paths(points, 2, step_s, x, y).map((d) => (
              <Line key={d} d={d} width={1} dashed />
            ))}
            {paths(points, 1, step_s, x, y).map((d) => (
              <Line key={d} d={d} width={2} />
            ))}
            {hover && (
              <line
                x1={x(hover[0])}
                x2={x(hover[0])}
                y1={0}
                y2={H}
                stroke="var(--text-2)"
                vectorEffect="non-scaling-stroke"
              />
            )}
          </svg>
          {shown.map((m, i) => {
            const at = { left: `${(x(m.at) / W) * 100}%` };
            const bar = <span className="mx-auto block h-full w-px bg-warn-fill" />;
            const place = "absolute inset-y-0 w-3 -translate-x-1/2";
            return m.to ? (
              <Link key={i} to={m.to} className={place} style={at} aria-label={m.label} title={m.label}>
                {bar}
              </Link>
            ) : (
              <span key={i} className={place} style={at} role="img" aria-label={m.label} title={m.label}>
                {bar}
              </span>
            );
          })}
        </div>
      </div>
      <div className="num mt-0.5 flex justify-between gap-2 text-[10px] text-fg-2">
        <span>{time(start)}</span>
        <span>{time((start + end) / 2)}</span>
        <span>{time(end)}</span>
      </div>
      <p className="num min-h-4 text-xs break-words text-fg-2">
        {hover
          ? `${clock(new Date(hover[0] * 1000).toISOString())}: average ${amount(key, hover[1])}, highest ${amount(key, hover[2])}`
          : legend && LEGEND + (shown.length ? MARK : "")}
      </p>
    </div>
  );
}

const History = createContext<{
  answer: HostHistory | null;
  open: string | null;
  setOpen: (key: string | null) => void;
} | null>(null);

/** Loads the lines of the last 24 hours, in one request, for every `HistoryLine` inside. */
export function HistoryProvider({ children }: { children: ReactNode }) {
  const answer = usePolled<HostHistory>("/api/host/history?hours=24&points=48");
  const [open, setOpen] = useState<string | null>(null);
  return <History.Provider value={{ answer, open, setOpen }}>{children}</History.Provider>;
}

const enough = (answer: HostHistory) => answer.series.some((s) => s.points.length > 1);

/** Said once, in place of the lines, just after the history began. */
export function HistoryNotice() {
  const answer = useContext(History)?.answer;
  if (!answer || !answer.days || enough(answer)) return null;
  return (
    <p className="text-xs text-fg-2">The lines of the last 24 hours appear after about half an hour.</p>
  );
}

/** A small line of the last 24 hours. A click opens a larger chart below it. */
export function HistoryLine({
  k,
  now,
  caption,
  atLeast,
}: {
  k: string;
  now?: number | null;
  /** Shown above the line, where the value above it does not say what it is. */
  caption?: string;
  /** Only shown when the value reached this: for values that say nothing on a normal day. */
  atLeast?: number;
}) {
  const context = useContext(History);
  const answer = context?.answer;
  if (!context || !answer || !answer.days) return null;
  const series = answer.series.find((s) => s.key === k);
  if (!series || series.points.length < 2) return null;
  const { points } = series;
  if (atLeast != null && !points.some((p) => p[2] >= atLeast)) return null;
  const name = keyLabel(k);
  const [bottom, top] = scale(k, points);
  const x = (t: number) => ((t - answer.start) / Math.max(1, answer.end - answer.start)) * W;
  const y = (v: number) => 2 + (1 - (v - bottom) / (top - bottom)) * 20;
  const open = context.open === k;
  const said = `${name}, last 24 hours: ${range(k, points)}${now == null ? "" : `, now ${amount(k, now)}`}`;
  return (
    <div className="min-w-0">
      {caption && <div className="mt-1 text-[10px] break-words text-fg-2">{caption}</div>}
      <button
        type="button"
        className="mt-1 block w-full rounded-md outline-none focus-visible:outline-2 focus-visible:outline-accent"
        aria-label={said}
        aria-expanded={open}
        title={said}
        onClick={() => context.setOpen(open ? null : k)}
      >
        <svg viewBox={`0 0 ${W} 24`} className="h-6 w-full" preserveAspectRatio="none" aria-hidden>
          {paths(points, 1, answer.step_s, x, y).map((d) => (
            <Line key={d} d={d} />
          ))}
        </svg>
      </button>
      {open && <LargeChart k={k} name={name} days={answer.days} />}
    </div>
  );
}

function LargeChart({ k, name, days }: { k: string; name: string; days?: number }) {
  const [hours, setHours] = useState("24");
  const answer = usePolled<HostHistory>(
    `/api/host/history?key=${encodeURIComponent(k)}&hours=${hours}&points=300`,
  );
  // On the page of a service the answer says how long values are kept.
  const most = (days ?? answer?.days ?? 1) * 24;
  const choices = [24, 7 * 24, 30 * 24].filter((h) => h <= most);
  if (most < 30 * 24 && !choices.includes(most)) choices.push(most);
  const since = answer ? new Date(answer.start * 1000).toISOString() : null;
  const incidents = usePolled<Incident[]>(since && `/api/incidents?since=${encodeURIComponent(since)}`);
  // Known errors in a log (`info`) are no problem of this kind.
  const marks = (incidents ?? []).filter((i) => i.severity !== "info").map((i) => ({
    at: Date.parse(i.opened_at) / 1000,
    to: `/incidents/${i.id}`,
    label: `Problem ${i.id} began ${full(i.opened_at)}: ${i.title}`,
  }));
  return (
    <div className={cn("mt-2 flex min-w-0 flex-col gap-2 rounded-xl border border-border bg-bg/30 p-2.5")}>
      <Tabs
        value={hours}
        onChange={setHours}
        className="self-start"
        items={choices.map((h) => ({
          value: String(h),
          label: h === 24 ? "24 hours" : `${h / 24} days`,
        }))}
      />
      {answer?.series[0] ? (
        <HistoryGraph name={name} series={answer.series[0]} answer={answer} marks={marks} />
      ) : (
        <p className="text-xs text-fg-2">Loading...</p>
      )}
    </div>
  );
}

/** The traffic of the interface with the default route, with the line for what is received. */
export function NetworkRow({ net }: { net?: Vitals["net"] }) {
  if (!net) return null;
  const said = (way: "rx" | "tx") => amount(`net:${net.interface}:${way}`, net[`${way}_mbit`]);
  return (
    <div className="min-w-0">
      <div className="text-xs text-fg-2">Network</div>
      <div className="num mt-0.5 text-sm break-words">
        {net.interface}: {said("rx")} received, {said("tx")} sent
      </div>
      <HistoryLine k={`net:${net.interface}:rx`} now={net.rx_mbit} />
    </div>
  );
}

/** The memory of one service or container, on its page. */
export function MemoryCard({ k }: { k: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Memory</CardTitle>
        <span className="text-xs text-fg-2">without file cache</span>
      </CardHeader>
      <CardContent>
        <LargeChart k={k} name={keyLabel(k)} />
      </CardContent>
    </Card>
  );
}

// -- the card on the page of a problem ---------------------------------------------------

// Before and after the start, in hours. The wider ones when the minutes (or the 10 minutes)
// are gone, so that there is still something to see.
const WINDOWS = [
  { before: 1, after: 0.5, step: 60 },
  { before: 6, after: 3, step: 600 },
  { before: 24, after: 12, step: 3600 },
];

function around(began: number, window: number, days: number): string {
  const { before, after } = WINDOWS[window];
  const hours = Math.min(before + after, 24 * days);
  const until = new Date((began + after * 3600) * 1000).toISOString();
  return `/api/host/history?hours=${hours}&until=${encodeURIComponent(until)}&points=300`;
}

/** The memory of the services, which the answer without keys leaves out, after the memory of
    the computer. */
function withMemory(series: HistorySeries[], services: HistorySeries[]): HistorySeries[] {
  const after = series.findIndex((s) => s.key === "memory") + 1 || series.length;
  return [...series.slice(0, after), ...services.filter((s) => s.points.length), ...series.slice(after)];
}

/** The values that this problem is about, then those that say how the computer was. */
export function relevant(series: HistorySeries[], signals: IncidentDetail["signals"]): HistorySeries[] {
  const of = (source: string) => signals.filter((s) => s.source === source);
  const said = [
    ...of("heat").map((s) => `${s.message} ${String(s.details?.more ?? "")}`),
    ...of("drive").map((s) => `drive/${s.subject}`),
  ].join("\n");
  const disks = of("disk").map((s) => `disk:${s.subject}`);
  const temps = series.filter((s) => s.key.startsWith("temp:") && said.includes(s.key.slice(5)));
  // A processor that is too hot names no sensor: then the warmest ones.
  if (of("heat").length && !temps.length) {
    const warmest = (s: HistorySeries) => Math.max(0, ...s.points.map((p) => p[2]));
    temps.push(
      ...series
        .filter((s) => s.key.startsWith("temp:"))
        .sort((a, b) => warmest(b) - warmest(a))
        .slice(0, 3),
    );
  }
  // A website, a port, a ping, DNS or the network.
  const network = signals.some((s) => ["probe", "dns", "network", "address"].includes(s.source));
  const traffic = network ? series.filter((s) => s.key.startsWith("net:")) : [];
  const cards = of("gpu").length ? series.filter((s) => s.key.startsWith("gpu:")) : [];
  const always = ["cpu", "memory", ...(disks.length ? [] : ["disk:/"])];
  return [
    ...series.filter((s) => disks.includes(s.key)),
    ...temps,
    ...cards,
    ...traffic,
    ...series.filter((s) => always.includes(s.key)),
    ...series.filter((s) => s.key.startsWith("pressure:") && s.points.some((p) => p[2] >= HIGH_PRESSURE)),
  ].filter((s) => s.points.length);
}

export function AroundCard({ data }: { data: IncidentDetail }) {
  const began = Date.parse(data.incident.down_since) / 1000;
  const [wide, setWide] = useState({ id: data.incident.id, at: 0, days: 2 });
  const at = wide.id === data.incident.id ? wide.at : 0;
  const answer = usePolled<HostHistory>(around(began, at, wide.days));
  const keys = (data.memory_of ?? []).map((k) => `&key=${encodeURIComponent(k)}`).join("");
  const services = usePolled<HostHistory>(keys ? around(began, at, wide.days) + keys : null);
  useEffect(() => {
    if (!answer || !answer.days) return;
    // The server picks the finest rows that go back far enough: coarse ones ask for more time.
    let next = at;
    while (next < WINDOWS.length - 1 && answer.step_s > WINDOWS[next].step) next++;
    const days = Math.min(answer.days, 2);
    if (next !== at || days !== wide.days) setWide({ id: data.incident.id, at: next, days });
  }, [answer, at, wide.days, data.incident.id]);
  if (!answer || !answer.days) return null;
  const series = withMemory(relevant(answer.series, data.signals), services?.series ?? []);
  if (!series.length) return null;
  const marks = [{ at: began, label: `The problem began ${full(data.incident.down_since)}` }];
  const hoursFrom = (from: number, to: number) => {
    const hours = (to - from) / 3600;
    return hours < 0.75 ? `${Math.round(hours * 60)} min` : `${Math.round(hours)} h`;
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>The computer around that time</CardTitle>
        <span className="text-xs text-fg-2">
          {hoursFrom(answer.start, began)} before to {hoursFrom(began, answer.end)} after; the mark is where it
          began
        </span>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {series.map((s) => (
          <div key={s.key} className="min-w-0">
            <h3 className="mb-1 text-xs break-words text-fg-2">{keyLabel(s.key)}</h3>
            <HistoryGraph name={keyLabel(s.key)} series={s} answer={answer} marks={marks} height={64} legend={false} />
          </div>
        ))}
        <p className="text-xs text-fg-2">{LEGEND}</p>
      </CardContent>
    </Card>
  );
}
