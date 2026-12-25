import { useId, useState, type CSSProperties, type ReactNode } from "react";
import type { UptimeBucket } from "@/lib/types";
import { clock, ms, pct } from "@/lib/format";
import { cn } from "@/lib/utils";

/** A floating label for hovered marks. Text uses text tokens, never the mark colour. */
function Tip({ children, x }: { children: ReactNode; x: number }) {
  const at = Math.min(92, Math.max(8, x));
  return (
    <div
      role="tooltip"
      className="pointer-events-none absolute bottom-full z-20 mb-1.5 -translate-x-1/2 max-sm:[translate:calc(var(--at)*-1%)] rounded-lg border border-border bg-surface-solid px-2.5 py-1.5 text-xs whitespace-nowrap shadow-xl"
      // On a phone the label moves left by as much of itself as the point is along the chart,
      // so it stays inside it.
      style={{ left: `${at}%`, "--at": at } as CSSProperties}
    >
      {children}
    </div>
  );
}

function bucketStatus(b: UptimeBucket): { cls: string; word: string } {
  if (!b.checks) return { cls: "bg-none", word: "no data" };
  const up = b.ok / b.checks;
  if (up >= 0.999) return { cls: "bg-ok-fill", word: "up" };
  if (up >= 0.9) return { cls: "bg-warn-fill", word: "degraded" };
  return { cls: "bg-bad-fill", word: "down" };
}

/** One thin bar per bucket (hourly for 24 h, daily for 30 d), 2px apart. */
export function UptimeBar({
  buckets,
  height = 20,
  daily = false,
  className,
}: {
  buckets: UptimeBucket[];
  height?: number;
  daily?: boolean;
  className?: string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  if (!buckets.length) return null;
  const h = buckets[hover ?? 0];
  return (
    <div className={cn("relative", className)} onMouseLeave={() => setHover(null)}>
      <div className="flex gap-[2px]" style={{ height }} role="img" aria-label={summary(buckets)}>
        {buckets.map((b, i) => {
          const s = bucketStatus(b);
          return (
            <div
              key={b.start}
              className="flex h-full flex-1 items-end py-0"
              onMouseEnter={() => setHover(i)}
              onFocus={() => setHover(i)}
              tabIndex={-1}
            >
              <div
                className={cn(
                  "w-full rounded-[2px] transition-opacity",
                  s.cls,
                  hover != null && hover !== i && "opacity-60",
                )}
                style={{ height: "100%" }}
              />
            </div>
          );
        })}
      </div>
      {hover != null && h && (
        <Tip x={((hover + 0.5) / buckets.length) * 100}>
          <div className="text-fg-2">
            {daily
              ? new Date(h.start).toLocaleDateString([], { month: "short", day: "numeric" })
              : `${clock(h.start)}, 1 h`}
          </div>
          <div className="text-fg">
            {h.checks ? (
              <>
                <span className="num">{pct((100 * h.ok) / h.checks, 1)}</span> up ·{" "}
                <span className="num">{h.checks}</span> checks
                {h.avg_latency_ms != null && (
                  <>
                    {" "}· <span className="num">{ms(h.avg_latency_ms)}</span>
                  </>
                )}
              </>
            ) : (
              "no data"
            )}
          </div>
        </Tip>
      )}
    </div>
  );
}

function summary(buckets: UptimeBucket[]): string {
  const checks = buckets.reduce((a, b) => a + b.checks, 0);
  const ok = buckets.reduce((a, b) => a + b.ok, 0);
  return checks ? `Uptime ${((100 * ok) / checks).toFixed(1)}% over ${buckets.length} buckets` : "No data";
}

/**
 * A single-value meter. Blue while normal; the fill only turns to a status colour
 * past a threshold, and then the value carries a word too.
 */
type Level = "none" | "ok" | "warn" | "bad";

function levelOf(v: number | null, warn: number, bad: number, problem?: boolean): Level {
  if (problem !== undefined) return problem ? "bad" : v == null ? "none" : "ok";
  return v == null ? "none" : v >= bad ? "bad" : v >= warn ? "warn" : "ok";
}

export function Meter({
  label,
  value,
  display,
  sub,
  warn = 80,
  bad = 90,
  problem,
}: {
  label: string;
  value: number | null;
  display?: string;
  sub?: string;
  warn?: number;
  bad?: number;
  /** Set where the server says whether it is a problem: then the number does not. */
  problem?: boolean;
}) {
  const v = value == null ? null : Math.max(0, Math.min(100, value));
  const level = levelOf(v, warn, bad, problem);
  const fill = {
    none: "bg-none",
    ok: "bg-gradient-to-r from-accent-2 to-accent",
    warn: "bg-warn-fill",
    bad: "bg-bad-fill",
  }[level];
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2">
        <span className="min-w-0 text-xs break-words text-fg-2">{label}</span>
        <span className="num shrink-0 text-sm text-fg">
          {display ?? pct(v)}
          {level === "bad" && <span className="ml-1 text-xs text-bad">{problem ? "problem" : "high"}</span>}
          {level === "warn" && <span className="ml-1 text-xs text-warn">elevated</span>}
        </span>
      </div>
      <div
        className="mt-1.5 h-2 overflow-hidden rounded-full bg-track"
        role="meter"
        aria-label={label}
        aria-valuenow={v ?? undefined}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div className={cn("h-full rounded-full", fill)} style={{ width: `${v ?? 0}%` }} />
      </div>
      {sub && (
        <div className="mt-0.5 text-xs text-fg-2 sm:truncate" title={sub}>
          {sub}
        </div>
      )}
    </div>
  );
}

/**
 * A ring gauge for one headline value. Accent gradient while normal; the ring
 * turns to a status colour past a threshold, and then a word appears too.
 */
export function RadialGauge({
  label,
  value,
  display,
  sub,
  warn = 80,
  bad = 90,
  size = 112,
  problem,
}: {
  label: string;
  value: number | null;
  display?: string;
  sub?: string;
  warn?: number;
  bad?: number;
  size?: number;
  problem?: boolean;
}) {
  const gid = useId();
  const v = value == null ? null : Math.max(0, Math.min(100, value));
  const level = levelOf(v, warn, bad, problem);
  const stroke = 9;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const arc = c * 0.75; // 270° arc, open at the bottom
  const filled = arc * ((v ?? 0) / 100);
  const color =
    level === "bad" ? "var(--bad-fill, var(--bad))" : level === "warn" ? "var(--warn-fill, var(--warn))" : `url(#${CSS.escape(gid)})`;
  return (
    // On a phone the gauges share the row and shrink to 64 px; if that is not enough they wrap.
    <div className="flex max-w-28 min-w-0 grow basis-16 flex-col items-center gap-1 sm:max-w-none sm:grow-0 sm:basis-auto">
      <div
        className="relative aspect-square max-w-full"
        style={{ width: size }}
        role="meter"
        aria-label={label}
        aria-valuenow={v ?? undefined}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <svg viewBox={`0 0 ${size} ${size}`} className="size-full rotate-[135deg]" aria-hidden>
          <defs>
            <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="var(--accent-2)" />
              <stop offset="100%" stopColor="var(--accent)" />
            </linearGradient>
          </defs>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke="var(--track)"
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={`${arc} ${c}`}
          />
          {v != null && v > 0 && (
            <circle
              cx={size / 2}
              cy={size / 2}
              r={r}
              fill="none"
              stroke={color}
              strokeWidth={stroke}
              strokeLinecap="round"
              strokeDasharray={`${filled} ${c}`}
              style={{
                transition: "stroke-dasharray 600ms ease",
                filter: level === "ok" ? "drop-shadow(0 0 6px var(--accent-glow))" : undefined,
              }}
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="num text-base font-semibold tracking-tight sm:text-xl">{display ?? pct(v)}</span>
          <span className="text-[11px] text-fg-2">{label}</span>
        </div>
      </div>
      <div className="max-w-full text-center text-xs text-fg-2 max-sm:line-clamp-3 sm:h-4 sm:max-w-[140px] sm:truncate" title={sub}>
        {level === "bad" && problem ? (
          <>
            <span className="text-bad">problem</span> · {sub}
          </>
        ) : level === "bad" ? (
          <span className="text-bad">high</span>
        ) : level === "warn" ? (
          <span className="text-warn">elevated</span>
        ) : (
          sub
        )}
      </div>
    </div>
  );
}

/** Confidence 0..1 as a 10-step meter, with the number and a word. */
export function ConfidenceMeter({ value, adjusted }: { value: number; adjusted?: number | null }) {
  const steps = 10;
  const filled = Math.round(value * steps);
  const word = value >= 0.75 ? "high" : value >= 0.5 ? "medium" : "low";
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1" title={`confidence ${value.toFixed(2)}`}>
      <div className="flex gap-[2px]" aria-hidden>
        {Array.from({ length: steps }, (_, i) => (
          <div
            key={i}
            className={cn("h-3.5 w-1.5 rounded-full", i < filled ? "bg-accent" : "bg-track")}
          />
        ))}
      </div>
      <span className="num shrink-0 text-sm">{value.toFixed(2)}</span>
      <span className="text-xs text-fg-2">
        {word} confidence
        {adjusted != null && adjusted > value && (
          <> (lowered from {adjusted.toFixed(2)}: quotes not found in evidence)</>
        )}
      </span>
    </div>
  );
}

/** Latency over time: one 2px line, recessive grid, crosshair + tooltip on hover. */
export function LatencyChart({
  points,
  height = 120,
}: {
  points: { t: string; v: number | null; label: string }[];
  height?: number;
}) {
  const id = useId();
  const [hover, setHover] = useState<number | null>(null);
  const vals = points.map((p) => p.v).filter((v): v is number => v != null);
  if (vals.length < 2) return <p className="text-xs text-fg-2">Not enough latency data yet.</p>;
  const max = niceMax(Math.max(...vals));
  const W = 600;
  const H = height;
  const pad = { l: 40, r: 6, t: 6, b: 4 };
  const x = (i: number) => pad.l + (i / (points.length - 1)) * (W - pad.l - pad.r);
  const y = (v: number) => pad.t + (1 - v / max) * (H - pad.t - pad.b);
  const segments: string[] = [];
  const areas: string[] = [];
  let cur = "";
  let first = 0;
  let last = 0;
  const close = () => {
    if (!cur) return;
    segments.push(cur);
    const base = (H - pad.b).toFixed(1);
    areas.push(`${cur}L${x(last).toFixed(1)},${base}L${x(first).toFixed(1)},${base}Z`);
    cur = "";
  };
  points.forEach((p, i) => {
    if (p.v == null) return close();
    if (!cur) first = i;
    last = i;
    cur += `${cur ? "L" : "M"}${x(i).toFixed(1)},${y(p.v).toFixed(1)}`;
  });
  close();
  const h = hover != null ? points[hover] : null;
  return (
    <div className="relative">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="w-full"
        style={{ height }}
        preserveAspectRatio="none"
        role="img"
        aria-labelledby={id}
        onMouseLeave={() => setHover(null)}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          const px = ((e.clientX - r.left) / r.width) * W;
          const i = Math.round(((px - pad.l) / (W - pad.l - pad.r)) * (points.length - 1));
          setHover(Math.max(0, Math.min(points.length - 1, i)));
        }}
      >
        <title id={id}>Average latency per day, up to {ms(max)}</title>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line
              x1={pad.l}
              x2={W - pad.r}
              y1={y(max * f)}
              y2={y(max * f)}
              stroke="var(--border)"
              strokeWidth={1}
              vectorEffect="non-scaling-stroke"
            />
          </g>
        ))}
        <defs>
          <linearGradient id={`${id}-fill`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.28} />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity={0} />
          </linearGradient>
        </defs>
        {areas.map((d, i) => (
          <path key={`a${i}`} d={d} fill={`url(#${CSS.escape(`${id}-fill`)})`} stroke="none" />
        ))}
        {segments.map((d, i) => (
          <path
            key={i}
            d={d}
            fill="none"
            stroke="var(--accent)"
            strokeWidth={2}
            strokeLinejoin="round"
            strokeLinecap="round"
            vectorEffect="non-scaling-stroke"
          />
        ))}
        {hover != null && (
          <line
            x1={x(hover)}
            x2={x(hover)}
            y1={pad.t}
            y2={H - pad.b}
            stroke="var(--text-2)"
            strokeWidth={1}
            vectorEffect="non-scaling-stroke"
          />
        )}
      </svg>
      <div className="pointer-events-none absolute inset-y-0 left-0 flex flex-col justify-between py-0.5 text-[10px] text-fg-2">
        <span className="num">{ms(max)}</span>
        <span className="num">0</span>
      </div>
      {h && (
        <Tip x={(x(hover!) / W) * 100}>
          <span className="text-fg-2">{h.label}</span>{" "}
          <span className="num text-fg">{h.v == null ? "no data" : ms(h.v)}</span>
        </Tip>
      )}
    </div>
  );
}

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}
