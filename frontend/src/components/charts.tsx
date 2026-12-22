import { useId, useState, type ReactNode } from "react";
import type { UptimeBucket } from "@/lib/types";
import { clock, ms, pct } from "@/lib/format";
import { cn } from "@/lib/utils";

/** A floating label for hovered marks. Text uses text tokens, never the mark colour. */
function Tip({ children, x }: { children: ReactNode; x: number }) {
  return (
    <div
      role="tooltip"
      className="pointer-events-none absolute bottom-full z-20 mb-1.5 -translate-x-1/2 rounded-md border border-border bg-surface-2 px-2 py-1 text-xs whitespace-nowrap shadow-lg"
      style={{ left: `${Math.min(92, Math.max(8, x))}%` }}
    >
      {children}
    </div>
  );
}

function bucketStatus(b: UptimeBucket): { cls: string; word: string } {
  if (!b.checks) return { cls: "bg-none", word: "no data" };
  const up = b.ok / b.checks;
  if (up >= 0.999) return { cls: "bg-ok", word: "up" };
  if (up >= 0.9) return { cls: "bg-warn", word: "degraded" };
  return { cls: "bg-bad", word: "down" };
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
export function Meter({
  label,
  value,
  display,
  sub,
  warn = 80,
  bad = 90,
}: {
  label: string;
  value: number | null;
  display?: string;
  sub?: string;
  warn?: number;
  bad?: number;
}) {
  const v = value == null ? null : Math.max(0, Math.min(100, value));
  const level = v == null ? "none" : v >= bad ? "bad" : v >= warn ? "warn" : "ok";
  const fill = { none: "bg-none", ok: "bg-accent", warn: "bg-warn", bad: "bg-bad" }[level];
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs text-fg-2">{label}</span>
        <span className="num text-sm text-fg">
          {display ?? pct(v)}
          {level === "bad" && <span className="ml-1 text-xs text-bad">high</span>}
          {level === "warn" && <span className="ml-1 text-xs text-warn">elevated</span>}
        </span>
      </div>
      <div
        className="mt-1 h-1.5 overflow-hidden rounded-full bg-track"
        role="meter"
        aria-label={label}
        aria-valuenow={v ?? undefined}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div className={cn("h-full rounded-full", fill)} style={{ width: `${v ?? 0}%` }} />
      </div>
      {sub && <div className="mt-0.5 truncate text-xs text-fg-2">{sub}</div>}
    </div>
  );
}

/** Confidence 0..1 as a 10-step meter, with the number and a word. */
export function ConfidenceMeter({ value, adjusted }: { value: number; adjusted?: number | null }) {
  const steps = 10;
  const filled = Math.round(value * steps);
  const word = value >= 0.75 ? "high" : value >= 0.5 ? "medium" : "low";
  return (
    <div className="flex items-center gap-2" title={`confidence ${value.toFixed(2)}`}>
      <div className="flex gap-[2px]" aria-hidden>
        {Array.from({ length: steps }, (_, i) => (
          <div
            key={i}
            className={cn("h-3 w-1.5 rounded-[2px]", i < filled ? "bg-accent" : "bg-track")}
          />
        ))}
      </div>
      <span className="num text-sm">{value.toFixed(2)}</span>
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
  let cur = "";
  points.forEach((p, i) => {
    if (p.v == null) {
      if (cur) segments.push(cur);
      cur = "";
      return;
    }
    cur += `${cur ? "L" : "M"}${x(i).toFixed(1)},${y(p.v).toFixed(1)}`;
  });
  if (cur) segments.push(cur);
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
