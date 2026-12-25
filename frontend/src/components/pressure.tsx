import { useState } from "react";
import { Meter } from "@/components/charts";
import { HIGH_PRESSURE, HistoryLine } from "@/components/history";
import { bytes, pct } from "@/lib/format";
import type { Pressure, PressureValues, Vitals } from "@/lib/types";

/** Swap, only on a machine that has some. Full but quiet is normal, so never red. */
export function SwapMeter({ vitals }: { vitals: Vitals }) {
  const total = vitals.swap_total_bytes;
  if (!total) return null;
  const used = vitals.swap_used_bytes ?? 0;
  const { swap_in_per_s: moveIn, swap_out_per_s: moveOut } = vitals;
  return (
    <div className="min-w-0">
      <Meter
        label="Swap"
        value={(100 * used) / total}
        warn={90}
        bad={101}
        sub={[`${bytes(used)} of ${bytes(total)}`, vitals.swap_devices.join(", ")].filter(Boolean).join(" · ")}
      />
      {moveIn != null && moveOut != null && (
        <div className="num text-xs text-fg-2">
          in {bytes(Math.round(moveIn))}/s · out {bytes(Math.round(moveOut))}/s
        </div>
      )}
      <HistoryLine k="swap" now={(100 * used) / total} />
    </div>
  );
}

/** The three values the pressure detector watches, each explained on hover, focus or tap. */
export function PressureValuesRow({ pressure }: { pressure: Pressure | null }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!pressure) return null;
  const items: [string, PressureValues | null | undefined, keyof PressureValues, string][] = [
    [
      "Memory",
      pressure.memory?.full,
      "avg60",
      "Share of the last minute in which everything that wanted to run was waiting for memory.",
    ],
    [
      "Drives",
      pressure.io?.full,
      "avg300",
      "Share of the last 5 minutes in which everything that wanted to run was waiting for the drives.",
    ],
    [
      "CPU",
      pressure.cpu?.some,
      "avg300",
      "Share of the last 5 minutes in which at least one program was waiting for a free processor.",
    ],
  ];
  const tip = items.find(([label]) => label === open);
  return (
    <div className="relative">
      <div className="text-xs text-fg-2">Pressure (time spent waiting)</div>
      <div className="mt-1.5 grid grid-cols-3 gap-2">
        {items.map(([label, values, window, text]) => (
          <button
            key={label}
            type="button"
            className="rounded-xl border border-border bg-bg/30 px-3 py-2 text-left text-xs outline-none focus-visible:border-accent"
            aria-label={`${label} pressure ${values ? pct(values[window], 1) : "unknown"}. ${text}`}
            onMouseEnter={() => setOpen(label)}
            onMouseLeave={() => setOpen(null)}
            onFocus={() => setOpen(label)}
            onBlur={() => setOpen(null)}
            onClick={() => setOpen(label)}
          >
            <span className="block text-fg-2">{label}</span>
            <span className="num mt-0.5 block text-sm text-fg">{values ? pct(values[window], 1) : "-"}</span>
          </button>
        ))}
      </div>
      <HistoryLine
        k="pressure:memory"
        now={pressure.memory?.some?.avg60}
        caption="Memory: time with some program waiting"
        atLeast={HIGH_PRESSURE}
      />
      <HistoryLine
        k="pressure:io"
        now={pressure.io?.some?.avg60}
        caption="Drives: time with some program waiting"
        atLeast={HIGH_PRESSURE}
      />
      {tip && (
        <div
          role="tooltip"
          className="pointer-events-none absolute inset-x-0 bottom-full z-20 mb-1.5 rounded-lg border border-border bg-surface-solid px-2.5 py-1.5 text-xs shadow-xl"
        >
          {tip[3]}
        </div>
      )}
    </div>
  );
}
