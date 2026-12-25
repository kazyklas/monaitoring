import { useState } from "react";
import { Meter } from "@/components/charts";
import { HistoryLine } from "@/components/history";
import { Button } from "@/components/ui/button";
import { bytes } from "@/lib/format";
import type { Disk } from "@/lib/types";

const SHOWN = 6;

/** Disks with a problem first, then the fullest first. */
export function byUrgency(disks: Disk[]): Disk[] {
  return [...disks].sort((a, b) => Number(!!b.problem) - Number(!!a.problem) || b.percent - a.percent);
}

export function Disks({ disks }: { disks: Disk[] }) {
  const [all, setAll] = useState(false);
  const sorted = byUrgency(disks);
  return (
    <>
      {(all ? sorted : sorted.slice(0, SHOWN)).map((d) => (
        <div key={d.path} className="min-w-0 break-words">
          <Meter
            label={`Disk ${d.path}`}
            value={d.percent}
            problem={!!d.problem}
            sub={`${bytes(d.used_bytes)} of ${bytes(d.total_bytes)}, ${bytes(d.free_bytes)} free`}
          />
          <HistoryLine k={`disk:${d.path}`} now={d.percent} />
          {d.problem && <div className="mt-0.5 text-xs text-bad">{d.problem}</div>}
          {d.read_only && !d.failed && <div className="mt-0.5 text-xs text-fg-2">read-only</div>}
          {d.state && <div className="mt-0.5 text-xs text-fg-2">monaitoring keeps its data here</div>}
        </div>
      ))}
      {sorted.length > SHOWN && (
        <Button size="sm" className="self-start" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${sorted.length}`}
        </Button>
      )}
    </>
  );
}
