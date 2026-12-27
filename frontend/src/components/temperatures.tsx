import { AlertTriangle } from "lucide-react";
import { useState } from "react";
import { HistoryLine } from "@/components/history";
import { Button } from "@/components/ui/button";
import type { FanSpeed, Sensor } from "@/lib/types";
import { cn } from "@/lib/utils";

const GROUPS: [Sensor["group"], string][] = [
  ["processor", "Processor"],
  ["memory", "Memory"],
  ["drive", "Drives"],
  ["other", "Other"],
];

const degrees = (value: number | null) => (value == null ? "no value" : `${Math.round(value)} °C`);

/** The hottest of a group, a hot one first: it must not hide behind a warmer one. */
export function hottest(sensors: Sensor[], group: Sensor["group"]): Sensor | undefined {
  return sensors
    .filter((s) => s.group === group && !s.aside && s.celsius != null)
    .sort((a, b) => Number(b.hot) - Number(a.hot) || b.celsius! - a.celsius!)[0];
}

export function Temperatures({ sensors, fans }: { sensors: Sensor[]; fans: FanSpeed[] }) {
  const [all, setAll] = useState(false);
  if (!sensors.length && !fans.length) return null;
  const order = (s: Sensor) => GROUPS.findIndex(([g]) => g === s.group);
  return (
    <div className="min-w-0">
      <div className="text-xs text-fg-2">Temperatures</div>
      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-sm">
        {GROUPS.map(([group, label]) => {
          const top = hottest(sensors, group);
          if (!top) return null;
          return (
            <span key={group} className={cn("num inline-flex items-center gap-1", top.hot && "text-warn")}>
              {top.hot && <AlertTriangle className="size-3.5 shrink-0" aria-hidden />}
              {label} {degrees(top.celsius)}
              {top.hot && " (hot)"}
            </span>
          );
        })}
      </div>
      {GROUPS.map(([group, label]) => {
        const top = hottest(sensors, group);
        return top && <HistoryLine key={group} k={`temp:${top.key}`} now={top.celsius} caption={label} />;
      })}
      <Button size="sm" className="mt-2" aria-expanded={all} onClick={() => setAll(!all)}>
        {all ? "Hide sensors" : "All sensors and fans"}
      </Button>
      {all && (
        <ul className="mt-2 flex flex-col gap-1 text-xs">
          {[...sensors]
            .sort((a, b) => order(a) - order(b) || a.key.localeCompare(b.key, "en", { numeric: true }))
            .map((s) => (
              <li key={s.key} className="flex min-w-0 flex-wrap justify-between gap-x-2">
                <code className="num min-w-0 break-all">{s.key}</code>
                <span className={cn("num text-fg-2", s.hot && "text-warn")}>
                  {degrees(s.celsius)}
                  {s.limit != null && `, limit ${Math.round(s.limit)} °C`}
                  {s.hot && " (hot)"}
                </span>
              </li>
            ))}
          {fans.map((f) => (
            <li key={f.key} className="flex min-w-0 flex-wrap justify-between gap-x-2">
              <code className="num min-w-0 break-all">{f.key}</code>
              <span className="num text-fg-2">
                {f.rpm == null ? "no value" : f.rpm === 0 ? "stands still" : `${f.rpm} rpm`}
                {f.always && (f.rpm === 0 ? ", should always turn" : ", always turns")}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
