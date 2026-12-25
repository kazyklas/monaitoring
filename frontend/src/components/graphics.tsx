import { AlertTriangle, Moon } from "lucide-react";
import { useState } from "react";
import { Meter } from "@/components/charts";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { bytes } from "@/lib/format";
import type { Gpu } from "@/lib/types";

const SHOWN = 4;
const MiB = 2 ** 20;

/** What the card can say; unknown values are left out. */
function facts(g: Gpu): string {
  const power =
    g.power_w == null
      ? null
      : g.power_limit_w == null
        ? `${Math.round(g.power_w)} W`
        : `${Math.round(g.power_w)} of ${Math.round(g.power_limit_w)} W`;
  const fan =
    g.fan_rpm != null ? `fan ${Math.round(g.fan_rpm)} rpm` : g.fan_percent != null ? `fan ${Math.round(g.fan_percent)}%` : null;
  const parts = [
    g.temperature_c == null ? null : `${Math.round(g.temperature_c)} °C`,
    g.memory_temperature_c == null ? null : `memory ${Math.round(g.memory_temperature_c)} °C`,
    g.utilization_percent == null ? null : `${Math.round(g.utilization_percent)}% busy`,
    power,
    fan,
  ];
  return parts.filter(Boolean).join(", ");
}

const slowed = (g: Gpu) =>
  [
    g.slowed_heat ? "slows itself down: too hot" : null,
    g.slowed_power ? "slows down: weak power supply or loose power cable" : null,
  ].filter((t): t is string => t != null);

function Row({ gpu }: { gpu: Gpu }) {
  const { memory_used_mb: used, memory_total_mb: total } = gpu;
  const known = facts(gpu);
  return (
    <li className="flex min-w-0 flex-col gap-1.5 rounded-xl border border-border bg-bg/40 p-3.5">
      <span className="min-w-0 font-medium break-words">{gpu.name}</span>
      {gpu.integrated && <p className="text-xs text-fg-2">built into the processor</p>}
      {gpu.asleep && (
        <p className="flex items-center gap-1.5 text-sm text-fg-2">
          <Moon className="size-4 shrink-0" aria-hidden />
          asleep to save power
        </p>
      )}
      {slowed(gpu).map((text) => (
        <p key={text} className="flex items-start gap-1.5 text-sm text-warn">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span className="min-w-0 break-words">{text}</span>
        </p>
      ))}
      {known && <p className="num text-xs break-words text-fg-2">{known}</p>}
      {used != null && total != null && total > 0 && (
        // A full memory is what a local AI server wants: the bar does not judge it.
        <Meter
          label="Memory"
          value={(100 * used) / total}
          sub={`${bytes(used * MiB)} of ${bytes(total * MiB)}`}
          problem={false}
        />
      )}
    </li>
  );
}

export function GraphicsCard({ gpus }: { gpus: Gpu[] }) {
  const [all, setAll] = useState(false);
  if (!gpus.length) return null;
  // One that slows down must not hide behind "Show all".
  const sorted = [...gpus].sort((a, b) => Math.sign(slowed(b).length) - Math.sign(slowed(a).length));
  return (
    <Card>
      <CardHeader>
        <CardTitle>Graphics</CardTitle>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-2">
          {(all ? sorted : sorted.slice(0, SHOWN)).map((g) => (
            <Row key={g.name} gpu={g} />
          ))}
        </ul>
        {gpus.length > SHOWN && (
          <Button size="sm" className="mt-3" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${gpus.length}`}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
