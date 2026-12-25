import { AlertTriangle, CheckCircle2, CircleDashed, Moon, Wrench, XCircle, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { bytes } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { Drive } from "@/lib/types";
import { cn } from "@/lib/utils";

const HEALTH: Record<Drive["health"], [LucideIcon, string, string]> = {
  good: [CheckCircle2, "text-ok", "good"],
  worn: [Wrench, "text-fg-2", "worn"],
  warning: [AlertTriangle, "text-bad", "needs a look"],
  failing: [XCircle, "text-bad", "failing"],
  asleep: [Moon, "text-fg-2", "asleep"],
  unknown: [CircleDashed, "text-fg-2", "unknown"],
};

const URGENCY: Drive["health"][] = ["failing", "warning", "worn"];
const SHOWN = 6;

const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

function age(years: number): string {
  return `powered for ${years < 1 ? "less than a year" : count(years, "year")}`;
}

function facts(d: Drive): string {
  const parts = [
    d.temperature_c == null ? null : `${Math.round(d.temperature_c)} °C`,
    d.wear_percent == null ? null : `${d.wear_about ? "about " : ""}${d.wear_percent}% worn`,
    d.age_years == null ? null : age(d.age_years),
    d.size_bytes ? bytes(d.size_bytes) : null,
    d.bad_sectors ? count(d.bad_sectors, "bad sector") : null,
    d.media_errors ? count(d.media_errors, "media error") : null,
  ];
  return parts.filter(Boolean).join(", ");
}

function Row({ drive }: { drive: Drive }) {
  const [Icon, tone, word] = HEALTH[drive.health];
  return (
    <li className="flex min-w-0 flex-col gap-1 rounded-xl border border-border bg-bg/40 p-3.5">
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-x-3 gap-y-1">
        <span className="min-w-0 font-medium break-all">{drive.name}</span>
        <span className={cn("flex items-center gap-1.5 text-sm", tone)}>
          <Icon className="size-4 shrink-0" aria-hidden />
          {word}
        </span>
      </div>
      {drive.note && <p className={cn("text-sm break-words", tone)}>{drive.note}</p>}
      <p className="text-xs break-words text-fg-2">{facts(drive)}</p>
      {drive.folders.length > 0 && (
        <p className="text-xs break-all text-fg-2">holds {drive.folders.join(", ")}</p>
      )}
    </li>
  );
}

export function DrivesCard() {
  // "vitals" comes every 15 s; the drives are read every ten minutes.
  const { data } = useLiveQuery<Drive[]>("/api/drives", ["incident", "vitals"]);
  const [all, setAll] = useState(false);
  if (!data?.length) return null;
  const rank = (d: Drive) => (URGENCY.indexOf(d.health) + 1 || URGENCY.length + 1);
  const drives = [...data].sort((a, b) => rank(a) - rank(b));
  return (
    <Card>
      <CardHeader>
        <CardTitle>Drives</CardTitle>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-2">
          {(all ? drives : drives.slice(0, SHOWN)).map((d) => (
            <Row key={d.name} drive={d} />
          ))}
        </ul>
        {drives.length > SHOWN && (
          <Button size="sm" className="mt-3" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${drives.length}`}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
