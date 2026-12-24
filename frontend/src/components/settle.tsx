import { FlaskConical, Hourglass, RotateCw } from "lucide-react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge";
import { clock, full } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { HostEvent, SettleStatus } from "@/lib/types";

/** "a mute that never ends" is stored as the year 9999. */
export function isForever(iso: string | null | undefined): boolean {
  return !!iso && new Date(iso).getUTCFullYear() >= 9999;
}

export function hostEventShort(ev: HostEvent): string {
  return ev.kind === "boot" ? "after boot" : "after rebuild";
}

/** "opened 3 min after the NixOS rebuild to generation 42 at 09:12" */
export function hostEventText(ev: HostEvent, openedAt: string, sentence = false): string {
  const mins = Math.max(0, Math.round((new Date(openedAt).getTime() - new Date(ev.ts).getTime()) / 60000));
  return `${sentence ? "Opened" : "opened"} ${mins} min after the ${ev.detail} at ${clock(ev.ts)}`;
}

export function HostEventBadge({ ev, openedAt }: { ev: HostEvent; openedAt: string }) {
  return (
    <Badge className="border-warn/30 bg-warn/10 text-warn" title={hostEventText(ev, openedAt)}>
      <RotateCw className="size-3" aria-hidden />
      {hostEventShort(ev)}
    </Badge>
  );
}

/** On every page of `monaitoring demo`. */
function DemoBanner() {
  return (
    <div
      role="status"
      className="mb-4 flex items-start gap-3 rounded-2xl border border-accent/40 bg-accent-soft px-4 py-2.5 text-sm"
    >
      <FlaskConical className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden />
      <span className="min-w-0">
        <span className="font-medium">Demo: nothing here is real.</span> The buttons ask for a key:{" "}
        <code className="num font-semibold">demo</code> (enter it under{" "}
        <Link to="/settings" className="font-medium text-accent hover:underline">
          Settings
        </Link>
        ).
      </span>
    </div>
  );
}

/** Shown on every page while notifications are held after a boot or rebuild. */
export function SettleBanner() {
  const { data } = useLiveQuery<SettleStatus>("/api/settle", ["settle"]);
  if (data?.demo) return <DemoBanner />;
  if (!data?.active || !data.cause || !data.until) return null;
  const what = data.cause.kind === "boot" ? "after boot" : "after a NixOS rebuild";
  return (
    <div
      role="status"
      className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-2xl border border-warn/30 bg-warn/10 px-4 py-2.5 text-sm"
    >
      <Hourglass className="size-4 shrink-0 text-warn" aria-hidden />
      <span className="font-medium">Settling {what}</span>
      <span className="text-fg-2">
        <span title={full(data.cause.ts)}>
          {data.cause.detail} at {clock(data.cause.ts)}.
        </span>{" "}
        Incidents open as usual; notifications and diagnosis resume at{" "}
        <span className="num font-medium text-fg" title={full(data.until)}>
          {clock(data.until)}
        </span>
        {data.notify_critical ? " (critical incidents are sent now)" : ""}. What is still failing then
        is sent in one summary.
      </span>
    </div>
  );
}
