import { FlaskConical, Hourglass, Moon, RotateCw } from "lucide-react";
import { useEffect } from "react";
import { Link } from "react-router";
import { PAUSE_CHANGED, PauseBanner } from "@/components/pause";
import { Badge } from "@/components/ui/badge";
import { clock, full } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { HostEvent, SettleStatus } from "@/lib/types";

/** "a mute that never ends" is stored as the year 9999. */
export function isForever(iso: string | null | undefined): boolean {
  return !!iso && new Date(iso).getUTCFullYear() >= 9999;
}

export function hostEventShort(ev: HostEvent): string {
  if (ev.kind === "pause") return "during pause";
  return ev.kind === "boot" ? "after boot" : "after rebuild";
}

/** "opened 3 min after the NixOS rebuild to generation 42 at 09:12" */
export function hostEventText(ev: HostEvent, openedAt: string, sentence = false): string {
  const mins = Math.max(0, Math.round((new Date(openedAt).getTime() - new Date(ev.ts).getTime()) / 60000));
  const opened = `${sentence ? "Opened" : "opened"} ${mins} min after`;
  if (ev.kind === "pause") {
    const reason = ev.detail ? ` (${ev.detail})` : "";
    return `${opened} monaitoring was paused at ${clock(ev.ts)}${reason}`;
  }
  return `${opened} the ${ev.detail} at ${clock(ev.ts)}`;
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

/** Quiet hours, which are wanted: no warning colour. */
function QuietLine({ until, after }: { until: string; after: boolean }) {
  return (
    <div
      role="status"
      className="mb-4 flex items-start gap-3 rounded-2xl border border-border bg-surface px-4 py-2.5 text-sm"
    >
      <Moon className="mt-0.5 size-4 shrink-0 text-fg-2" aria-hidden />
      <span className="min-w-0 text-fg-2">
        {after ? "After that it is quiet" : "Quiet"} until{" "}
        <span className="num font-medium text-fg" title={full(until)}>
          {clock(until)}
        </span>
        : only critical problems are sent.
      </span>
    </div>
  );
}

/** Shown on every page while notifications are held: a pause, a boot, a rebuild or quiet hours. */
export function SettleBanner() {
  const { data, reload } = useLiveQuery<SettleStatus>("/api/settle", ["settle"]);
  useEffect(() => {
    const again = () => void reload();
    window.addEventListener(PAUSE_CHANGED, again);
    return () => window.removeEventListener(PAUSE_CHANGED, again);
  }, [reload]);
  const pause = data?.cause?.kind === "pause" ? data.cause : null;
  if (data?.demo)
    return (
      <>
        <DemoBanner />
        {pause && <PauseBanner pause={pause} />}
      </>
    );
  const after = data?.quiet_until ? <QuietLine until={data.quiet_until} after /> : null;
  if (pause)
    return (
      <>
        <PauseBanner pause={pause} />
        {after}
      </>
    );
  if (!data?.active || !data.cause || !data.until) return null;
  if (data.cause.kind === "quiet_hours") return <QuietLine until={data.until} after={false} />;
  const what = data.cause.kind === "boot" ? "after boot" : "after a NixOS rebuild";
  return (
    <>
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
          Incidents open as usual; {data.quiet_until ? "diagnosis resumes" : "notifications and diagnosis resume"} at{" "}
          <span className="num font-medium text-fg" title={full(data.until)}>
            {clock(data.until)}
          </span>
          {data.notify_critical ? " (critical incidents are sent now)" : ""}.
          {data.quiet_until ? "" : " What is still failing then is sent in one summary."}
        </span>
      </div>
      {after}
    </>
  );
}
