import { Link } from "react-router";
import { clock, duration } from "@/lib/format";
import type { IncidentRow } from "@/lib/types";
import { cn, hasHappened } from "@/lib/utils";
import { HostEventBadge } from "./settle";
import { SeverityBadge, StateBadge } from "./status";

export function IncidentItem({ inc }: { inc: IncidentRow }) {
  const active = inc.state === "open" || inc.state === "diagnosed";
  return (
    <Link
      to={`/incidents/${inc.id}`}
      className={cn(
        "relative block overflow-hidden rounded-xl border border-border bg-bg/40 py-2.5 pr-3 pl-4 transition-colors hover:border-fg-2/30 hover:bg-surface-2/50",
      )}
    >
      {/* Severity rail; the badge carries the word. */}
      <span
        aria-hidden
        className={cn(
          "absolute inset-y-2 left-1.5 w-[3px] rounded-full",
          !active || inc.muted || inc.severity === "info"
            ? "bg-track"
            : inc.severity === "critical"
              ? "bg-bad-fill"
              : inc.severity === "major"
                ? "bg-warn-fill"
                : "bg-fg-2/40",
        )}
      />
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{inc.affected.join(", ") || inc.title}</span>
        <SeverityBadge severity={inc.severity} />
        <StateBadge state={inc.state} muted={inc.muted} info={inc.severity === "info"} />
        {inc.flapping && <span className="text-xs text-warn">flapping</span>}
        {inc.host_event && <HostEventBadge ev={inc.host_event} openedAt={inc.opened_at} />}
        <span className="num ml-auto text-xs text-fg-2">#{inc.id}</span>
      </div>
      <div className="mt-1 text-sm">{inc.summary ?? inc.title}</div>
      {inc.probable_cause && (
        <div className="mt-0.5 line-clamp-2 text-sm text-fg-2">{inc.probable_cause}</div>
      )}
      <div className="mt-1.5 flex flex-wrap gap-x-3 text-xs text-fg-2">
        <span>since {clock(inc.down_since)}</span>
        <span>
          {inc.severity === "info"
            ? "seen for "
            : !active
              ? "lasted "
              : hasHappened(inc.fingerprint) // a login or a new user: nothing is down
                ? "open for "
                : "down for "}
          <span className="num">{duration(inc.down_since, inc.recovered_at ?? inc.resolved_at)}</span>
        </span>
        {inc.confidence != null && (
          <span>
            confidence <span className="num">{inc.confidence.toFixed(2)}</span>
          </span>
        )}
        {inc.ack_by && <span>ack by {inc.ack_by}</span>}
      </div>
    </Link>
  );
}
