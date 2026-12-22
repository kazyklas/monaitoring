import { Link } from "react-router";
import { clock, duration } from "@/lib/format";
import type { IncidentRow } from "@/lib/types";
import { SeverityBadge, StateBadge } from "./status";

export function IncidentItem({ inc }: { inc: IncidentRow }) {
  const active = inc.state === "open" || inc.state === "diagnosed";
  return (
    <Link
      to={`/incidents/${inc.id}`}
      className="block rounded-md border border-border bg-surface px-3 py-2 hover:border-fg-2/40"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{inc.affected.join(", ") || inc.title}</span>
        <SeverityBadge severity={inc.severity} />
        <StateBadge state={inc.state} muted={inc.muted} />
        {inc.flapping && <span className="text-xs text-warn">flapping</span>}
        <span className="num ml-auto text-xs text-fg-2">#{inc.id}</span>
      </div>
      <div className="mt-1 text-sm">{inc.summary ?? inc.title}</div>
      {inc.probable_cause && (
        <div className="mt-0.5 line-clamp-2 text-sm text-fg-2">{inc.probable_cause}</div>
      )}
      <div className="mt-1 flex flex-wrap gap-x-3 text-xs text-fg-2">
        <span>since {clock(inc.down_since)}</span>
        <span>
          {active ? "down for " : "lasted "}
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
