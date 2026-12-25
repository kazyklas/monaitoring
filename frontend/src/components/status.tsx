import { AlertTriangle, BellOff, CheckCircle2, CircleHelp, XCircle } from "lucide-react";
import type { IncidentState, ServiceStatus, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "./ui/badge";

// Status is never colour alone: every mark has an icon and a word.
const STATUS: Record<
  ServiceStatus,
  { label: string; color: string; icon: typeof CheckCircle2 }
> = {
  ok: { label: "OK", color: "text-ok", icon: CheckCircle2 },
  degraded: { label: "Degraded", color: "text-warn", icon: AlertTriangle },
  down: { label: "Down", color: "text-bad", icon: XCircle },
  muted: { label: "Muted", color: "text-muted", icon: BellOff },
  unknown: { label: "Unknown", color: "text-muted", icon: CircleHelp },
};

export function StatusMark({
  status,
  showLabel = true,
  label,
  className,
}: {
  status: ServiceStatus;
  showLabel?: boolean;
  /** Instead of the usual word for the status. */
  label?: string;
  className?: string;
}) {
  const s = STATUS[status];
  const Icon = s.icon;
  return (
    <span className={cn("status-mark inline-flex shrink-0 items-center gap-1 whitespace-nowrap", s.color, className)}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      {showLabel ? (
        <span className="text-xs font-medium">{label ?? s.label}</span>
      ) : (
        <span className="sr-only">{label ?? s.label}</span>
      )}
    </span>
  );
}

const SEVERITY: Record<Severity, string> = {
  critical: "border-bad/40 bg-bad/10 text-bad",
  major: "border-warn/40 bg-warn/10 text-warn",
  minor: "border-border text-fg-2",
  info: "border-dashed border-border text-muted",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge className={SEVERITY[severity]}>{severity}</Badge>;
}

const STATE: Record<IncidentState, { label: string; status: ServiceStatus }> = {
  open: { label: "Open", status: "down" },
  diagnosed: { label: "Diagnosed", status: "down" },
  recovered: { label: "Recovered", status: "ok" },
  resolved: { label: "Resolved", status: "ok" },
};

export function StateBadge({
  state,
  muted,
  info,
}: {
  state: IncidentState;
  muted?: boolean;
  /** Severity info: an open one is nothing that is down. */
  info?: boolean;
}) {
  const s = STATE[state];
  const active = state === "open" || state === "diagnosed";
  const look = STATUS[muted && active ? "muted" : info && active ? "unknown" : s.status];
  const Icon = look.icon;
  const color = look.color;
  return (
    <Badge className={cn("status-mark", color)}>
      <Icon className="size-3" aria-hidden />
      {s.label}
      {muted ? " · muted" : ""}
    </Badge>
  );
}
