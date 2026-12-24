import { BellOff, EyeOff, Info, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { clock } from "@/lib/format";
import type { BrokenCheck, FailingNotifier } from "@/lib/types";

/** The notification channels that are not working, so a broken one is seen on the first page. */
// Empty also when an older monaitoring answers, without the field.
export function FailingChannels({
  failing = [],
  inSettings = false,
}: {
  failing?: FailingNotifier[];
  inSettings?: boolean; // the Send test button is already there
}) {
  if (failing.length === 0) return null;
  return (
    <div role="alert" className="flex flex-col gap-2">
      {failing.map((f) => (
        <ProblemBox
          key={f.notifier}
          icon={BellOff}
          title={`Alerts to ${f.notifier} are not arriving`}
          error={f.error}
          since={
            <>
              Since {clock(f.since)} · {f.waiting} message{f.waiting === 1 ? "" : "s"} waiting
            </>
          }
        >
          Check that the service is running and that its address and key are right, then use Send test
          {inSettings ? (
            "."
          ) : (
            <>
              {" in "}
              <Link to="/settings" className="font-medium text-accent underline">
                Settings
              </Link>
              .
            </>
          )}
        </ProblemBox>
      ))}
    </div>
  );
}

/** The checks of monaitoring itself that stopped working: what they watch is not watched.
 * One box for all of them: when everything breaks at once, they must not fill the page. */
// Empty also when an older monaitoring answers, without the field.
export function BrokenChecks({ checks = [] }: { checks?: BrokenCheck[] }) {
  if (checks.length === 0) return null;
  const one = checks.length === 1 ? checks[0] : null;
  return (
    <div role="alert">
      <ProblemBox
        icon={EyeOff}
        title={one ? one.title : "monaitoring cannot run several of its checks"}
        error={
          one ? (
            one.error
          ) : (
            <ul className="flex flex-col gap-1">
              {checks.map((c) => (
                <li key={c.check}>
                  <span className="font-medium">{c.title}</span>: {c.error}{" "}
                  <span className="text-fg-2">· since {clock(c.since)}</span>
                </li>
              ))}
            </ul>
          )
        }
        since={one && <>Since {clock(one.since)}</>}
      >
        Look at the log of monaitoring (<code className="num">journalctl -u monaitoring</code>, or the log of its
        container); if it stays, report it as a bug.
      </ProblemBox>
    </div>
  );
}

/** What is left to set up: the sentences say what is wrong and what to do. */
// Empty also when an older monaitoring answers, without the field.
export function SetupHints({ hints = [] }: { hints?: string[] }) {
  if (hints.length === 0) return null;
  return (
    <div role="alert" className="flex items-start gap-3 rounded-2xl border border-warn/30 bg-warn/10 p-4">
      <Info className="mt-0.5 size-5 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0 break-words">
        <div className="font-semibold">Setup is not finished</div>
        {hints.map((hint) => (
          <p key={hint} className="mt-1 text-sm">
            {hint}
          </p>
        ))}
      </div>
    </div>
  );
}

function ProblemBox({
  icon: Icon,
  title,
  error,
  since,
  children,
}: {
  icon: LucideIcon;
  title: string;
  error: ReactNode;
  since: ReactNode; // null when the lines above it say since when
  children: ReactNode; // what to do
}) {
  return (
    <div className="flex items-start gap-3 rounded-2xl border border-bad/40 bg-bad/10 p-4">
      <Icon className="mt-0.5 size-5 shrink-0 text-bad" aria-hidden />
      <div className="min-w-0 break-words">
        <div className="font-semibold">{title}</div>
        <div className="mt-0.5 text-sm">{error}</div>
        <div className="mt-1 text-sm">{children}</div>
        {since && <div className="mt-0.5 text-sm text-fg-2">{since}</div>}
      </div>
    </div>
  );
}
