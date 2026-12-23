import { BellOff } from "lucide-react";
import { Link } from "react-router";
import { clock } from "@/lib/format";
import type { FailingNotifier } from "@/lib/types";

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
        <div key={f.notifier} className="flex items-start gap-3 rounded-2xl border border-bad/40 bg-bad/10 p-4">
          <BellOff className="mt-0.5 size-5 shrink-0 text-bad" aria-hidden />
          <div className="min-w-0 break-words">
            <div className="font-semibold">Alerts to {f.notifier} are not arriving</div>
            <div className="mt-0.5 text-sm">{f.error}</div>
            <div className="mt-1 text-sm">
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
            </div>
            <div className="mt-0.5 text-sm text-fg-2">
              Since {clock(f.since)} · {f.waiting} message{f.waiting === 1 ? "" : "s"} waiting
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
