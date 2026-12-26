import { CirclePause } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { api, getToken } from "@/lib/api";
import { clock, full } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { HostEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

const CRITICAL_AFTER_MS = 4 * 3600 * 1000; // as settle.py has it

const LENGTHS = [
  { minutes: 30, label: "30 min" },
  { minutes: 60, label: "1 h" },
  { minutes: 240, label: "4 h" },
];

/** Only for somebody who may change things. */
function useMayPause(): boolean {
  const { info } = useSession();
  return !!(info?.signed_in || getToken());
}

/** The pages that show the pause listen for this one: the live stream may be down. */
export const PAUSE_CHANGED = "monaitoring:pause";

function changed() {
  window.dispatchEvent(new Event(PAUSE_CHANGED));
}

/** "Pause" in the bar, with the length and an optional reason. */
export function PauseButton({ className, panel }: { className?: string; panel?: string }) {
  const may = useMayPause();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  // Escape and a press elsewhere close it. Asked of the whole page: Safari does not focus a
  // button that was clicked.
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const away = (e: PointerEvent) => {
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", key);
    document.addEventListener("pointerdown", away);
    return () => {
      document.removeEventListener("keydown", key);
      document.removeEventListener("pointerdown", away);
    };
  }, [open]);
  if (!may) return null;

  async function start(minutes: number) {
    setBusy(true);
    setError("");
    try {
      await api.post("/api/pause", { minutes, reason });
      setOpen(false);
      setReason("");
      changed();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  // Enter in the reason field takes the middle length.
  function submit(e: FormEvent) {
    e.preventDefault();
    void start(60);
  }

  return (
    <div ref={box} className={cn("relative", className)}>
      <Button size="sm" aria-expanded={open} onClick={() => setOpen(!open)}>
        <CirclePause aria-hidden />
        <span className="max-[359px]:sr-only">Pause</span>
      </Button>
      {open && (
        <form
          onSubmit={submit}
          aria-label="Pause messages"
          className={cn(
            "absolute z-40 mt-2 flex w-64 flex-col gap-3 rounded-2xl border border-border bg-surface-solid p-3 text-sm shadow-lg",
            panel,
          )}
        >
          <p className="text-fg-2">Send no messages for a while. Problems are still recorded.</p>
          <label className="flex flex-col gap-1">
            <span className="text-xs text-fg-2">Reason (optional)</span>
            <input
              value={reason}
              maxLength={200}
              onChange={(e) => setReason(e.target.value)}
              placeholder="new disk"
              className="h-9 min-w-0 rounded-xl border border-border bg-bg px-3 text-base sm:text-sm"
            />
          </label>
          <div className="flex gap-2">
            {LENGTHS.map(({ minutes, label }) => (
              <Button
                key={minutes}
                type={minutes === 60 ? "submit" : "button"}
                className="flex-1"
                disabled={busy}
                onClick={minutes === 60 ? undefined : () => void start(minutes)}
              >
                {label}
              </Button>
            ))}
          </div>
          {error && (
            <p role="alert" className="text-bad">
              {error}
            </p>
          )}
        </form>
      )}
    </div>
  );
}

/** On every page while a pause runs. */
export function PauseBanner({ pause }: { pause: HostEvent }) {
  const may = useMayPause();
  const [error, setError] = useState("");
  const criticalFrom = new Date(pause.ts).getTime() + CRITICAL_AFTER_MS;
  const long = Date.now() >= criticalFrom;

  async function end() {
    setError("");
    try {
      await api.del("/api/pause");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    changed();
  }

  return (
    <div
      role="status"
      className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-2xl border border-warn/30 bg-warn/10 px-4 py-2.5 text-sm"
    >
      <CirclePause className="size-4 shrink-0 text-warn" aria-hidden />
      <span className="min-w-0 flex-1 basis-60">
        <span className="font-medium" title={full(pause.until)}>
          Paused until {clock(pause.until)}
        </span>
        {pause.detail && ` (${pause.detail})`}.{" "}
        <span className="text-fg-2">
          {long
            ? "Problems are recorded. Only critical ones are sent, because the pause is older than 4 hours."
            : "Problems are recorded, no messages are sent."}
          {!long && criticalFrom < new Date(pause.until ?? 0).getTime()
            ? ` Critical ones are sent from ${clock(new Date(criticalFrom).toISOString())}.`
            : ""}
        </span>
        {error && (
          <span role="alert" className="block text-bad">
            {error}
          </span>
        )}
      </span>
      {may && (
        <Button size="sm" onClick={() => void end()}>
          End the pause
        </Button>
      )}
    </div>
  );
}
