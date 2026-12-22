import { Check, Copy } from "lucide-react";
import { useState } from "react";

export function CopyLine({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="group flex items-start gap-2 rounded-md border border-border bg-bg px-2 py-1.5">
      <code className="num min-w-0 flex-1 text-xs break-all whitespace-pre-wrap">{text}</code>
      <button
        className="shrink-0 text-fg-2 hover:text-fg"
        aria-label="Copy"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setDone(true);
            setTimeout(() => setDone(false), 1200);
          } catch {
            /* clipboard needs a secure context */
          }
        }}
      >
        {done ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />}
      </button>
    </div>
  );
}
