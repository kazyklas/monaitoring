import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { copyText } from "@/lib/clipboard";

export function CopyLine({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="group flex items-start gap-2 rounded-xl border border-border bg-bg/50 px-3 py-2">
      <code className="num min-w-0 flex-1 text-xs break-all whitespace-pre-wrap">{text}</code>
      <button
        className="shrink-0 text-fg-2 hover:text-fg"
        aria-label="Copy"
        onClick={async () => {
          // Also on plain http://, as the dashboard often is at home.
          if (await copyText(text)) {
            setDone(true);
            setTimeout(() => setDone(false), 1200);
          }
        }}
      >
        {done ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />}
      </button>
    </div>
  );
}
