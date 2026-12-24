import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { clock } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { Area, AreaState, Coverage } from "@/lib/types";
import { cn } from "@/lib/utils";

const DOCS = "https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/";

/** The word carries the meaning; the colour only helps. In the order they are shown. */
const STATES: Record<AreaState, { word: string; color: string; order: number }> = {
  failing: { word: "Not working", color: "text-warn", order: 0 },
  no_access: { word: "No access", color: "text-warn", order: 0 },
  unset: { word: "Not set up", color: "text-fg", order: 1 },
  starting: { word: "Starting", color: "text-fg-2", order: 2 },
  watching: { word: "Watching", color: "text-ok", order: 2 },
  off: { word: "Switched off", color: "text-fg-2", order: 3 },
  missing: { word: "Not here", color: "text-fg-2", order: 3 },
};

// AI, messages and heartbeat watch nothing: they are who is told.
const word = (a: Area) => (a.told && a.state === "watching" ? "Set up" : STATES[a.state].word);

const useCoverage = () => useLiveQuery<Coverage>("/api/coverage", ["vitals", "incident", "services", "images"]);

/** One quiet line on the overview. Nothing when the server cannot say. */
export function WatchingLine() {
  const { data } = useCoverage();
  if (!data?.areas) return null;
  const counted = data.areas.filter((a) => a.state !== "off" && a.state !== "missing");
  const watching = counted.filter((a) => a.state === "watching").length;
  const help = counted.filter((a) => a.state === "failing" || a.state === "no_access").length;
  return (
    <p className="-mt-3 px-1 text-xs text-fg-2">
      <Link to="/settings#watching" className="font-medium text-accent hover:underline">
        Watching <span className="num">{watching}</span> of <span className="num">{counted.length}</span> areas
      </Link>
      {help > 0 && (
        <span className="text-warn">
          {" "}
          · <span className="num">{help}</span> need{help === 1 ? "s" : ""} your help
        </span>
      )}
    </p>
  );
}

export function WatchingCard() {
  const { data, reload } = useCoverage();
  const { hash } = useLocation();
  const [error, setError] = useState<string | null>(null);
  const card = useRef<HTMLDivElement>(null);
  const loaded = !!data?.areas;
  // The router does not scroll to a fragment, and the card is there only once it has loaded.
  useEffect(() => {
    if (loaded && hash === "#watching") card.current?.scrollIntoView?.();
  }, [loaded, hash]);
  if (!data?.areas) return null;

  async function hide(id: string, hidden: boolean) {
    const path = `/api/coverage/suggestions/${id}/hide`;
    try {
      await (hidden ? api.post(path) : api.del(path));
      setError(null);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  const areas = [...data.areas].sort((a, b) => STATES[a.state].order - STATES[b.state].order);
  return (
    <div id="watching" ref={card} className="min-w-0 scroll-mt-20 lg:col-span-2">
      <Card>
        <CardHeader>
          <CardTitle>What is watched</CardTitle>
        </CardHeader>
        <CardContent>
          {data.suggestions.map((s) => (
            <div key={s.id} className="mb-2 flex flex-wrap items-center gap-2 rounded-xl border border-border p-3 text-sm">
              <p className="min-w-0 flex-[1_1_16rem] break-words">
                {s.text} <DocsLink anchor={s.docs} about={s.id} />
              </p>
              <Button size="sm" onClick={() => void hide(s.id, true)}>
                I do not need this
              </Button>
            </div>
          ))}
          {error && <p className="pb-2 text-sm text-bad">{error}</p>}
          <ul className="grid grid-cols-1 gap-x-6 text-sm md:grid-cols-2">
            {areas.map((a) => (
              <li
                key={a.id}
                className={cn("min-w-0 border-t border-border py-2 break-words", STATES[a.state].order === 3 && "text-fg-2")}
              >
                <div className="flex flex-wrap justify-between gap-x-3">
                  <span className="font-medium">{a.title}</span>
                  <span className={cn("font-semibold", STATES[a.state].color)}>{word(a)}</span>
                </div>
                {a.detail && <div className="text-fg-2 [overflow-wrap:anywhere]">{a.detail}</div>}
                {a.reason && (
                  <div>
                    {a.reason}
                    {a.until && <> Until {clock(a.until)}.</>}
                  </div>
                )}
                {a.state !== "watching" || a.reason ? (
                  <div className="text-fg-2">
                    {a.fix && <>{a.fix} </>}
                    {a.state !== "starting" && <DocsLink anchor={a.docs} about={a.title} />}
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
          {data.hidden.length > 0 && (
            <details className="pt-2 text-sm text-fg-2">
              <summary className="cursor-pointer">Hidden suggestions ({data.hidden.length})</summary>
              {data.hidden.map((s) => (
                <div key={s.id} className="flex flex-wrap items-center gap-2 pt-2">
                  <p className="min-w-0 flex-[1_1_16rem] break-words">{s.text}</p>
                  <Button size="sm" onClick={() => void hide(s.id, false)}>
                    Show again
                  </Button>
                </div>
              ))}
            </details>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function DocsLink({ anchor, about }: { anchor: string; about: string }) {
  return (
    <a
      href={DOCS + anchor}
      target="_blank"
      rel="noreferrer"
      aria-label={`Docs: ${about}`}
      className="font-medium text-accent underline"
    >
      Docs
    </a>
  );
}
