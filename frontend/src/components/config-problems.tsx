import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { ConfigProblem } from "@/lib/types";
import { cn } from "@/lib/utils";

/** The word carries the meaning; the colour only helps. */
const LEVELS = {
  error: { word: "Cannot work", color: "text-bad" },
  warning: { word: "Warning", color: "text-warn" },
  hint: { word: "Hint", color: "text-fg-2" },
} as const;

/** What the config names and is not right, until it is fixed. Nothing when all is well. */
export function ConfigProblems({ problems }: { problems: ConfigProblem[] }) {
  if (problems.length === 0) return null;
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle>Config check</CardTitle>
        <span className="text-xs text-fg-2">File problems go away when fixed. A change of the config needs a restart.</span>
      </CardHeader>
      <CardContent>
        <ul className="text-sm">
          {problems.map((p) => (
            <li key={`${p.key} ${p.text}`} className="border-t border-border py-1.5 break-words first:border-0">
              <span className={cn("font-semibold", LEVELS[p.level].color)}>{LEVELS[p.level].word}</span>{" "}
              <code className="num break-all">{p.key}</code>
              <span className="block text-fg-2 first-letter:uppercase">{p.text.replaceAll("`", "")}</span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
