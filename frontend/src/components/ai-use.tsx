import { clock } from "@/lib/format";
import type { AiUse, ModelUse, Use } from "@/lib/types";

const exact = (n: number) => n.toLocaleString("en-US");

/** 950, 1.2k, 340k, 1.2M: short enough for a phone. */
export function short(n: number): string {
  if (n < 1000) return String(n);
  if (n < 9950) return `${(n / 1000).toFixed(1)}k`;
  if (n < 999_500) return `${Math.round(n / 1000)}k`;
  return `${(n / 1e6).toFixed(n < 9_950_000 ? 1 : 0)}M`;
}

/** A short number; the exact one for a screen reader and on hover. */
function Count({ n }: { n: number }) {
  if (n < 1000) return <>{n}</>;
  return (
    <span title={exact(n)}>
      <span aria-hidden="true">{short(n)}</span>
      <span className="sr-only">{exact(n)}</span>
    </span>
  );
}

const money = (n: number) =>
  n > 0 && n < 0.01 ? "under 0.01" : n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

function Cell({ use }: { use: Use }) {
  if (use.runs === 0) return <td className="py-1.5 pl-2 align-top text-fg-2">not used</td>;
  const told = use.input + use.output + use.unsplit > 0;
  return (
    <td className="py-1.5 pl-2 align-top">
      <div>
        <Count n={use.runs} /> {use.runs === 1 ? "run" : "runs"}
        {use.failed > 0 && <span className="text-fg-2"> ({use.failed} failed)</span>}
      </div>
      <div className="text-fg-2">
        {!told && "tokens not told by the server"}
        {told && use.untold > 0 && <div>at least:</div>}
        {use.input + use.output > 0 && (
          <>
            <div>
              <Count n={use.input} /> in
              {use.cached > 0 && (
                <>
                  {" "}
                  (<Count n={use.cached} /> cached)
                </>
              )}
            </div>
            <div>
              <Count n={use.output} /> out
            </div>
          </>
        )}
        {use.unsplit > 0 && (
          <div>
            <Count n={use.unsplit} /> not split
          </div>
        )}
      </div>
      {use.amount != null && told && <div>about {money(use.amount)}</div>}
    </td>
  );
}

function Name({ m }: { m: ModelUse }) {
  return (
    <th scope="row" className="py-1.5 text-left align-top font-normal [overflow-wrap:anywhere]">
      {m.model || "default model"}
      <div className="text-fg-2">
        {m.provider} · <span className="whitespace-nowrap">tier {m.tier}</span>
        {!m.configured && " · no longer configured"}
        {m.subscription && " · subscription"}
      </div>
      {!!(m.right || m.wrong) && (
        <div>
          {m.right ?? 0} right, {m.wrong ?? 0} wrong
        </div>
      )}
    </th>
  );
}

/** The daily limit of the first AI and what each model was used. */
export function AiUsage({ ai }: { ai: AiUse }) {
  const { limit, models } = ai;
  const priced = models.some((m) => m.month.amount != null && m.month.runs > 0);
  return (
    <div className="border-t border-border py-1.5 text-sm break-words">
      {limit && (
        <div className="flex flex-wrap justify-between gap-x-4">
          <span>{limit.every ? "Runs started by itself today" : "Runs of paid models started by itself today"}</span>
          <span className="num ml-auto">
            {limit.used} / {limit.limit}
          </span>
        </div>
      )}
      {limit?.reached && (
        <p className="text-warn">
          {limit.limit === 0
            ? "The limit is 0: the AI is asked only when you press Investigate or use the chat."
            : `The limit is used up until ${clock(limit.until)}: ${
                limit.every ? "new problems get no AI explanation" : "models that cost money are not asked"
              }. To ask more often, raise models.default.daily_budget.`}
        </p>
      )}
      {models.length > 0 && (
        <table className="num mt-1 w-full table-fixed text-xs">
          <thead className="text-fg-2">
            <tr>
              <th scope="col" className="w-2/5 text-left font-normal">
                Model
              </th>
              <th scope="col" className="pl-2 text-left font-normal">
                Today (UTC)
              </th>
              <th scope="col" className="pl-2 text-left font-normal">
                Last 30 days
              </th>
            </tr>
          </thead>
          <tbody>
            {models.map((m) => (
              <tr key={`${m.tier}/${m.provider}/${m.model}`} className="border-t border-border">
                <Name m={m} />
                <Cell use={m.today} />
                <Cell use={m.month} />
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {priced && (
        <p className="pt-1 text-xs text-fg-2">
          Amounts are estimates from the prices in your config, in their currency. Not in them: tools of the
          provider, taxes, and requests that broke off.
        </p>
      )}
    </div>
  );
}
