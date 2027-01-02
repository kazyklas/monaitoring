import { useState } from "react";
import { Link } from "react-router";
import { AiUsage } from "@/components/ai-use";
import { ConfigProblems } from "@/components/config-problems";
import { WatchingCard } from "@/components/coverage";
import { DashboardAddress } from "@/components/dashboard-address";
import { Part } from "@/components/errors";
import { BrokenChecks, FailingChannels } from "@/components/failing";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api, getToken, setToken } from "@/lib/api";
import { clock, settingText } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import { signIn, signOut, useSession } from "@/lib/session";
import type { ContextSource, ModelTest, Settings } from "@/lib/types";

/** The type is added when the name does not say it: "phone (ntfy)", but "ntfy-2". */
function notifierLabel(name: string, type: string): string {
  const madeUp = name === type || (name.startsWith(`${type}-`) && /^\d+$/.test(name.slice(type.length + 1)));
  return madeUp ? name : `${name} (${type})`;
}

function testLine(r: ModelTest): string {
  const label = `Tier ${r.tier}${r.fallback ? ` fallback ${r.fallback}` : ""} · ${r.provider} · ${r.model}`;
  return `${label}: ${r.ok ? `ok (${r.seconds.toFixed(1)} s)` : r.error}`;
}

/** Where the size of a model's context comes from. */
const CONTEXT_SOURCE: Record<ContextSource, string> = {
  config: "set with context_tokens",
  server: "the server says so",
  assumed: "assumed, the server has not said",
  refusal: "from a refusal of the server",
  cut: "the server cut a longer text",
};

export function SettingsPage() {
  // "vitals" comes every 15 s: a channel starts to count as broken without any other event.
  const { data, error, reload } = useLiveQuery<Settings>("/api/settings", ["incident", "vitals"]);
  const [token, setTok] = useState(getToken());
  const [saved, setSaved] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const { info } = useSession();
  const [test, setTest] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [answers, setAnswers] = useState<{ text: string; bad: boolean }[]>([]);
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? "system");

  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;

  async function sendTest() {
    setTest("Sending...");
    try {
      const out = await api.post<{ notifier: string; ok: boolean; error: string | null }[]>("/api/notify/test");
      setTest(out.length ? out.map((r) => `${r.notifier}: ${r.ok ? "sent" : r.error}`).join("\n") : "No notifiers configured.");
    } catch (e) {
      setTest(e instanceof Error ? e.message : String(e));
    }
  }

  async function testModels() {
    setAsking(true);
    setAnswers([]);
    try {
      const out = await api.post<ModelTest[]>("/api/models/test");
      setAnswers(out.map((r) => ({ text: testLine(r), bad: !r.ok })));
      reload(); // the state of Claude Code may have changed
    } catch (e) {
      setAnswers([{ text: e instanceof Error ? e.message : String(e), bad: true }]);
    } finally {
      setAsking(false);
    }
  }

  /** Keeps the token for the buttons, and logs in with it to see what needs a login. */
  async function save() {
    setRefused(null);
    setToken(token);
    setSaved(true);
    if (!token.trim()) return;
    try {
      await signIn(token);
    } catch (e) {
      const text = e instanceof Error ? e.message : String(e);
      setRefused(`Saved, but the login did not work: ${text}. Check the token and save it again.`);
    }
  }

  async function leave() {
    setRefused(null);
    try {
      await signOut();
    } catch (e) {
      setRefused(e instanceof Error ? e.message : String(e));
    }
  }

  async function clearMute(key: string) {
    try {
      await api.del(`/api/mutes/${encodeURIComponent(key)}`);
      await reload();
    } catch (e) {
      setTest(e instanceof Error ? e.message : String(e));
    }
  }

  function applyTheme(t: string) {
    setTheme(t);
    if (t === "system") {
      delete document.documentElement.dataset.theme;
      localStorage.removeItem("monaitoring.theme");
    } else {
      document.documentElement.dataset.theme = t;
      localStorage.setItem("monaitoring.theme", t);
    }
  }

  // On a phone a long value goes below its name instead of squeezing it.
  const row = "flex justify-between gap-4 border-t border-border py-1.5 text-sm first:border-0 max-sm:flex-wrap max-sm:gap-y-0.5";
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <ConfigProblems problems={data.problems ?? []} />
      <Part>
        <WatchingCard />
      </Part>
      <Card>
        <CardHeader>
          <CardTitle>This browser</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          <label className="flex flex-col gap-1">
            <span className="text-fg-2">
              Admin token (from <code className="num">&lt;state_dir&gt;/admin-token</code>), stored in
              this browser only. Behind a proxy that asks for a login, leave it empty.
            </span>
            <div className="flex gap-2">
              <input
                type="password"
                value={token}
                onChange={(e) => {
                  setTok(e.target.value);
                  setSaved(false);
                }}
                className="h-9 min-w-0 flex-1 rounded-full border border-border bg-bg/50 px-4 outline-none focus:border-accent"
                autoComplete="off"
              />
              <Button onClick={() => void save()}>{saved ? "Saved" : "Save"}</Button>
            </div>
          </label>
          {refused && (
            <p role="alert" className="text-bad">
              {refused}
            </p>
          )}
          {data.limited && (
            <p className="text-fg-2">
              Addresses, paths and error texts are only shown to who is logged in. Save the admin
              token here to see them.
            </p>
          )}
          {(getToken() || info?.actor === "admin-token") && (
            <Button className="self-start" onClick={() => void leave()}>
              Sign out
            </Button>
          )}
          <label className="flex items-center justify-between gap-2">
            <span className="text-fg-2">Theme</span>
            <select
              value={theme}
              onChange={(e) => applyTheme(e.target.value)}
              className="h-9 rounded-full border border-border bg-surface-solid px-3"
            >
              <option value="system">follow system</option>
              <option value="dark">dark</option>
              <option value="light">light</option>
            </select>
          </label>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Notifications</CardTitle>
          <Button size="sm" onClick={() => void sendTest()}>
            Send test
          </Button>
        </CardHeader>
        <CardContent>
          {data.notifiers.map((n) => (
            <div key={n.name} className={row}>
              <span className="min-w-0 break-words">
                {notifierLabel(n.name, n.type)}
                <span className="block text-xs text-fg-2">
                  {n.buttons ? "buttons: Seen, Mute 8 h" : n.no_buttons && `no buttons: ${n.no_buttons}`}
                </span>
              </span>
              <span className="shrink-0 text-fg-2">from {n.min_severity}</span>
            </div>
          ))}
          {data.notifiers.length === 0 && <p className="text-sm text-fg-2">None configured.</p>}
          <div className="mt-2 empty:hidden">
            <FailingChannels failing={data.failing} inSettings />
          </div>
          {test && <pre className="mt-2 text-xs whitespace-pre-wrap text-fg-2">{test}</pre>}
          {data.limited ? (
            <p className="mt-2 border-t border-border pt-2 text-sm text-fg-2">
              Address for the links in messages: log in to see this
            </p>
          ) : (
            <DashboardAddress links={data.links} channels={data.notifiers.length} />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>AI diagnosis</CardTitle>
          {Object.values(data.models).some(Boolean) && (
            <Button size="sm" disabled={asking} onClick={() => void testModels()}>
              {asking ? "Asking…" : "Test"}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {/* Always there, so that a screen reader hears what appears in it. */}
          <div role="status" className="flex flex-col gap-1.5 text-xs [overflow-wrap:anywhere] not-empty:pb-2">
            {answers.map((a) => (
              <p key={a.text} className={a.bad ? "text-bad" : "text-fg-2"}>
                {a.text}
              </p>
            ))}
          </div>
          {Object.entries(data.models).map(([tier, m]) => (
            <div key={tier} className={row}>
              <span className="shrink-0">{tier === "default" ? "Tier 1" : "Tier 2 (escalation)"}</span>
              <span className="num ml-auto min-w-0 text-right text-fg-2">
                {m
                  ? [m, ...(m.fallbacks ?? [])]
                      .map(
                        (p) =>
                          `${p.provider} · ${p.model ?? "default"}` +
                          (p.credentials ? ` (${p.credentials})` : ""),
                      )
                      .join(" → ")
                  : "off"}
              </span>
            </div>
          ))}
          {Object.entries(data.models).flatMap(([tier, m]) =>
            m
              ? [m, ...(m.fallbacks ?? [])].flatMap((p, i) => {
                  if (!p.context) return [];
                  const label = `${tier === "default" ? "Tier 1" : "Tier 2"}${i ? ` fallback ${i}` : ""}`;
                  return [
                    <div key={`ctx-${tier}-${i}`} className={row}>
                      <span>Reads at once ({label})</span>
                      <span className="num text-right text-xs text-fg-2">
                        {p.context.tokens.toLocaleString("en-US")} tokens · {CONTEXT_SOURCE[p.context.source]}
                      </span>
                    </div>,
                  ];
                })
              : [],
          )}
          {Object.entries(data.models).flatMap(([tier, m]) =>
            m
              ? [m, ...(m.fallbacks ?? [])].flatMap((p, i) => {
                  const s = p.status;
                  if (!s) return [];
                  const label = `${tier === "default" ? "Tier 1" : "Tier 2"}${i ? ` fallback ${i}` : ""}`;
                  const bad = s.problems.length > 0 || s.last_error;
                  return [
                    <div key={`cc-${tier}-${i}`} className={row}>
                      <span className="shrink-0">Claude Code ({label})</span>
                      <span className="num ml-auto min-w-0 text-right text-xs text-fg-2">
                        {[
                          s.cli ? `CLI ${s.version ?? s.cli}` : "CLI not found",
                          s.seed && `seed ${s.seed}`,
                          s.copy && `login copy ${s.copy}`,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                        {bad && (
                          <span className="block text-warn">
                            {[...s.problems, s.last_error].filter(Boolean).join("; ")}
                            {s.hint ? `: ${s.hint}` : ""}
                          </span>
                        )}
                      </span>
                    </div>,
                  ];
                })
              : [],
          )}
          {data.limited &&
            Object.entries(data.models).flatMap(([tier, m]) =>
              m && [m, ...(m.fallbacks ?? [])].some((p) => p.provider === "claude-code")
                ? [
                    <div key={`cc-${tier}`} className={row}>
                      <span>Claude Code ({tier === "default" ? "Tier 1" : "Tier 2"})</span>
                      <span className="text-fg-2">log in to see this</span>
                    </div>,
                  ]
                : [],
            )}
          {data.tier2_budget != null && (
            <div className={row}>
              <span>Tier 2 runs today</span>
              <span className="num">
                {data.tier2_used_today} / {data.tier2_budget}
              </span>
            </div>
          )}
          {data.ai && <AiUsage ai={data.ai} />}
          {data.limited && data.models.default && (
            <div className={row}>
              <span>What the AI used</span>
              <span className="text-fg-2">log in to see this</span>
            </div>
          )}
          <div className={row}>
            <span className="shrink-0">Site notes</span>
            <span className="text-fg-2">{data.site_notes ? "configured" : "none"}</span>
          </div>
          <div className={row}>
            <span className="shrink-0">Read-only tools</span>
            <span className="num ml-auto min-w-0 text-right text-xs text-fg-2">
              {data.tools.join(", ") || "none"}
            </span>
          </div>
          <div className={row}>
            <span className="shrink-0">NixOS repository</span>
            <span className="num ml-auto min-w-0 text-right text-xs text-fg-2">
              {data.nixos
                ? [
                    data.nixos.repo.replace(/^\w+:\/\//, ""),
                    data.nixos.commit
                      ? `${data.nixos.branch ?? "?"} @ ${data.nixos.commit.slice(0, 7)}`
                      : `not fetched${data.nixos.error ? `: ${data.nixos.error}` : ""}`,
                    data.nixos.pr_enabled
                      ? `${data.nixos.forge ?? "?"} PRs by tier ${data.nixos.pr_tiers.join(" + ")}, ${data.nixos.prs_today} / ${data.nixos.max_prs_per_day} today`
                      : "read-only",
                  ].join(" · ")
                : "not linked"}
            </span>
          </div>
          {data.nixos && data.nixos.requests.length > 0 && (
            <ul className="pb-1.5 text-xs text-fg-2" aria-label="Last requests in the NixOS repository">
              {data.nixos.requests.map((r) => (
                <li key={`${r.at}-${r.branch}`} className="flex flex-wrap gap-x-2 py-0.5">
                  {r.url ? (
                    <a href={r.url} target="_blank" rel="noreferrer" className="min-w-0 break-all text-accent underline underline-offset-2">
                      request {r.url.split("/").pop()}
                    </a>
                  ) : (
                    <span className="min-w-0 break-all">branch {r.branch}</span>
                  )}
                  <Link to={`/incidents/${r.incident}`} className="num text-accent underline underline-offset-2">
                    #{r.incident}
                  </Link>
                  <span className="num">{clock(r.at)}</span>
                  <span className="ml-auto">{r.state === "started" ? "not finished" : r.state}</span>
                </li>
              ))}
            </ul>
          )}
          <div className={row}>
            <span className="shrink-0">Containers</span>
            <span className="ml-auto min-w-0 text-right break-words text-fg-2">{data.containers ?? "off"}</span>
          </div>
          <div className={row}>
            <span className="shrink-0">Discovered probes</span>
            <span className="num ml-auto min-w-0 text-right text-fg-2">
              {data.discovered_probes}
              {Object.entries(data.discovery_errors).map(([k, v]) => ` (${k}: ${v})`)}
            </span>
          </div>
          <div className={row}>
            <span className="shrink-0">Daily digest</span>
            <span className="num text-fg-2">
              {data.digest.enabled ? `at ${data.digest.at}` : "off"}
            </span>
          </div>
          <div className={row}>
            <span className="shrink-0">Heartbeat</span>
            <span className="text-fg-2">{data.heartbeat ? "on" : "off"}</span>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Mutes</CardTitle>
        </CardHeader>
        <CardContent>
          {data.mutes.length === 0 && <p className="text-sm text-fg-2">Nothing is muted.</p>}
          {data.mutes.length > 0 && (
            <p className="pb-2 text-xs text-fg-2">
              A muted thing opens incidents on the dashboard but never notifies or pages. Clear a
              mute to hear about it again.
            </p>
          )}
          {data.mutes.map((m) => (
            <div key={m.key} className={row}>
              <span className="num min-w-0">{m.key}</span>
              <span className="ml-auto flex min-w-0 items-center gap-2 text-fg-2">
                {m.forever ? "forever" : `until ${clock(m.until)}`}
                {m.by && ` by ${m.by}`}
                <Button size="sm" onClick={() => void clearMute(m.key)}>
                  Clear
                </Button>
              </span>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle>Detectors and rules</CardTitle>
          <span className="text-xs text-fg-2">read-only, from the config file · v{data.version}</span>
          {data.newer && (
            <p className="w-full break-words text-sm text-fg-2">
              Version {data.newer.version} is available. {data.newer.how}{" "}
              <a className="underline" href={data.newer.url} target="_blank" rel="noopener noreferrer">
                Release page
              </a>
            </p>
          )}
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {data.checks?.length === 0 && <p className="text-sm text-fg-2 md:col-span-3">All checks are running.</p>}
          {!!data.checks?.length && (
            <div className="md:col-span-3">
              <BrokenChecks checks={data.checks} />
            </div>
          )}
          {Object.entries(data.detectors).map(([name, cfg]) => (
            <KeyValues key={name} title={name} values={cfg} />
          ))}
          <KeyValues title="notify rules" values={data.notify_rules} />
          <KeyValues title="settle (after boot / rebuild)" values={data.settle} />
          <KeyValues title="retention" values={data.retention} />
          <KeyValues
            title="apps"
            values={Object.fromEntries(data.apps.map((a) => [a.name, `${a.max_severity}, ${a.rate_limit_per_min}/min`]))}
          />
        </CardContent>
      </Card>
    </div>
  );
}

function KeyValues({ title, values }: { title: string; values: Record<string, unknown> }) {
  return (
    <div>
      <h3 className="mb-1 text-xs font-semibold text-fg-2 uppercase">{title}</h3>
      <dl className="num text-xs">
        {Object.entries(values).map(([k, v]) => (
          <div key={k} className="flex justify-between gap-2 border-t border-border py-0.5 first:border-0 max-md:flex-wrap">
            <dt className="text-fg-2 md:wrap-break-word">{k}</dt>
            {/* On a phone there is no hover, so a long value wraps there instead of ending in "...". */}
            <dd
              className={`ml-auto min-w-0 text-right ${k === "pauses" ? "wrap-anywhere whitespace-pre-line" : "md:truncate"}`}
              title={settingText(k, v)}
            >
              {settingText(k, v)}
            </dd>
          </div>
        ))}
        {Object.keys(values).length === 0 && <div className="text-fg-2">-</div>}
      </dl>
    </div>
  );
}
