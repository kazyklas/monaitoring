import { Bell, BellOff, Check, CheckCheck, Loader2, Search, Send } from "lucide-react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import { ConfidenceMeter } from "@/components/charts";
import { CopyLine } from "@/components/copy";
import { NotFound, Part } from "@/components/errors";
import { AroundCard } from "@/components/history";
import { HostEventBadge, hostEventText, isForever } from "@/components/settle";
import { SeverityBadge, StateBadge } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs } from "@/components/ui/tabs";
import { api, ApiError } from "@/lib/api";
import { DOCS } from "@/lib/docs";
import { clock, duration, full, ms } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import { servicePath } from "@/lib/service-path";
import type {
  AiState,
  Diagnosis,
  DiagnosisGroup,
  IncidentDetail,
  JobOutput,
  SeenInfo,
  Severity,
} from "@/lib/types";
import { cn, hasHappened } from "@/lib/utils";

const PART_LABELS: Record<string, string> = {
  signals: "Signals",
  job: "Job",
  storage: "RAID and file systems",
  previous_boot: "Before the restart",
  account_log: "Account changes",
  unit_logs: "Logs",
  host_errors: "Host errors",
  unit_state: "Unit state",
  trend: "Trend",
  dependencies: "Dependencies",
  probe_history: "Probes",
  recent_changes: "Changes",
  network: "Network",
  resources: "Resources",
  drives: "Drives",
  history: "History",
  owner_answers: "Your answers",
  same_time: "Same time",
  site_notes: "Site notes",
  nixos_config: "NixOS config",
  containers: "Containers",
  tool_calls: "Tool calls",
};

/** The tool calls of every diagnosis, as one more evidence tab ("what the model looked at"). */
function toolCallsText(diagnoses: Diagnosis[]): string {
  const out: string[] = [];
  for (const d of diagnoses) {
    for (const c of d.tool_calls) {
      const args = Object.entries(c.arguments ?? {})
        .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
        .join(", ");
      const head = `## tier ${d.tier} · ${c.name}(${args}) · ${c.ok ? "ok" : "failed"}`;
      out.push(`${head} · ${c.duration_ms} ms`, c.result, "");
    }
  }
  return out.join("\n").trim();
}

export function IncidentPage() {
  const { id } = useParams();
  const incidentId = Number(id);
  // "abc" or a number too large for the database is no incident: do not even ask.
  const valid = /^\d+$/.test(id ?? "") && Number.isSafeInteger(incidentId);
  const { data, error, status, reload } = useLiveQuery<IncidentDetail>(
    valid ? `/api/incidents/${incidentId}` : null,
    ["incident", "diagnosis", "message"],
    (d) => d.id === incidentId,
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  if (!valid || (!data && status === 404 && error === "no such incident")) {
    return (
      <NotFound title="Incident not found" to="/incidents" back="Back to all incidents">
        There is no incident "{id}". Old incidents are deleted after a while.
      </NotFound>
    );
  }
  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;
  const inc = data.incident;
  const active = inc.state === "open" || inc.state === "diagnosed";
  // A login or a new user happened: nothing about it is down.
  const happened = hasHappened(inc.fingerprint);
  const latest = [...data.diagnoses].reverse().find((d) => d.status === "done" && d.result);
  const running = data.investigating || data.diagnoses.some((d) => d.status === "running");
  const ai = data.ai;
  const askLabel = ai.deeper ? "Investigate deeper" : latest ? "Ask the AI again" : "Ask the AI";
  const budget = ai.enabled ? budgetNote(ai) : null;

  async function act(name: string, fn: () => Promise<unknown>) {
    setBusy(name);
    setActionError(null);
    try {
      await fn();
      await reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2 text-sm text-fg-2">
          <Link to="/incidents" className="hover:text-fg">
            Incidents
          </Link>
          <span>/</span>
          <span className="num">#{inc.id}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight">
            {inc.affected.map((a, i) => {
              // A job has no page of its own; the overview lists the jobs.
              const job = data.signals.some((s) => s.source === "job" && s.subject === a);
              const to = job ? null : servicePath(a, data.signals);
              return (
                <span key={a}>
                  {i > 0 && ", "}
                  {to ? (
                    <Link to={to} className="hover:underline">
                      {a}
                    </Link>
                  ) : (
                    a
                  )}
                </span>
              );
            })}
          </h1>
          <SeverityBadge severity={inc.severity} />
          <StateBadge state={inc.state} muted={inc.muted} info={inc.severity === "info"} />
          {inc.flapping && <span className="text-xs text-warn">flapping</span>}
          {inc.host_event && <HostEventBadge ev={inc.host_event} openedAt={inc.opened_at} />}
        </div>
        <p className="text-sm break-words text-fg-2">{inc.title}</p>
        {data.last_time && <LastTime last={data.last_time} />}
        <WhyQuiet data={data} />
        <DiskAdvice data={data} />
        {inc.host_event && (
          <p className="text-sm text-warn">
            {hostEventText(inc.host_event, inc.opened_at, true)}. It may be part of that; the diagnosis
            is told about it.
          </p>
        )}
        <div className="flex flex-wrap gap-x-4 text-xs text-fg-2">
          <span title={full(inc.opened_at)}>opened {clock(inc.opened_at)}</span>
          <span>
            {inc.severity === "info" ? "seen for" : !active ? "lasted" : happened ? "open for" : "down for"}{" "}
            <span className="num">{duration(inc.down_since, inc.recovered_at ?? inc.resolved_at)}</span>
          </span>
          {inc.recovered_at && <span>recovered {clock(inc.recovered_at)}</span>}
          {inc.resolved_at && <span>resolved {clock(inc.resolved_at)}</span>}
          {inc.ack_by && <span>acknowledged by {inc.ack_by}</span>}
          {inc.muted_until && inc.muted && (
            <span>{isForever(inc.muted_until) ? "muted forever" : `muted until ${clock(inc.muted_until)}`}</span>
          )}
        </div>
        <div className="flex flex-wrap gap-2 pt-1">
          {ai.enabled && (
            <Button
              variant="default"
              disabled={running || busy != null || ai.deeper_left === 0}
              onClick={() => act("investigate", () => api.post(`/api/incidents/${inc.id}/investigate`))}
            >
              {running ? <Loader2 className="animate-spin" /> : <Search />}
              {running ? "Investigating..." : askLabel}
            </Button>
          )}
          {budget && <span className="min-w-0 self-center text-sm text-fg-2">{budget}</span>}
          {!inc.ack_by && active && (
            <Button
              disabled={busy != null}
              onClick={() => act("ack", () => api.post(`/api/incidents/${inc.id}/ack`))}
            >
              <Check /> Acknowledge
            </Button>
          )}
          {inc.state !== "resolved" && (
            <Button
              disabled={busy != null}
              onClick={() => act("resolve", () => api.post(`/api/incidents/${inc.id}/resolve`))}
            >
              <CheckCheck /> Resolve
            </Button>
          )}
          {/* Known log errors are soon resolved; muting them must stay possible. */}
          {(inc.state !== "resolved" || inc.severity === "info") &&
            (inc.muted_until && inc.muted ? (
              <Button
                disabled={busy != null}
                onClick={() => act("unmute", () => api.del(`/api/incidents/${inc.id}/mute`))}
              >
                <Bell /> Unmute
              </Button>
            ) : (
              <>
                <Button
                  disabled={busy != null}
                  title="No messages for 24 hours, unless it becomes critical. Not for a problem that is critical already."
                  onClick={() =>
                    act("mute", () => api.post(`/api/incidents/${inc.id}/mute`, { hours: 24 }))
                  }
                >
                  <BellOff /> Mute 24 h
                </Button>
                <Button
                  disabled={busy != null}
                  title={`Never notify about ${inc.affected.join(", ")} again, also for later incidents. Undo with Unmute here or in Settings.`}
                  onClick={() => {
                    if (!window.confirm(`Never notify about ${inc.affected.join(", ")} again?`)) return;
                    void act("mute-forever", () =>
                      api.post(`/api/incidents/${inc.id}/mute`, { forever: true }),
                    );
                  }}
                >
                  <BellOff /> Mute forever
                </Button>
              </>
            ))}
        </div>
        {actionError && (
          <p role="alert" className="text-sm text-bad">
            {actionError}
          </p>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1fr_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Part>
            <DiagnosisCard
              latest={latest}
              running={running}
              diagnoses={data.diagnoses}
              incidentId={inc.id}
              ai={ai}
              severity={inc.severity}
              resolved={inc.state === "resolved"}
              hasEvidence={Object.keys(data.evidence).length > 0}
              busy={busy != null}
              onAsk={() => act("ask", () => api.post(`/api/incidents/${inc.id}/investigate`, { tier: 1 }))}
              onVerdict={(diagnosis, verdict) =>
                act("verdict", () =>
                  api.post(`/api/incidents/${inc.id}/diagnoses/${diagnosis}/verdict`, { verdict }),
                )
              }
            />
          </Part>
          <Part>
            <WhatItWas
              key={inc.id}
              note={data.owner_note ?? ""}
              wrong={latest?.verdict === "wrong"}
              together={latest?.result?.group?.count ?? 1}
              ai={ai.enabled}
              onSave={async (text) => {
                await api.post(`/api/incidents/${inc.id}/note`, { text });
                await reload();
              }}
            />
          </Part>
          <Part>
            <JobOutputs outputs={data.job_outputs ?? []} />
          </Part>
          <Part>
            <AroundCard data={data} />
          </Part>
          <Part>
            <EvidenceWithToolCalls
              data={data}
              busy={busy != null}
              onCollect={() => act("collect", () => api.post(`/api/incidents/${inc.id}/evidence`))}
            />
          </Part>
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Part>
            <Chat data={data} />
          </Part>
          <Part>
            <Timeline data={data} />
          </Part>
        </div>
      </div>
    </div>
  );
}

function JobOutputs({ outputs }: { outputs: JobOutput[] }) {
  return outputs.map((o) => (
    <Card key={o.name}>
      <CardHeader>
        <CardTitle>Output of the failed run</CardTitle>
        <span className="min-w-0 text-xs break-words text-fg-2">
          {o.name}, {clock(o.failed_at)}
          {o.exit_code != null && `, exit code ${o.exit_code}`}
        </span>
      </CardHeader>
      <CardContent>
        {o.output ? (
          <pre className="num max-h-96 overflow-auto rounded-xl border border-border bg-bg/40 p-3 text-xs break-words whitespace-pre-wrap">
            {o.output}
          </pre>
        ) : (
          <p className="text-sm text-fg-2">The job sent no output. Look at its log.</p>
        )}
      </CardContent>
    </Card>
  ));
}

const WHY_QUIET: Record<string, string> = {
  known: "Not enough of these errors are new: the others came before.",
  learning: "monaitoring was still learning what is usual on this computer.",
  noisy: "This source kept writing errors that look new, so more of them are only listed.",
};

/** For a burst of log errors of severity info: why it is only shown here. */
function WhyQuiet({ data }: { data: IncidentDetail }) {
  if (data.incident.severity !== "info") return null;
  const why = [...data.signals]
    .reverse()
    .find((s) => s.source === "journal" && s.status === "failing")?.details.why;
  const text = typeof why === "string" ? WHY_QUIET[why] : undefined;
  if (!text) return null;
  return (
    <p className="text-sm break-words">
      {text}
      {data.notifications.length === 0 && " No message was sent."}
      {!data.incident.muted &&
        ' "Mute forever" takes this source off the overview, and new errors from it send no message either.'}
    </p>
  );
}

/** For a disk that is missing: what to do, and what needs the disk. */
function DiskAdvice({ data }: { data: IncidentDetail }) {
  if (data.incident.state !== "open" && data.incident.state !== "diagnosed") return null;
  const latest = new Map(data.signals.filter((s) => s.source === "disk").map((s) => [s.subject, s]));
  const lines = [...latest.values()].flatMap((s) =>
    s.status === "failing" && typeof s.details.more === "string"
      ? [{ disk: s.subject, text: s.details.more }]
      : [],
  );
  return lines.map((l) => (
    <p key={l.disk} className="text-sm break-words">
      Disk {l.disk}: {l.text}
    </p>
  ));
}

function DiagnosisCard({
  latest,
  running,
  diagnoses,
  incidentId,
  ai,
  severity,
  resolved,
  hasEvidence,
  busy,
  onAsk,
  onVerdict,
}: {
  latest: Diagnosis | undefined;
  running: boolean;
  diagnoses: Diagnosis[];
  incidentId: number;
  ai: AiState;
  severity: Severity;
  resolved: boolean;
  hasEvidence: boolean;
  busy: boolean;
  onAsk: () => void;
  onVerdict: (diagnosis: number, verdict: "right" | "wrong" | null) => void;
}) {
  const failed = [...diagnoses].reverse().find((d) => d.status === "failed");
  const newest = diagnoses[diagnoses.length - 1];
  const leftOut = newest?.status === "limit" ? newest.result?.limit : undefined;
  const below = hasEvidence ? " The evidence is below." : "";
  const tryAgain = ai.enabled && (
    <Button size="sm" className="text-fg" disabled={busy} onClick={onAsk}>
      Try again
    </Button>
  );
  if (!latest) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Diagnosis</CardTitle>
        </CardHeader>
        <CardContent className="break-words text-sm text-fg-2">
          {running ? (
            <span className="flex items-center gap-2">
              <Loader2 className="size-4 animate-spin" /> Reading the evidence...
            </span>
          ) : !ai.enabled ? (
            <p>
              No AI is set up, so there is no explanation.{below}{" "}
              <a
                href={`${DOCS}#providers`}
                target="_blank"
                rel="noreferrer noopener"
                className="text-accent underline underline-offset-2"
              >
                How to set up an AI
              </a>
            </p>
          ) : leftOut != null ? (
            <div className="flex flex-col items-start gap-2">
              <p>
                No AI explanation:{" "}
                {leftOut === 0
                  ? "the limit was 0, so the AI is asked only when you ask."
                  : `the limit of ${leftOut} runs a day was used up when this problem came in.`}{" "}
                Press Ask now to get one, or change <code className="num">models.default.daily_budget</code>.
                The evidence is below.
              </p>
              {failed && <p>A model that was asked failed: {failed.error ?? "no reason told"}.</p>}
              <Button size="sm" className="text-fg" disabled={busy} onClick={onAsk}>
                Ask now
              </Button>
            </div>
          ) : failed ? (
            <div className="flex flex-col items-start gap-2">
              <p>
                No diagnosis: {failed.error ?? "the model failed"}.{below}
              </p>
              {tryAgain}
            </div>
          ) : severity === "info" ? (
            <>
              This problem is only listed for information, so monaitoring does not ask the AI about it
              by itself.
            </>
          ) : resolved ? (
            <>The AI was not asked about this problem.</>
          ) : (
            <>No diagnosis yet.</>
          )}
        </CardContent>
      </Card>
    );
  }
  const r = latest.result!;
  const qc = latest.quote_check;
  const missing = new Set(qc?.missing ?? []);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Diagnosis</CardTitle>
        <span className="text-xs text-fg-2">
          tier {latest.tier} · {latest.model} · {ms(latest.duration_ms)}
          {running && " · investigating..."}
        </span>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {newest?.status === "failed" && !running && (
          <div className="flex flex-col items-start gap-2 text-sm break-words">
            <p className="text-warn">The last run failed: {newest.error ?? "no reason told"}.</p>
            {tryAgain}
          </div>
        )}
        {r.group && r.group.count > 1 && <TogetherNote group={r.group} incidentId={incidentId} />}
        <div>
          <p className="text-lg leading-snug font-semibold">{r.summary}</p>
          <p className="mt-1 text-base leading-snug">{r.probable_cause}</p>
        </div>
        {r.seen && <SeenNote seen={r.seen} />}
        <ConfidenceMeter value={r.confidence} adjusted={qc?.original_confidence} />
        {r.pull_request?.startsWith("https://") && (
          <p className="text-sm">
            <span className="text-fg-2">Proposed fix: </span>
            <a
              href={r.pull_request}
              target="_blank"
              rel="noreferrer noopener"
              className="text-accent underline underline-offset-2"
            >
              {r.pull_request.replace(/^https:\/\/[^/]+\//, "")}
            </a>
            <span className="text-fg-2"> (review before merging)</span>
          </p>
        )}
        {r.related_change && (
          <p className="text-sm">
            <span className="text-fg-2">Related change: </span>
            {r.related_change}
          </p>
        )}
        {r.suggested_fix.length > 0 && (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold text-fg-2 uppercase">Fix</h3>
            <ol className="flex flex-col gap-1.5">
              {r.suggested_fix.map((f, i) => (
                <li key={i} className="flex gap-2 text-sm">
                  <span className="num text-fg-2">{i + 1}.</span>
                  <div className="min-w-0 flex-1">
                    {looksLikeCommand(f) ? <CopyLine text={stripTicks(f)} /> : f}
                  </div>
                </li>
              ))}
            </ol>
          </div>
        )}
        {r.verify.length > 0 && (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold text-fg-2 uppercase">Verify</h3>
            <div className="flex flex-col gap-1.5">
              {r.verify.map((v, i) => (
                <CopyLine key={i} text={stripTicks(v)} />
              ))}
            </div>
          </div>
        )}
        {r.evidence.length > 0 && (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold text-fg-2 uppercase">Supporting evidence</h3>
            <ul className="flex flex-col gap-1">
              {r.evidence.map((e, i) => (
                <li key={i} className="text-sm">
                  <span className="text-xs text-fg-2">{PART_LABELS[e.source] ?? e.source}: </span>
                  <q className="num text-xs">{e.quote}</q>
                  {missing.has(e.quote) && (
                    <span className="ml-1 text-xs text-warn">not found in evidence</span>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
        <div role="group" aria-label="Was this right?" className="flex flex-wrap items-center gap-2 text-sm">
          <span className="mr-1">Was this right?</span>
          {(["right", "wrong"] as const).map((v) => {
            const pressed = latest.verdict === v;
            return (
              <Button
                key={v}
                size="sm"
                disabled={busy}
                aria-pressed={pressed}
                className={cn(pressed && "border-accent bg-accent-soft font-semibold hover:bg-accent-soft")}
                onClick={() => onVerdict(latest.id, pressed ? null : v)}
              >
                {pressed && <Check />}
                {v === "right" ? "Yes" : "No"}
              </Button>
            );
          })}
        </div>
        {diagnoses.length > 1 && (
          <details className="text-xs text-fg-2">
            <summary className="cursor-pointer">All runs ({diagnoses.length})</summary>
            <ul className="mt-1 flex flex-col gap-0.5">
              {diagnoses.map((d) => (
                <li key={d.id} className="num break-words">
                  {clock(d.started_at)} tier {d.tier} {d.fallback && "fallback "}
                  {d.provider}/{d.model} {d.status === "limit" ? "left out: daily limit" : d.status}
                  {d.result && ` conf ${d.result.confidence.toFixed(2)}`}
                  {d.error && ` (${d.error})`}
                  {d.tokens != null && ` · ${d.tokens} tokens`}
                </li>
              ))}
            </ul>
          </details>
        )}
      </CardContent>
    </Card>
  );
}

/** Under the title: what the owner knows about the last time the same problem came. */
function LastTime({ last }: { last: NonNullable<IncidentDetail["last_time"]> }) {
  const at = new Date(last.at);
  const day = at.toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: at.getFullYear() === new Date().getFullYear() ? undefined : "numeric",
  });
  return (
    <p className="rounded-xl border border-border bg-surface-2 px-3.5 py-2 text-sm break-words [overflow-wrap:anywhere]">
      <span className="font-semibold">Last time ({day}):</span> {last.text}{" "}
      <Link to={`/incidents/${last.incident_id}`} className="num text-accent underline underline-offset-2">
        See #{last.incident_id}
      </Link>
    </p>
  );
}

/** One field for what the problem was, in the owner's words; also without an AI. Open
 * after "No", else behind a small button, so that the page stays short. */
function WhatItWas({
  note,
  wrong,
  together,
  ai,
  onSave,
}: {
  note: string;
  wrong: boolean;
  /** How many problems the explanation is about: the text counts for all of them. */
  together: number;
  ai: boolean;
  onSave: (text: string) => Promise<void>;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const editing = draft !== null || (wrong && !note);
  async function save() {
    setSaving(true);
    setErr(null);
    try {
      await onSave(draft ?? "");
      setDraft(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }
  if (!editing && !note) {
    return (
      <div>
        <Button size="sm" onClick={() => setDraft("")}>
          Write down what it was
        </Button>
      </div>
    );
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>What was it?</CardTitle>
        {!editing && (
          <Button size="sm" onClick={() => setDraft(note)}>
            Change
          </Button>
        )}
      </CardHeader>
      <CardContent className="flex flex-col items-start gap-2 text-sm">
        {editing ? (
          <>
            <textarea
              aria-label="What was it?"
              value={draft ?? ""}
              onChange={(e) => setDraft(e.target.value)}
              maxLength={500}
              rows={3}
              className="w-full min-w-0 rounded-xl border border-border bg-bg/50 px-3.5 py-2 outline-none focus:border-accent focus:shadow-glow"
            />
            <div className="flex flex-wrap gap-2">
              <Button size="sm" disabled={saving || (!note && !draft?.trim())} onClick={() => void save()}>
                Save
              </Button>
              {draft !== null && (note || !wrong) && (
                <Button size="sm" variant="ghost" disabled={saving} onClick={() => setDraft(null)}>
                  Cancel
                </Button>
              )}
            </div>
          </>
        ) : (
          <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{note}</p>
        )}
        <p className="text-xs text-fg-2">
          When the same problem comes back, you see this on its page and in its message
          {ai ? ", and the AI gets it" : ""}.
          {together > 1 && ` It counts for all ${together} problems of this explanation.`}
          {note && " Clear the text and save to remove it."}
        </p>
        {err && (
          <p role="alert" className="text-bad">
            {err}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

/** Why the button for the second AI is off, or soon will be. */
function budgetNote({ deeper_left: left, deeper_limit: limit }: AiState): string | null {
  if (left === null || limit === null || left > 3) return null;
  if (limit === 0) {
    return "The second AI may run 0 times a day, so this button is off. Raise models.escalation.daily_budget to use it.";
  }
  if (left === 0) {
    const times = limit === 1 ? "once" : `${limit} times`;
    return `The second AI was asked ${times} today, which is the limit. It starts again at midnight UTC.`;
  }
  return `${left} run${left === 1 ? "" : "s"} left today`;
}

/** Says that the answer is about several problems, with links to them. */
function TogetherNote({ group, incidentId }: { group: DiagnosisGroup; incidentId: number }) {
  const n = group.count - 1;
  const first = group.first === incidentId;
  const shown = first ? (group.others ?? []) : [group.first];
  const more = first ? n - shown.length : 0;
  return (
    <p className="flex flex-wrap items-baseline gap-x-2 gap-y-1 rounded-xl border border-border bg-surface-2 px-3.5 py-2 text-sm">
      <span>
        Together with {n} other problem{n === 1 ? "" : "s"}
        {first ? ":" : ", the first:"}
      </span>
      {shown.map((id) => (
        <Link key={id} to={`/incidents/${id}`} className="num text-accent underline underline-offset-2">
          #{id}
        </Link>
      ))}
      {more > 0 && <span>and {more} more</span>}
    </p>
  );
}

/** Says so when the model got only a part of the evidence. */
function SeenNote({ seen }: { seen: SeenInfo }) {
  const size = seen.window?.toLocaleString("en-US");
  const why =
    seen.window === null
      ? seen.source === "refusal"
        ? "the model did not take a longer text, so monaitoring sent it a shorter one."
        : "monaitoring gives this model at most 100,000 tokens (pieces of words) of it."
      : seen.source === "assumed"
        ? `this server did not say how much it reads at once, so monaitoring assumed ${size} tokens (pieces of words).`
        : seen.source === "cut"
          ? `this server cut a longer text, so monaitoring sent it a shorter one. It reads about ${size} tokens (pieces of words) at once.`
          : `this server reads only ${size} tokens (pieces of words) at once.`;
  return (
    <p className="rounded-xl border border-border bg-surface-2 px-3.5 py-2 text-sm break-words">
      {`The AI saw about ${seen.percent} % of the collected text: ${why} `}
      <a
        href={`${DOCS}#ai-size`}
        target="_blank"
        rel="noreferrer noopener"
        className="text-accent underline underline-offset-2"
      >
        What this means
      </a>
    </p>
  );
}

function looksLikeCommand(s: string): boolean {
  return /^`[^`]+`$/.test(s.trim()) || /^(sudo |systemctl |journalctl |curl |getent |nix|docker |podman |ip |dig |resolvectl )/.test(s.trim());
}

/** A component, so that a crash while reading the tool calls stays in the evidence card. */
function EvidenceWithToolCalls({
  data,
  busy,
  onCollect,
}: {
  data: IncidentDetail;
  busy: boolean;
  onCollect: () => void;
}) {
  const calls = toolCallsText(data.diagnoses);
  const evidence = calls ? { ...data.evidence, tool_calls: calls } : data.evidence;
  return <Evidence data={data} evidence={evidence} busy={busy} onCollect={onCollect} />;
}

function stripTicks(s: string): string {
  return s.trim().replace(/^`+|`+$/g, "");
}

/** Parts that are a log, oldest line first: they open at the end. */
const LOGS = new Set(["unit_logs", "containers", "host_errors"]);

const ERROR_LINE = /\b(error|fail(ed|ure)?|fatal|panic|denied|refused|not known|timed? ?out|oom|killed|exception|traceback)\b/i;

function Evidence({
  data,
  evidence,
  busy,
  onCollect,
}: {
  data: IncidentDetail;
  evidence: Record<string, string>;
  busy: boolean;
  onCollect: () => void;
}) {
  const ai = data.ai.enabled;
  const { collecting, evidence_at: at } = data;
  const parts = Object.keys(evidence);
  // Without an AI a person reads it, who looks for the end of a log first.
  const first = ai ? ["unit_logs", "signals", "host_errors"] : ["unit_logs", "containers", "signals"];
  const preferred = first.find((p) => p in evidence) ?? parts[0];
  const [tab, setTab] = useState<string>(preferred ?? "");
  const current = tab in evidence ? tab : preferred;
  const box = useRef<HTMLPreElement>(null);
  const end = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!box.current) return;
    const line = LOGS.has(current) ? end.current : null;
    box.current.scrollTop = line ? line.offsetTop + line.offsetHeight + 8 - box.current.clientHeight : 0;
  }, [current, at]); // not at each refresh: a person may have scrolled
  const note = ai
    ? "redacted; all that was collected for the AI"
    : // An AI that was asked before it was taken out of the config got it.
      data.diagnoses.length
      ? "redacted"
      : "collected on this computer, nothing was sent";
  // With an AI, asking it collects. After the end, days later, the log says other things: what
  // was read about the failure stays.
  const button = !ai && !(data.incident.state === "resolved" && at) && (
    <Button size="sm" disabled={busy || collecting} onClick={onCollect}>
      {collecting ? <Loader2 className="animate-spin" /> : null}
      {collecting ? "Collecting..." : at ? "Collect again" : "Collect now"}
    </Button>
  );
  const spinner = (
    <span className="flex items-center gap-2">
      <Loader2 className="size-4 animate-spin" /> Collecting...
    </span>
  );
  if (!parts.length) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Evidence</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col items-start gap-2 text-sm break-words text-fg-2">
          {collecting ? (
            spinner
          ) : ai ? (
            "No evidence collected. It is collected when the AI is asked."
          ) : (
            <>
              <p>Nothing was collected for this problem. Collect now reads the log and the state.</p>
              <span className="text-fg">{button}</span>
            </>
          )}
        </CardContent>
      </Card>
    );
  }
  const lines = (evidence[current] ?? "").split("\n");
  // The newest lines of a log are at its end. Another unit's log may come after it.
  const second = lines.findIndex((ln, i) => i > 0 && ln.startsWith("## "));
  const last = LOGS.has(current) ? (second < 0 ? lines.length : second) - 1 : -1;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Evidence</CardTitle>
        <div className="flex min-w-0 flex-wrap items-center justify-end gap-2">
          <span className="min-w-0 text-xs break-words text-fg-2">
            {at && <span title={full(at)}>{clock(at)} · </span>}
            {note}
          </span>
          {button || (collecting && <span className="text-xs text-fg-2">{spinner}</span>)}
        </div>
      </CardHeader>
      <CardContent>
        <Tabs
          value={current}
          onChange={setTab}
          items={parts.map((p) => ({ value: p, label: PART_LABELS[p] ?? p }))}
        />
        <pre
          ref={box}
          className="num relative mt-2 max-h-[480px] overflow-auto rounded-xl border border-border bg-bg/50 p-3 text-xs leading-relaxed"
        >
          {lines.map((ln, i) => (
            <div
              key={i}
              ref={i === last ? end : undefined}
              className={cn(
                "px-1 whitespace-pre-wrap wrap-anywhere",
                ln.startsWith("## ") && "pt-1 font-semibold text-fg",
                ERROR_LINE.test(ln) && "border-l-2 border-bad bg-bad/10",
              )}
            >
              {ln || " "}
            </div>
          ))}
        </pre>
        {Object.keys(data.evidence).length > 0 && (
          <p className="mt-2 text-xs text-fg-2">
            <a
              href={`/api/incidents/${data.incident.id}/case`}
              className="text-accent underline underline-offset-2"
            >
              Save as a test case
            </a>
            : a file for monaitoring eval. It holds log lines of this computer.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function Chat({ data }: { data: IncidentDetail }) {
  const [text, setText] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const { answering, ai } = data;
  const unanswered = data.messages[data.messages.length - 1]?.role === "user";
  async function send() {
    if (!text.trim() || answering) return;
    setSending(true);
    setErr(null);
    try {
      await api.post(`/api/incidents/${data.incident.id}/messages`, { text });
      setText("");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  }
  // Without an AI there is nobody to ask; what was asked before stays readable.
  if (!ai.enabled && data.messages.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{ai.enabled ? "Ask a follow-up" : "Earlier questions"}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {data.messages.map((m) => (
          <div
            key={m.id}
            className={cn(
              "rounded-2xl px-3.5 py-2 text-sm break-words whitespace-pre-wrap",
              m.role === "user" ? "ml-8 rounded-br-md bg-accent-soft" : "mr-8 rounded-bl-md bg-surface-2",
            )}
          >
            {m.text}
          </div>
        ))}
        {answering ? (
          <Thinking since={answering} now={data.now} />
        ) : (
          unanswered &&
          ai.enabled && <p className="text-sm text-fg-2">No answer came. Please ask again.</p>
        )}
        {ai.enabled && (
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void send();
            }}
          >
            <input
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Why did it fail at 11:42?"
              maxLength={4000}
              className="h-9 min-w-0 flex-1 rounded-full border border-border bg-bg/50 px-4 text-sm outline-none focus:border-accent focus:shadow-glow"
            />
            <Button type="submit" size="icon" variant="default" disabled={sending || !!answering || !text.trim()} aria-label="Send">
              <Send />
            </Button>
          </form>
        )}
        {err && <p className="text-xs text-bad">{err}</p>}
      </CardContent>
    </Card>
  );
}

/** The spinner with the seconds since the question. `now` is the server's clock when it
 * answered; from then on this browser counts, so their clocks need not agree. */
function Thinking({ since, now }: { since: string; now: string }) {
  const start = useMemo(() => Date.now() - (Date.parse(now) - Date.parse(since)), [since, now]);
  const [tick, setTick] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setTick(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <div className="mr-6 flex items-center gap-2 text-sm text-fg-2">
      <Loader2 className="size-4 animate-spin" /> thinking,{" "}
      <span className="num">{Math.max(0, Math.round((tick - start) / 1000))} s</span>
    </div>
  );
}

type TimelineItem = { ts: string; kind: string; text: string; tone: "bad" | "ok" | "info" | "fail" };

function Timeline({ data }: { data: IncidentDetail }) {
  const items = useMemo(() => {
    const out: TimelineItem[] = [];
    for (const s of data.signals)
      out.push({
        ts: s.ts,
        kind: s.status === "failing" ? "signal" : "cleared",
        text: `${s.subject}: ${s.message}`,
        tone: s.status === "failing" ? "bad" : "ok",
      });
    for (const d of data.diagnoses)
      out.push({
        ts: d.started_at,
        kind: `diagnosis t${d.tier}`,
        text:
          d.status === "limit"
            ? "no AI explanation: the daily limit"
            : d.result
              ? d.result.summary
              : d.status === "failed"
                ? `failed: ${d.error}`
                : d.status,
        tone: d.status === "failed" ? "fail" : "info",
      });
    for (const n of data.notifications)
      out.push({
        ts: n.ts,
        kind: `push ${n.kind}`,
        text: `${n.notifier} ${n.state}${n.last_error ? ` (${n.last_error})` : ""}`,
        tone: n.state === "failed" ? "fail" : "info",
      });
    for (const p of data.link_presses ?? [])
      out.push({
        ts: p.ts,
        kind: p.action === "ack" ? "seen" : "muted",
        text: `${p.until ? `until ${clock(p.until)}, ` : ""}from a link in a message`,
        tone: "info",
      });
    return out.sort((a, b) => b.ts.localeCompare(a.ts));
  }, [data]);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Timeline</CardTitle>
      </CardHeader>
      <CardContent>
        <ol className="flex flex-col gap-1.5 border-l border-border pl-3">
          {items.map((it, i) => (
            <li key={i} className="relative text-xs">
              <span
                className={cn(
                  "absolute top-1 -left-[16.5px] size-2 rounded-full",
                  { bad: "bg-bad-fill", ok: "bg-ok-fill", info: "bg-accent", fail: "bg-warn-fill" }[it.tone],
                )}
              />
              <span className="num text-fg-2" title={full(it.ts)}>
                {clock(it.ts)}
              </span>{" "}
              <span className="font-medium">{it.kind}</span>{" "}
              <span className="text-fg-2 break-words">{it.text}</span>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
