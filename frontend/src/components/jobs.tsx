import {
  CheckCircle2,
  CircleDashed,
  Clock,
  Loader2,
  TriangleAlert,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { ago, clock, duration } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { Job, JobRun } from "@/lib/types";
import { cn } from "@/lib/utils";

const SHOWN = 6;
const PROBLEMS: Job["state"][] = ["failed", "overrun", "late", "unreadable"];
const RUN_WORDS: Record<JobRun["result"], string> = {
  ok: "ran well",
  failed: "failed",
  running: "still running",
  lost: "never reported an end",
};
// A job with files: each run is a file, so the words say so.
const FILE_WORDS: Partial<Record<JobRun["result"], string>> = {
  ok: "new file",
  failed: "bad file",
};

/** "12 s", "4 min", "2 h 5 min" */
function span(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const from = new Date(0).toISOString();
  return duration(from, new Date(seconds * 1000).toISOString());
}

function words(job: Job): string {
  if (job.by === "files") return fileWords(job);
  if (job.state === "waiting") return "waiting for the first run";
  if (job.state === "running") return `running for ${duration(job.running_since!)}`;
  if (job.state === "overrun") return `running for ${duration(job.running_since!)}, longer than allowed`;
  if (job.state === "late") return job.next_due ? `late by ${duration(job.next_due)}` : "late";
  if (job.state === "failed") return `failed ${ago(job.last_failure)}`;
  const took = job.last_duration_s == null ? "" : `, took ${span(job.last_duration_s)}`;
  return `ran ${ago(job.last_success)}${took}`;
}

/** For a job with files: "newest file", never "last good run". */
function fileWords(job: Job): string {
  if (job.state === "unreadable") return "cannot be checked";
  if (job.state === "late") return job.next_due ? `no new file, late by ${duration(job.next_due)}` : "no new file";
  if (job.state === "failed") return `newest file is bad, ${ago(job.last_failure)}`;
  if (job.state === "waiting") return "waiting for the newest file";
  return `newest file came ${ago(job.last_success)}`;
}

const ICONS: Record<Job["state"], [LucideIcon, string]> = {
  unreadable: [TriangleAlert, "text-bad"],
  ok: [CheckCircle2, "text-ok"],
  waiting: [CircleDashed, "text-fg-2"],
  running: [Loader2, "text-fg-2"],
  late: [Clock, "text-bad"],
  overrun: [Clock, "text-bad"],
  failed: [XCircle, "text-bad"],
};

/** The last runs as bars. A failed one is hollow, so that colour is not the only sign. */
function Runs({ runs, files }: { runs: JobRun[]; files: boolean }) {
  if (runs.length === 0) return null;
  const word = (r: JobRun) => (files && FILE_WORDS[r.result]) || RUN_WORDS[r.result];
  const said = runs
    .slice(-5)
    .map((r) => `${word(r)}${r.ended_at ? ` ${ago(r.ended_at)}` : ""}`)
    .join(", ");
  return (
    <div>
      <div className="flex h-4 items-end gap-0.5" aria-hidden>
        {runs.map((r, i) => (
          <span
            key={i}
            title={`${word(r)}${r.ended_at ? `, ${clock(r.ended_at)}` : ""}`}
            className={cn(
              "w-1 rounded-sm",
              r.result === "ok" && "h-3 bg-ok-fill",
              r.result === "failed" && "h-4 border border-bad",
              r.result === "running" && "h-3 bg-accent",
              r.result === "lost" && "h-1.5 bg-fg-2",
            )}
          />
        ))}
      </div>
      <p className="sr-only">Last runs, oldest first: {said}</p>
    </div>
  );
}

function Row({ job, onForget }: { job: Job; onForget: (job: Job) => void }) {
  const [Icon, tone] = ICONS[job.state];
  return (
    <li className="flex min-w-0 flex-col gap-1.5 rounded-xl border border-border bg-bg/40 p-3.5">
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-x-3 gap-y-1">
        <span className="min-w-0 font-medium break-words">{job.name}</span>
        <span className={cn("flex min-w-0 items-center gap-1.5 text-sm", tone)}>
          <Icon className="size-4 shrink-0" aria-hidden />
          {words(job)}
        </span>
      </div>
      <div className="flex min-w-0 flex-wrap items-end justify-between gap-x-3 gap-y-1">
        <Runs runs={job.runs} files={job.by === "files"} />
        <span className="text-xs text-fg-2">
          {job.next_due && job.state !== "late"
            ? `${job.by === "files" ? "next new file" : "next good run"} expected by ${clock(job.next_due)}`
            : !job.every_s && "only failures are noticed"}
        </span>
      </div>
      {job.source === "wrapper" && (
        <div>
          <Button size="sm" variant="ghost" onClick={() => onForget(job)}>
            Forget this job
          </Button>
        </div>
      )}
    </li>
  );
}

export function JobsCard() {
  // "vitals" comes every 15 s and keeps "late by 2 h" true.
  const { data, reload } = useLiveQuery<Job[]>("/api/jobs", ["jobs", "incident", "vitals"]);
  const [all, setAll] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!data?.length) return null;
  const jobs = [...data].sort(
    (a, b) => Number(PROBLEMS.includes(b.state)) - Number(PROBLEMS.includes(a.state)),
  );
  // A problem is never folded away.
  const shown = all
    ? jobs
    : jobs.slice(0, Math.max(SHOWN, jobs.filter((j) => PROBLEMS.includes(j.state)).length));

  async function forget(job: Job) {
    if (!window.confirm(`Forget the job ${job.name}? It comes back when it runs again.`)) return;
    try {
      await api.del(`/api/jobs/${encodeURIComponent(job.name)}`);
      setError(null);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Jobs</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {error && (
          <p role="alert" className="text-sm break-words text-bad">
            {error}
          </p>
        )}
        <ul className="flex flex-col gap-2">
          {shown.map((job) => (
            <Row key={job.name} job={job} onForget={forget} />
          ))}
        </ul>
        {jobs.length > shown.length && (
          <Button size="sm" variant="ghost" onClick={() => setAll(true)}>
            Show all {jobs.length}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
