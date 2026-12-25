import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { JobsCard } from "@/components/jobs";
import type { Job } from "@/lib/types";
import { fakeApi } from "./support";

function job(name: string, state: Job["state"], source: Job["source"] = "config"): Job {
  return {
    name,
    source,
    state,
    every_s: 86400,
    grace_s: 21600,
    max_runtime_s: null,
    severity: "major",
    known_at: "2026-01-01T00:00:00Z",
    last_success: new Date(Date.now() - 3 * 3600_000).toISOString(),
    last_failure: null,
    last_exit: 0,
    last_duration_s: 720,
    running_since: null,
    next_due: new Date(Date.now() - 2 * 3600_000).toISOString(),
    runs: [{ started_at: null, ended_at: null, duration_s: null, exit_code: null, result: "failed" }],
  };
}

test("problems first, more than six folded, only jobs of the wrapper can be forgotten", async () => {
  const jobs = [1, 2, 3, 4, 5, 6, 7].map((i) => job(`good ${i}`, "ok"));
  fakeApi(() => ({ body: [...jobs, job("nightly backup", "late", "wrapper")] }));
  render(<JobsCard />);
  const rows = await screen.findAllByRole("listitem");
  expect(rows).toHaveLength(6);
  expect(rows[0]!.textContent).toContain("nightly backup");
  expect(rows[0]!.textContent).toContain("late by 2 h");
  expect(rows[1]!.textContent).toContain("ran 3 h ago, took 12 min");
  expect(rows[1]!.textContent).toContain("Last runs, oldest first: failed");
  expect(screen.getAllByRole("button", { name: "Forget this job" })).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Show all 8" }));
  expect(screen.getAllByRole("listitem")).toHaveLength(8);
});
