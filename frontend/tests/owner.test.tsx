import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

import { fakeApi, incidentDetail, open } from "./support";

function run(verdict: "right" | "wrong" | null, group?: { first: number; count: number }) {
  const result = {
    summary: "the disk is full",
    probable_cause: "c",
    confidence: 0.8,
    severity: "major",
    evidence: [],
    related_change: null,
    suggested_fix: [],
    verify: [],
    affected: [],
    group,
  };
  return { id: 7, tier: 1, model: "m", status: "done", result, verdict, tool_calls: [], quote_check: null };
}

test("a press stores the answer, a second press takes it back", async () => {
  let verdict: "right" | null = null;
  const sent: unknown[] = [];
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run(verdict)] }) }));
  const read = fetch;
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    if (init?.method !== "POST") return read(path, init);
    sent.push([path, JSON.parse(init.body as string)]);
    verdict = verdict ? null : "right";
    return new Response(null, { status: 204 });
  });
  open("/incidents/1");
  const yes = await screen.findByRole("button", { name: "Yes" });
  expect(yes.getAttribute("aria-pressed")).toBe("false");
  fireEvent.click(yes);
  await waitFor(() => expect(yes.getAttribute("aria-pressed")).toBe("true"));
  await waitFor(() => expect((yes as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(yes);
  await waitFor(() => expect(sent).toHaveLength(2));
  expect(sent).toEqual([
    ["/api/incidents/1/diagnoses/7/verdict", { verdict: "right" }],
    ["/api/incidents/1/diagnoses/7/verdict", { verdict: null }],
  ]);
});

test("the field is open after No, and behind a button else", async () => {
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run("wrong", { first: 1, count: 6 })] }) }));
  open("/incidents/1");
  expect(await screen.findByRole("textbox", { name: "What was it?" })).toBeTruthy();
  expect(screen.getByText(/It counts for all 6 problems of this explanation\./)).toBeTruthy();
});

test("without an AI the field is behind a button", async () => {
  const ai = { enabled: false, deeper: false, deeper_left: null, deeper_limit: null };
  fakeApi(() => ({ body: incidentDetail({ ai }) }));
  open("/incidents/1");
  const button = await screen.findByRole("button", { name: "Write down what it was" });
  expect(screen.queryByRole("textbox", { name: "What was it?" })).toBeNull();
  fireEvent.click(button);
  expect(screen.getByRole("textbox", { name: "What was it?" })).toBeTruthy();
});

test("the last time stands under the title, with a link", async () => {
  const last_time = { incident_id: 4, at: "2020-01-03T12:00:00Z", text: "the plug was loose" };
  fakeApi(() => ({ body: incidentDetail({ last_time, owner_note: "a new plug" }) }));
  open("/incidents/1");
  expect(await screen.findByText("Last time (3 January 2020):")).toBeTruthy();
  expect(screen.getByText(/the plug was loose/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "See #4" }).getAttribute("href")).toBe("/incidents/4");
  expect(screen.getByText("a new plug")).toBeTruthy();
});
