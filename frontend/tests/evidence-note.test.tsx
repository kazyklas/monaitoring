import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";

import { fakeApi, incidentDetail, open } from "./support";

function run(seen: unknown) {
  const result = {
    summary: "the key file is missing",
    probable_cause: "c",
    confidence: 0.8,
    severity: "major",
    evidence: [],
    related_change: null,
    suggested_fix: [],
    verify: [],
    affected: [],
    seen,
  };
  return { id: 1, tier: 1, model: "m", status: "done", result, tool_calls: [], quote_check: null };
}

test("says how much of the evidence the model saw", async () => {
  const seen = { percent: 12, window: 4096, source: "server" };
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run(seen)] }) }));
  open("/incidents/1");
  await screen.findByText(/The AI saw about 12 % of the collected text/);
  expect(screen.getByText(/reads only 4,096 tokens/)).toBeTruthy();
});

test("says nothing when everything fitted", async () => {
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run(undefined)] }) }));
  open("/incidents/1");
  await screen.findAllByText("the key file is missing");
  expect(screen.queryByText(/The AI saw/)).toBeNull();
});

test("without an AI the card says when it was collected and has a button", async () => {
  const ai = { enabled: false, deeper: false, deeper_left: null, deeper_limit: null };
  const at = "2001-03-04T05:06:00Z";
  const asked = fakeApi(() => ({ body: incidentDetail({ ai, evidence_at: at }) }));
  open("/incidents/1");
  await screen.findByText(/collected on this computer, nothing was sent/);
  expect(screen.getByTitle(/2001/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Collect again" }));
  await waitFor(() => expect(asked).toContain("/api/incidents/1/evidence"));
});

test("with an AI the card has no button of its own", async () => {
  fakeApi(() => ({ body: incidentDetail({ evidence_at: "2001-03-04T05:06:00Z" }) }));
  open("/incidents/1");
  await screen.findByText(/all that was collected for the AI/);
  expect(screen.queryByRole("button", { name: /Collect/ })).toBeNull();
});

test("saving as a test case is offered only when something was collected", async () => {
  fakeApi(() => ({ body: incidentDetail({ evidence: { unit_logs: "a line" } }) }));
  const first = open("/incidents/1");
  const link = await screen.findByRole("link", { name: "Save as a test case" });
  expect(link.getAttribute("href")).toBe("/api/incidents/1/case");
  first.unmount();
  fakeApi(() => ({ body: incidentDetail({ evidence: {} }) }));
  open("/incidents/1");
  await screen.findByText(/No evidence collected/);
  expect(screen.queryByRole("link", { name: "Save as a test case" })).toBeNull();
});
