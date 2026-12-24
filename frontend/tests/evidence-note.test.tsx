import { screen } from "@testing-library/react";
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
