import { screen } from "@testing-library/react";
import { expect, test } from "vitest";

import { fakeApi, incidentDetail, open } from "./support";

function run(group: unknown) {
  const result = {
    summary: "the router is off",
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
  return { id: 1, tier: 1, model: "m", status: "done", result, tool_calls: [], quote_check: null };
}

function show(group: unknown) {
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run(group)] }) }));
  open("/incidents/1");
}

test("the first problem links to the others", async () => {
  show({ first: 1, count: 13, others: [2, 3] });
  await screen.findByText(/Together with 12 other problems/);
  expect(screen.getByRole("link", { name: "#3" }).getAttribute("href")).toBe("/incidents/3");
  expect(screen.getByText("and 10 more")).toBeTruthy();
});

test("another problem links to the first one", async () => {
  show({ first: 7, count: 2 });
  await screen.findByText(/Together with 1 other problem, the first/);
  expect(screen.getByRole("link", { name: "#7" }).getAttribute("href")).toBe("/incidents/7");
});
