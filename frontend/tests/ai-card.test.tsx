import { screen } from "@testing-library/react";
import { expect, test } from "vitest";

import { fakeApi, incidentDetail, open } from "./support";

const NO_AI = { enabled: false, deeper: false, deeper_left: null, deeper_limit: null };
const question = { id: 1, ts: new Date().toISOString(), role: "user", text: "why did it stop?" };

function show(over: Record<string, unknown>) {
  fakeApi(() => ({ body: incidentDetail(over) }));
  open("/incidents/1");
}

test("without an AI there is no button and no field, and old questions stay", async () => {
  show({ ai: NO_AI, messages: [question] });
  await screen.findByText(/No AI is set up, so there is no explanation\. The evidence is below/);
  expect(screen.getByRole("link", { name: "How to set up an AI" }).getAttribute("href")).toMatch(
    /#providers$/,
  );
  expect(screen.getByText("why did it stop?")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Investigate|Ask|Send/ })).toBeNull();
  expect(screen.queryByPlaceholderText(/Why did it fail/)).toBeNull();
  expect(screen.queryByText(/No answer came/)).toBeNull();
});

test("an unanswered question has no spinner when nobody works on it", async () => {
  show({ messages: [question] });
  await screen.findByText("No answer came. Please ask again.");
  expect(screen.queryByText(/thinking/)).toBeNull();
});

test("the spinner counts by the server's clock and the send button is off", async () => {
  // a server whose clock is years away from the one of this browser
  show({ messages: [question], answering: "2001-01-01T10:00:00Z", now: "2001-01-01T10:00:24Z" });
  await screen.findByText(/thinking,/);
  expect(screen.getByText("24 s")).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Send" }).disabled).toBe(true);
});

test("with no runs left the button is off and says why", async () => {
  show({ ai: { enabled: true, deeper: true, deeper_left: 0, deeper_limit: 20 } });
  await screen.findByText(
    "The second AI was asked 20 times today, which is the limit. It starts again at midnight UTC.",
  );
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Investigate deeper" });
  expect(button.disabled).toBe(true);
});

test("after a failure of the only AI the card says why and offers another try", async () => {
  show({
    diagnoses: [{ id: 1, tier: 1, status: "failed", error: "no connection", tool_calls: [] }],
  });
  await screen.findByText(/No diagnosis: no connection/);
  expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Ask the AI" })).toBeTruthy();
});
