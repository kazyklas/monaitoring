import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";

import { AiUsage, short } from "@/components/ai-use";

import { fakeApi, incidentDetail, open } from "./support";

const none = { runs: 0, failed: 0, input: 0, cached: 0, output: 0, unsplit: 0, untold: 0, amount: null };
const model = (month: object) => ({
  tier: 1,
  provider: "openai",
  model: "m",
  configured: true,
  subscription: false,
  today: none,
  month: { ...none, runs: 1, ...month },
});

test("large numbers are short", () => {
  expect([950, 1200, 340_000, 1_200_000, 12_000_000].map(short)).toEqual(["950", "1.2k", "340k", "1.2M", "12M"]);
});

test("a short number has the exact one for a screen reader", () => {
  render(<AiUsage ai={{ limit: null, models: [model({ input: 340_000, output: 8000 })] }} />);
  expect(screen.getByText("340,000")).toBeTruthy();
  expect(screen.getByTitle("340,000")).toBeTruthy();
});

test("a server that counts nothing is not shown as 0", () => {
  render(<AiUsage ai={{ limit: null, models: [model({ untold: 1 })] }} />);
  expect(screen.getByText("tokens not told by the server")).toBeTruthy();
});

test("a used up limit says until when and what to do", () => {
  const limit = { limit: 50, used: 50, reached: true, every: false, until: "2030-01-02T00:00:00Z" };
  render(<AiUsage ai={{ limit, models: [] }} />);
  expect(screen.getByText(/models that cost money are not asked.*models\.default\.daily_budget/)).toBeTruthy();
});

test("an incident left out by the limit says so and offers to ask", async () => {
  const row = {
    id: 1,
    tier: 1,
    model: "m",
    started_at: "2026-12-22T10:00:00Z",
    status: "limit",
    error: "x",
    result: { limit: 50 },
    tool_calls: [],
    quote_check: null,
  };
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [row] }) }));
  open("/incidents/1");
  await screen.findByText(/the limit of 50 runs a day was used up/);
  expect(screen.getByRole("button", { name: "Ask now" })).toBeTruthy();
});
