import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";

import { fakeApi, open } from "./support";

const settings = (models: Record<string, unknown>) => ({
  problems: [],
  detectors: {},
  notify_rules: {},
  retention: {},
  probes: [],
  notifiers: [],
  links: { url: null, source: null, own: [] },
  failing: [],
  apps: [],
  models,
  mutes: [],
  discovery_errors: {},
  digest: {},
  tools: [],
  settle: {},
});

function show(models: Record<string, unknown>) {
  const answers = [
    { tier: 1, fallback: 0, provider: "openai", model: "qwen3", ok: true, error: null, seconds: 2.1 },
    { tier: 1, fallback: 1, provider: "anthropic", model: "big", ok: false, error: "HTTP 401: the key is wrong", seconds: 0.4 },
  ];
  fakeApi((path) =>
    path === "/api/settings" ? { body: settings(models) } : path === "/api/models/test" ? { body: answers } : undefined,
  );
  open("/settings");
}

test("the button Test says for every model whether it answers", async () => {
  show({ default: { provider: "openai", model: "qwen3" }, escalation: null });
  const button = await screen.findByRole<HTMLButtonElement>("button", { name: "Test" });
  fireEvent.click(button);
  expect(screen.getByRole("button", { name: "Asking…" })).toHaveProperty("disabled", true);
  await waitFor(() => expect(button.textContent).toBe("Test"));
  expect(Array.from(screen.getByRole("status").children, (line) => line.textContent)).toEqual([
    "Tier 1 · openai · qwen3: ok (2.1 s)",
    "Tier 1 fallback 1 · anthropic · big: HTTP 401: the key is wrong",
  ]);
});

test("without a model there is no button", async () => {
  show({ default: null, escalation: null });
  await screen.findByText("AI diagnosis");
  expect(screen.queryByRole("button", { name: "Test" })).toBeNull();
});
