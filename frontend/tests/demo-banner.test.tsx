import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, open } from "./support";

const settle = { enabled: true, active: false, until: null, cause: null, notify_critical: false };

test("the demo says on every page that nothing is real", async () => {
  fakeApi((path) => (path === "/api/settle" ? { body: { ...settle, demo: true } } : undefined));
  open("/nothing/here");
  await screen.findByText("Demo: nothing here is real.");
  expect(screen.getByRole("status").textContent).toContain("The buttons ask for a key: demo");
});

test("the real program has no banner", async () => {
  const asked = fakeApi((path) => (path === "/api/settle" ? { body: settle } : undefined));
  open("/nothing/here");
  await screen.findByRole("heading", { name: "Page not found" });
  expect(asked).toContain("/api/settle");
  expect(screen.queryByText(/nothing here is real/)).toBeNull();
});
