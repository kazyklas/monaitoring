import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, open } from "./support";

test("a running pause is said with its end and reason, and the button starts one", async () => {
  const now = Date.now();
  const cause = {
    id: 1,
    kind: "pause",
    ts: new Date(now).toISOString(),
    detail: "new disk",
    until: new Date(now + 3600_000).toISOString(),
  };
  const paused = { enabled: true, active: true, until: cause.until, cause, notify_critical: false };
  const session = { read: "open", signed_in: true, actor: "admin-token", exposed: false };
  const asked = fakeApi((path) => {
    if (path === "/api/settle") return { body: paused };
    if (path === "/api/session") return { body: session };
    if (path === "/api/pause") return { body: paused };
    return undefined;
  });
  open("/nothing/here");
  await screen.findByRole("button", { name: "End the pause" });
  const line = screen.getByRole("status").textContent;
  expect(line).toContain("Paused until ");
  expect(line).toContain("(new disk). Problems are recorded, no messages are sent.");
  fireEvent.click(screen.getAllByRole("button", { name: "Pause" })[0]);
  fireEvent.click(screen.getByRole("button", { name: "30 min" }));
  await expect.poll(() => asked).toContain("/api/pause");
});
