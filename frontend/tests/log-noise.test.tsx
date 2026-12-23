import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, incidentDetail, open } from "./support";

const now = new Date().toISOString();

function row(id: number, severity: string, name: string) {
  return { ...incidentDetail({}, [name]).incident, id, severity, title: `${name}: broke` };
}

test("severity info is hidden in the list until it is asked for", async () => {
  fakeApi((path) =>
    path.startsWith("/api/incidents?")
      ? { body: [row(2, "info", "noisy.service"), row(1, "minor", "web.service")] }
      : undefined,
  );
  open("/incidents");
  expect(await screen.findByText("web.service")).toBeTruthy();
  expect(screen.queryByText("noisy.service")).toBeNull();
  expect(screen.getByText(/of severity info is hidden/)).toBeTruthy();
  screen.getByRole("button", { name: "Show it" }).click();
  expect(await screen.findByText("noisy.service")).toBeTruthy();
});

test("a known burst says why no message was sent and stays mutable once resolved", async () => {
  const detail = incidentDetail({
    signals: [
      {
        id: 1,
        ts: now,
        source: "journal",
        subject: "web",
        status: "failing",
        severity: "info",
        message: "12 errors in 5 min",
        details: { why: "known" },
      },
    ],
  });
  Object.assign(detail.incident, { severity: "info", state: "resolved", resolved_at: now });
  fakeApi((path) => (path === "/api/incidents/1" ? { body: detail } : undefined));
  open("/incidents/1");
  expect(await screen.findByText(/the others came before\. No message was sent\./)).toBeTruthy();
  expect(screen.getByRole("button", { name: /Mute forever/ })).toBeTruthy();
  expect(screen.queryByText(/down for/)).toBeNull();
});
