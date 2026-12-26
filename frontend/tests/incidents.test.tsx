import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import type { IncidentRow } from "@/lib/types";
import { fakeApi, open } from "./support";

function incident(id: number, over: Partial<IncidentRow> = {}): IncidentRow {
  const now = new Date().toISOString();
  return {
    id,
    title: `problem ${id}`,
    severity: "major",
    state: "open",
    opened_at: now,
    down_since: now,
    affected: [`web${id}`],
    muted: false,
    ...over,
  } as IncidentRow;
}

test("the server filters by severity, and older incidents are added below", async () => {
  const first = Array.from({ length: 200 }, (_, i) => incident(300 - i, { severity: "minor" }));
  const asked = fakeApi((path) => {
    if (!path.startsWith("/api/incidents?")) return undefined;
    return { body: path.includes("before=101") ? [incident(7, { severity: "minor" })] : first };
  });
  open("/incidents?severity=minor&range=all");
  fireEvent.click(await screen.findByRole("button", { name: "Show older" }));
  expect(await screen.findByText("web7")).toBeTruthy();
  expect(screen.getByText("web300")).toBeTruthy();
  expect(asked).toContain("/api/incidents?severity=minor&before=101");
  // The older page was not full: there is nothing more.
  expect(screen.queryByRole("button", { name: "Show older" })).toBeNull();
});

test("the buttons leave alone what a filter hides", async () => {
  fakeApi((path) => {
    if (!path.startsWith("/api/incidents?")) return { body: {} };
    return { body: path.includes("severity=minor") ? [incident(2, { severity: "minor" })] : [incident(1), incident(2, { severity: "minor" })] };
  });
  const fetched = vi.spyOn(globalThis, "fetch");
  open("/incidents");
  fireEvent.click(await screen.findByLabelText("Select incident 1"));
  fireEvent.click(screen.getByLabelText("Select incident 2"));
  fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "minor" } });
  fireEvent.click(await screen.findByRole("button", { name: "Resolve 1" }));
  expect(await screen.findByText(/^Resolved 1\./)).toBeTruthy();
  const changed = fetched.mock.calls.filter(([, init]) => init?.method === "POST").map(([path]) => String(path));
  expect(changed).toEqual(["/api/incidents/2/resolve"]);
});

test("muting several can be undone, and leaves alone what was muted before", async () => {
  const rows = [incident(1), incident(2, { muted: true })];
  const asked = fakeApi((path) => ({ body: path.startsWith("/api/incidents?") ? rows : {} }));
  const fetched = vi.spyOn(globalThis, "fetch");
  open("/incidents");
  fireEvent.click(await screen.findByLabelText("Select incident 1"));
  fireEvent.click(screen.getByLabelText("Select incident 2"));
  fireEvent.click(screen.getByRole("button", { name: "Mute 2 for 24 h" }));
  expect(await screen.findByText(/^Muted 1\. 1 was muted already\./)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Undo" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Undo" })).toBeNull());
  const changed = fetched.mock.calls.filter(([, init]) => init?.method && init.method !== "GET");
  expect(changed.map(([path, init]) => `${init!.method} ${String(path)}`)).toEqual([
    "POST /api/incidents/1/mute",
    "DELETE /api/incidents/1/mute",
  ]);
  expect(asked.length).toBeGreaterThan(0);
});
