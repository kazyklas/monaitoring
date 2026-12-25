import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { MemoryRouter } from "react-router";
import { AroundCard, HistoryLine, HistoryNotice, HistoryProvider, relevant } from "@/components/history";
import type { HistorySeries, IncidentDetail } from "@/lib/types";
import { fakeApi, incidentDetail } from "./support";

const START = 1_770_000_000;

const series = (key: string, ...values: [number, number][]): HistorySeries => ({
  key,
  points: values.map(([minute, v]) => [START + minute * 60, v, v + 1]),
});

const answer = (all: HistorySeries[], step_s = 1800, days = 30) => ({
  start: START,
  end: START + 86400,
  step_s,
  days,
  series: all,
});

function show(body: unknown, k = "memory") {
  const asked = fakeApi((path) => ({ body: path.startsWith("/api/incidents") ? [] : body }));
  const page = render(
    <MemoryRouter>
      <HistoryProvider>
        <HistoryNotice />
        <HistoryLine k={k} now={78} />
        <HistoryLine k="load" atLeast={8} />
      </HistoryProvider>
    </MemoryRouter>,
  );
  return { asked, ...page };
}

test("a line with a name for screen readers, one request, and a larger chart on a click", async () => {
  const { asked, container } = show(
    // The load stayed below 8: it has no line.
    answer([series("memory", [0, 41], [30, 95], [600, 50]), series("load", [0, 1], [30, 6])]),
  );
  const button = await screen.findByRole("button", { name: "Memory, last 24 hours: 41 to 96 %, now 78 %" });
  expect(asked).toEqual(["/api/host/history?hours=24&points=48"]);
  // Two unbroken pieces: the gap stays a gap.
  expect(container.querySelectorAll("path")).toHaveLength(2);
  fireEvent.click(button);
  await screen.findByRole("tab", { name: "30 days" });
  expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["24 hours", "7 days", "30 days"]);
  await waitFor(() => expect(asked).toContain("/api/host/history?key=memory&hours=24&points=300"));
  fireEvent.click(screen.getByRole("tab", { name: "7 days" }));
  await waitFor(() => expect(asked).toContain("/api/host/history?key=memory&hours=168&points=300"));
});

test("with few points it is said once, and with no history nothing is shown", async () => {
  const first = show(answer([series("memory", [0, 41])]));
  await screen.findByText(/appear after about half an hour/);
  expect(screen.queryByRole("button")).toBeNull();
  first.unmount();
  vi.restoreAllMocks();
  const off = show(answer([], 60, 0));
  await waitFor(() => expect(off.asked).toHaveLength(1));
  expect(off.container.textContent).toBe("");
});

test("the card shows what the problem is about, and asks for more time when minutes are gone", async () => {
  const all = ["cpu", "memory", "disk:/", "disk:/srv", "swap"].map((k) => series(k, [0, 1]));
  const signals = [{ source: "disk", subject: "/srv", message: "", details: {} }] as unknown as IncidentDetail["signals"];
  expect(relevant(all, signals).map((s) => s.key)).toEqual(["disk:/srv", "cpu", "memory"]);
  const asked = fakeApi(() => ({ body: answer([series("memory", [0, 41], [60, 42])], 3600) }));
  render(
    <MemoryRouter>
      <AroundCard data={incidentDetail() as unknown as IncidentDetail} />
    </MemoryRouter>,
  );
  await screen.findByText("The computer around that time");
  await waitFor(() => expect(asked.some((p) => p.includes("hours=36&"))).toBe(true));
});
