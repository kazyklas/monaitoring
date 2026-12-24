import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { UsageList } from "@/components/usage";
import type { UsageEntry } from "@/lib/types";
import { fakeApi } from "./support";

function entry(name: string, memory: number, cpu: number): UsageEntry {
  const none = { swap: null, limit: null, peak: null, processes: null, oom_kills: null };
  return { name, kind: "service", memory, cache: 2 ** 30, cpu, read_bps: null, write_bps: null, ...none };
}

const GIB = 2 ** 30;
const entries = [1, 2, 3, 4, 5, 6, 7].map((i) => entry(`s${i}.service`, i * GIB, i === 2 ? 1.3 : 0));

test("the first five by memory, the rest on request, and a switch to the processor", async () => {
  fakeApi(() => ({ body: { at: "", processors: 16, reason: "", entries } }));
  render(<UsageList />);
  const first = await screen.findAllByRole("listitem");
  expect(first.map((li) => li.querySelector("span")!.textContent)).toEqual(
    [7, 6, 5, 4, 3].map((i) => `s${i}.service`),
  );
  expect(first[0]!.textContent).toContain("file cache");
  fireEvent.click(screen.getByRole("button", { name: "Show all 7" }));
  expect(screen.getAllByRole("listitem")).toHaveLength(7);
  fireEvent.click(screen.getByRole("tab", { name: "Processor" }));
  const busy = screen.getAllByRole("listitem");
  expect(busy).toHaveLength(1);
  expect(busy[0]!.textContent).toContain("1.3 of 16 processors");
});

test("an empty list says why", async () => {
  fakeApi(() => ({ body: { at: "", processors: 1, reason: "Only our own group. Do this.", entries: [] } }));
  render(<UsageList />);
  expect(await screen.findByText("Only our own group. Do this.")).toBeTruthy();
});

test("nothing is asked while the page is hidden", async () => {
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  const asked = fakeApi(() => ({ body: { at: "", processors: 1, reason: "", entries: [] } }));
  render(<UsageList />);
  await Promise.resolve();
  expect(asked).toHaveLength(0);
  hidden.mockRestore();
});
