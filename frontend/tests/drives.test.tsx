import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { DrivesCard } from "@/components/drives";
import type { Drive } from "@/lib/types";
import { fakeApi } from "./support";

function drive(name: string, health: Drive["health"], more: Partial<Drive> = {}): Drive {
  return {
    name,
    health,
    note: "",
    device: "sda",
    temperature_c: 34,
    wear_percent: null,
    wear_about: false,
    age_years: 3.2,
    size_bytes: 4e12,
    bad_sectors: 0,
    media_errors: null,
    folders: ["/srv"],
    ...more,
  };
}

test("the worst drive first, health in words, unknown values left out", async () => {
  const note = "the drive says that it is failing";
  fakeApi(() => ({
    body: [
      drive("Good (…1)", "good"),
      drive("Bad (…2)", "failing", { note, temperature_c: null, wear_percent: 93, wear_about: true }),
    ],
  }));
  render(<DrivesCard />);
  const rows = await screen.findAllByRole("listitem");
  expect(rows[0]!.textContent).toContain("Bad (…2)failing" + note + "about 93% worn, powered for 3.2 years, 3.6 TiB");
  expect(rows[1]!.textContent).toContain("Good (…1)good34 °C, powered for 3.2 years");
  expect(rows[1]!.textContent).toContain("holds /srv");
});

test("a computer with many drives: the first six, the rest on request", async () => {
  const many = Array.from({ length: 24 }, (_, i) => drive(`Drive ${i}`, i === 23 ? "warning" : "good"));
  many[23] = { ...many[23]!, bad_sectors: 1, age_years: 0.3 };
  fakeApi(() => ({ body: many }));
  render(<DrivesCard />);
  const rows = await screen.findAllByRole("listitem");
  expect(rows).toHaveLength(6);
  expect(rows[0]!.textContent).toContain("Drive 23needs a look");
  expect(rows[0]!.textContent).toContain("powered for less than a year, 3.6 TiB, 1 bad sectorholds");
  fireEvent.click(screen.getByRole("button", { name: "Show all 24" }));
  expect(screen.getAllByRole("listitem")).toHaveLength(24);
});

test("no card without drives", async () => {
  const asked = fakeApi(() => ({ body: [] }));
  const { container } = render(<DrivesCard />);
  await vi.waitFor(() => expect(asked).toContain("/api/drives"));
  expect(asked).toContain("/api/drives");
  expect(container.textContent).toBe("");
});
