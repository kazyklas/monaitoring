import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { Temperatures } from "@/components/temperatures";
import type { Sensor } from "@/lib/types";
import "./support"; // removes what a test before has rendered

const sensor = (key: string, group: Sensor["group"], celsius: number | null, more: Partial<Sensor> = {}): Sensor => ({
  key,
  group,
  celsius,
  limit: null,
  hot: false,
  aside: false,
  ...more,
});

test("nothing without sensors", () => {
  const { container } = render(<Temperatures sensors={[]} fans={[]} />);
  expect(container.textContent).toBe("");
});

test("one line for the hottest of each group, all of them behind a button", () => {
  const sensors = [
    sensor("k10temp/Tctl", "processor", 97, { hot: true, limit: 95 }),
    sensor("spd5118/temp1", "memory", 40),
    sensor("nct6798/SYSTIN", "other", 110, { aside: true }),
  ];
  const { container } = render(<Temperatures sensors={sensors} fans={[{ key: "nct6798/fan2", rpm: 0, always: true }]} />);
  expect(container.textContent).toContain("Processor 97 °C (hot)");
  expect(container.textContent).toContain("Memory 40 °C");
  expect(container.textContent).not.toContain("110");
  expect(screen.queryAllByRole("listitem")).toHaveLength(0);
  fireEvent.click(screen.getByRole("button", { name: "All sensors and fans" }));
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "k10temp/Tctl97 °C, limit 95 °C (hot)",
    "spd5118/temp140 °C",
    "nct6798/SYSTIN110 °C",
    "nct6798/fan2stands still, should always turn",
  ]);
});
