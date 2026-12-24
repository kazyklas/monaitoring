import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { Disks } from "@/components/disks";
import type { Disk } from "@/lib/types";
import "./support";

function disk(path: string, percent: number, problem: string | null = null): Disk {
  const numbers = { total_bytes: 100, used_bytes: percent, free_bytes: 100 - percent };
  return { path, percent, ...numbers, problem, inodes_percent: null, read_only: false, failed: false, state: false };
}

test("problems first, then the fullest, and more than six are folded", () => {
  const disks = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => disk(`/d${i}`, i * 10));
  disks.push(disk("/broken", 5, "disk /broken was switched to read-only"));
  render(<Disks disks={disks} />);
  const names = () => screen.getAllByRole("meter").map((m) => m.getAttribute("aria-label"));
  expect(names()).toEqual(["/broken", "/d8", "/d7", "/d6", "/d5", "/d4"].map((p) => `Disk ${p}`));
  expect(screen.getByText("problem")).toBeTruthy();
  // 80 % is no problem for the server, so the number does not make it one.
  expect(screen.queryByText("high")).toBeNull();
  expect(screen.queryByText("elevated")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show all 9" }));
  expect(names()).toHaveLength(9);
});
