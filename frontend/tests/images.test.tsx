import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { ImageRow, ImagesReport } from "@/lib/types";
import { fakeApi, open } from "./support";

function image(reference: string, more: Partial<ImageRow>): ImageRow {
  return {
    reference,
    repository: null,
    tag: null,
    image_id: "1".repeat(12),
    created: null,
    size_bytes: null,
    containers: [],
    engine: "",
    recreate: [],
    status: "up_to_date",
    detail: null,
    checked_at: null,
    newer: null,
    newer_major: null,
    versioned: null,
    versions_error: null,
    ...more,
  };
}

test("the version column never leaves an unknown looking up to date", async () => {
  const report: Partial<ImagesReport> = {
    enabled: true,
    registry_check: true,
    majors: true,
    counts: { up_to_date: 5, update_available: 0, pinned: 0, local: 0, unchecked: 0, unknown: 0 },
    recreate_count: 0,
    images: [
      image("a:1", { versioned: true, newer: "1.2" }),
      image("b:1", { versioned: true }),
      image("c:latest", { versioned: false }),
      image("d:1", { versioned: true, versions_error: "rate-limited by the registry" }),
      image("e:1", {}),
    ],
  };
  fakeApi((path) => (path === "/api/images" ? { body: report } : undefined));
  open("/images");
  await screen.findByText("a:1");
  const column = screen.getAllByRole("row").slice(1).map((r) => r.querySelectorAll("td")[4]!.textContent);
  expect(column[0]).toBe("1.2");
  expect(column[1]).toMatch(/^newest\. /);
  expect(column[2]).toMatch(/^cannot tell\. monaitoring finds no version in this tag\./);
  expect(column[3]).toBe("Version list: rate-limited by the registry");
  expect(column[4]).toBe("-");
});
