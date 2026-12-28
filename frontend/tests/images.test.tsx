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
  fakeApi((path) => (path.startsWith("/api/images") ? { body: report } : undefined));
  open("/images");
  await screen.findByText("a:1");
  const column = screen.getAllByRole("row").slice(1).map((r) => r.querySelectorAll("td")[4]!.textContent);
  expect(column[0]).toBe("1.2");
  expect(column[1]).toMatch(/^newest\. /);
  expect(column[2]).toMatch(/^cannot tell\. monaitoring finds no version in this tag\./);
  expect(column[3]).toBe("Version list: rate-limited by the registry");
  expect(column[4]).toBe("-");
  // On a phone this stands in front of the cell.
  const labels = screen.getAllByRole("row").slice(1, 4).map((r) => r.querySelectorAll("td")[4]!.dataset.label);
  expect(labels).toEqual(["Newer version: ", "Version: ", "Newer version: "]);
});

const nothingElse = {
  command: "sudo docker",
  adding: false,
  too_slow: false,
  volumes_bytes: null,
  volumes_count: 0,
  volumes: [],
  written: [],
  logs: [],
  logs_more: 0,
};

test("the card says what can be freed, and nothing is shown without a number", async () => {
  const report: Partial<ImagesReport> = {
    enabled: true,
    counts: { up_to_date: 0, update_available: 0, pinned: 0, local: 0, unchecked: 0, unknown: 0 },
    recreate_count: 0,
    images: [],
    disk: [
      {
        engine: "Docker",
        own_user: false,
        counting: false,
        refused: false,
        images_bytes: 48 * 1024 ** 3,
        unused_bytes: 31 * 1024 ** 3,
        build_cache_bytes: null,
        prune_images: "sudo docker image prune -a",
        prune_cache: null,
        ...nothingElse,
      },
    ],
  };
  const asked = fakeApi((path) => (path.startsWith("/api/images") ? { body: report } : undefined));
  open("/images");
  expect((await screen.findByText(/used by no container/)).textContent).toBe(
    "Docker: 48.0 GiB of images, 31.0 GiB of them are used by no container. ",
  );
  expect(screen.getByText("sudo docker image prune -a")).toBeTruthy();
  expect(screen.queryByText(/builder prune/)).toBeNull();
  expect(asked).toContain("/api/images?disk=true");
});

test("volumes, written files and logs are told, and no command removes all volumes", async () => {
  const report: Partial<ImagesReport> = {
    enabled: true,
    counts: { up_to_date: 0, update_available: 0, pinned: 0, local: 0, unchecked: 0, unknown: 0 },
    recreate_count: 0,
    images: [],
    disk: [
      {
        ...nothingElse,
        engine: "Docker",
        own_user: false,
        counting: false,
        refused: false,
        images_bytes: null,
        unused_bytes: null,
        build_cache_bytes: null,
        prune_images: null,
        prune_cache: null,
        adding: true,
        volumes_bytes: 3 * 1024 ** 3,
        volumes_count: 4,
        volumes: [{ name: "photos_data", size_bytes: 2 * 1024 ** 3, project: "photos" }],
        written: [{ name: "web", size_bytes: 1024 ** 3, running: false }],
        logs: ["a", "b", "c", "d", "e"],
        logs_more: 9,
      },
    ],
  };
  fakeApi((path) => (path.startsWith("/api/images") ? { body: report } : undefined));
  open("/images");
  await screen.findByText(/photos_data/);
  const page = document.body.textContent!;
  expect(page).toContain("Still adding up");
  expect(page).toContain("photos_data: 2.0 GiB (Compose project photos)");
  expect(page).toContain("web: 1.0 GiB (stopped)");
  expect(page).toContain("a, b, c, d, e and 9 more.");
  expect(page).toContain("sudo docker volume rm NAME");
  expect(page).toContain("gone for good");
  expect(page).not.toContain("volume prune");
});
