// jsdom has no layout, so these only check what decides the width: a wide table must scroll
// inside its own box, or it makes the whole page move sideways on a phone.
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, open, serviceDetail } from "./support";

const probe = { ts: new Date().toISOString(), ok: false, latency_ms: 5, status_code: 502, error: "x".repeat(200) };

const image = {
  reference: `registry.example.org/${"x".repeat(100)}:1`,
  image_id: "sha256:abc",
  containers: [],
  recreate: [],
  status: "unknown",
};

test.each([
  ["/services/web", { ...serviceDetail("probe:web", "web"), probes: [probe] }],
  ["/images", { enabled: true, images: [image], counts: {}, recreate_count: 0 }],
])("the table on %s scrolls inside its own box", async (address, body) => {
  if ("service" in body) body.service.kind = "probe";
  fakeApi((path) => (path === "/api/settle" ? undefined : { body }));
  open(address);
  const table = await screen.findByRole("table");
  expect(table.parentElement!.classList.contains("overflow-x-auto")).toBe(true);
});
