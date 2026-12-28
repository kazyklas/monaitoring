import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, open, serviceDetail } from "./support";

const tile = (name: string, status: string) => ({
  name,
  key: `probe:${name}`,
  kind: "probe",
  status,
  links: [],
  buckets: [],
  own_check: true,
});

const overview = (services: unknown[]) => ({
  host: "myhost",
  version: "1",
  status: "ok",
  open_count: 0,
  headline: null,
  incidents: [],
  services,
  vitals: null,
  diagnosis_enabled: true,
  failing: [],
  hints: [],
});

const serve = (services: unknown[]) => {
  fakeApi((path) => (path === "/api/overview" ? { body: overview(services) } : undefined));
  open("/");
};

test("many good tiles are folded, a bad one never is", async () => {
  const good = Array.from({ length: 30 }, (_, i) => tile(`good-${i}`, "ok"));
  serve([...good, tile("stale", "unknown")]); // last, and still shown
  await screen.findByRole("link", { name: "stale" });
  expect(screen.getAllByRole("link", { name: /^good-/ })).toHaveLength(24);
  fireEvent.click(screen.getByRole("button", { name: "Show all 31" }));
  expect(screen.getAllByRole("link", { name: /^good-/ })).toHaveLength(30);
});

test("without tiles the page says why, and shows no share of good checks", async () => {
  serve([]);
  await screen.findByText("Nothing has a problem right now.");
  expect(screen.getByRole("link", { name: "What is watched" }).getAttribute("href")).toBe(
    "/settings#watching",
  );
  expect(screen.queryByText("Checks OK")).toBeNull();
});

test("a thing without a check of its own is not called OK", async () => {
  const detail = serviceDetail("systemd:a.service", "a.service");
  Object.assign(detail.service, { kind: "unit", status: "ok", own_check: false });
  fakeApi(() => ({ body: detail }));
  open("/services/a.service");
  await screen.findByText("No open problem");
});

test("tiles with a group stand under its name, below the others", async () => {
  serve([tile("web", "ok"), { ...tile("printer", "down"), group: "Devices" }]);
  const heading = await screen.findByRole("heading", { name: "Devices" });
  const after = (name: string) =>
    heading.compareDocumentPosition(screen.getByRole("link", { name })) &
    Node.DOCUMENT_POSITION_FOLLOWING;
  expect(after("web")).toBeFalsy();
  expect(after("printer")).toBeTruthy();
});
