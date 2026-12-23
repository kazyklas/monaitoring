import { fireEvent, render, screen } from "@testing-library/react";
import { lazy, Suspense } from "react";
import type { RouteObject } from "react-router";
import { expect, test, vi } from "vitest";
import { errorDetails, Part, RouteError } from "@/components/errors";
import { routes } from "@/routes";
import { fakeApi, incidentDetail, open } from "./support";

function Boom(): never {
  throw new Error("boom");
}

function quiet() {
  // React and the router report caught errors on the console; that is expected here.
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
}

const TITLE = "This part could not be shown";

test("a part that throws shows the panel and leaves the rest", () => {
  quiet();
  render(
    <>
      <p>still here</p>
      <Part>
        <Boom />
      </Part>
    </>,
  );
  expect(screen.getByText(TITLE)).toBeTruthy();
  expect(screen.getByText("Error: boom")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Reload" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Copy details" })).toBeTruthy();
  expect(screen.getByText("still here")).toBeTruthy();
});

test("a page that throws keeps the navigation, and another page works again", async () => {
  quiet();
  fakeApi(() => ({ status: 404, body: { detail: "no such incident" } }));
  const [layout] = routes;
  const broken = { path: "broken", element: <Boom /> };
  open("/broken", [{ ...layout, children: [broken, ...layout.children!] } as RouteObject]);
  await screen.findByText(TITLE);
  expect(screen.getAllByRole("navigation", { name: "Main" }).length).toBeGreaterThan(0);
  fireEvent.click(screen.getAllByRole("link", { name: "Settings" })[0]);
  await screen.findByText("no such incident");
  expect(screen.queryByText(TITLE)).toBeNull();
});

test("a crash in the evidence card leaves the other cards", async () => {
  quiet();
  const run = { id: 1, tier: 1, status: "running", started_at: new Date().toISOString(), tool_calls: null };
  fakeApi(() => ({ body: incidentDetail({ diagnoses: [run] }) }));
  open("/incidents/1");
  await screen.findByText(TITLE);
  expect(screen.getAllByText(TITLE)).toHaveLength(1);
  expect(screen.getByText("Ask a follow-up")).toBeTruthy();
  expect(screen.getByText("Timeline")).toBeTruthy();
});

test("a crash in the graphics cards leaves the rest of the host card", async () => {
  quiet();
  const vitals = { cpu_percent: 1, memory_percent: 2, cpu_count: 4, disks: [], gpus: [null] };
  const data = { status: "ok", incidents: [], services: [], vitals, host: "myhost", diagnosis_enabled: true };
  fakeApi((path) => (path === "/api/overview" ? { body: data } : { body: { enabled: false } }));
  open("/");
  await screen.findByText(TITLE);
  expect(screen.getAllByText(TITLE)).toHaveLength(1);
  expect(screen.getByText("Host")).toBeTruthy();
  expect(screen.getByText("Services")).toBeTruthy();
});

test("a crash in the swap values leaves the rest of the host card", async () => {
  quiet();
  // As from an older monaitoring: swap without its devices.
  const vitals = { cpu_percent: 1, memory_percent: 2, cpu_count: 4, disks: [], gpus: [], swap_total_bytes: 1 };
  const data = { status: "ok", incidents: [], services: [], vitals, host: "myhost", diagnosis_enabled: true };
  fakeApi((path) => (path === "/api/overview" ? { body: data } : { body: { enabled: false } }));
  open("/");
  await screen.findByText(TITLE);
  expect(screen.getAllByText(TITLE)).toHaveLength(1);
  expect(screen.getByText("Host")).toBeTruthy();
});

test("a crash in the banner after a boot leaves the page", async () => {
  quiet();
  const cause = { id: 1, kind: "boot", ts: new Date().toISOString(), detail: {} };
  const settle = { enabled: true, active: true, until: new Date().toISOString(), cause };
  fakeApi((path) => ({ body: path === "/api/settle" ? settle : incidentDetail() }));
  open("/incidents/1");
  await screen.findByText(TITLE);
  expect(screen.getAllByText(TITLE)).toHaveLength(1);
  await screen.findByText("Ask a follow-up");
});

test("what fails outside every part ends in the router's error page", async () => {
  quiet();
  fakeApi(() => undefined);
  open("/", [{ element: <Boom />, errorElement: <RouteError />, children: [{ index: true }] }]);
  await screen.findByText(TITLE);
  expect(routes[0].errorElement).toBeTruthy();
});

test.each([
  "Failed to fetch dynamically imported module: http://localhost/assets/a.js",
  "error loading dynamically imported module",
  "Importing a module script failed.",
])("a script file that is gone offers a reload (%s)", async (message) => {
  quiet();
  const Gone = lazy(() => Promise.reject(new TypeError(message)));
  render(
    <Part>
      <Suspense>
        <Gone />
      </Suspense>
    </Part>,
  );
  await screen.findByText(/monaitoring was probably updated/);
  expect(screen.getByRole("button", { name: "Reload" })).toBeTruthy();
});

test("the details hold no token and no host", () => {
  localStorage.setItem("monaitoring.admin-token", "t".repeat(20));
  window.history.replaceState(null, "", "/incidents/1");
  const text = errorDetails(
    new Error(`Bearer ${"u".repeat(20)} and ${"t".repeat(20)} at ${window.location.origin}/a.js`),
  );
  expect(text).not.toContain("tttt");
  expect(text).not.toContain("uuuu");
  expect(text).not.toContain(window.location.origin);
  expect(text).toContain("page: /incidents/1");
});

test.each([
  [true, "Copied."],
  [false, /did not allow copying/],
])("Copy details without navigator.clipboard (copy works: %s)", async (works, message) => {
  quiet();
  expect(navigator.clipboard).toBeUndefined(); // as on plain http://
  const exec = vi.fn(() => works);
  document.execCommand = exec;
  render(
    <Part>
      <Boom />
    </Part>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Copy details" }));
  await screen.findByText(message);
  expect(exec).toHaveBeenCalledWith("copy");
  expect(screen.queryByRole("textbox") != null).toBe(!works);
});
