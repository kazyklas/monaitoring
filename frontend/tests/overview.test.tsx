import { screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, open } from "./support";

const overview = {
  status: "ok",
  host: "myhost",
  version: "1",
  headline: null,
  open_count: 0,
  incidents: [],
  services: [],
  vitals: null,
  diagnosis_enabled: true,
};

test("no green banner while monaitoring itself has a problem", async () => {
  const hints = ["monaitoring cannot read the system log."];
  fakeApi((path) => (path === "/api/overview" ? { body: { ...overview, hints } } : undefined));
  open("/");
  expect(await screen.findByText("No open incidents, but monaitoring needs a look")).toBeTruthy();
  expect(screen.getByText("See the box above.")).toBeTruthy();
  expect(screen.queryByText("All systems operational")).toBeNull();
});

test("the red banner leads to the incident that it names", async () => {
  const incident = { severity: "minor", state: "open", affected: [], opened_at: new Date().toISOString() };
  const incidents = [
    { ...incident, id: 2, title: "wallpaper: not changed" },
    { ...incident, id: 1, title: "db: is down", severity: "critical" },
  ];
  const body = { ...overview, status: "incidents", open_count: 2, headline: "db: is down", headline_id: 1, incidents };
  fakeApi((path) => (path === "/api/overview" ? { body } : undefined));
  open("/");
  const banner = (await screen.findByText("2 open incidents")).closest("a");
  expect(banner?.textContent).toContain("db: is down");
  expect(banner?.getAttribute("href")).toBe("/incidents/1");
});

test("the browser tab says how many incidents are open, on every page", async () => {
  const icon = document.createElement("link");
  icon.rel = "icon";
  icon.href = "data:image/svg+xml,%3Ccircle fill='%23338ced'/%3E";
  document.head.append(icon);
  fakeApi((path) => (path === "/api/open" ? { body: { host: "myhost", open_count: 2 } } : undefined));
  const page = open("/digest");
  await waitFor(() => expect(document.title).toBe("(2) monaitoring · myhost"));
  expect(icon.href).toContain("%23e11d48");
  // Signed out: the name of the computer goes too.
  page.unmount();
  expect(document.title).toBe("monaitoring");
  expect(icon.href).toContain("%23338ced");
  icon.remove();
});
