import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { fakeApi, incidentDetail, open, serviceDetail } from "./support";

const overview = { status: 404, body: { detail: "not found" } };
// Every page asks whether the host is settling after a boot, whether it is logged in, and
// how many incidents are open (for the browser tab).
const notTheBanner = (path: string) => !["/api/settle", "/api/session", "/api/overview"].includes(path);

test("an unknown service says so and links back", async () => {
  fakeApi(() => ({ status: 404, body: { detail: "no such service" } }));
  open("/services/nope");
  await screen.findByRole("heading", { name: "Service not found" });
  const back = screen.getByRole("link", { name: "Back to the overview" });
  expect(back.getAttribute("href")).toBe("/");
});

test("no name at all is not found either, without asking", async () => {
  const asked = fakeApi(() => overview);
  open("/services");
  await screen.findByRole("heading", { name: "Service not found" });
  expect(asked.filter(notTheBanner)).toEqual([]);
});

test("another 404, such as from a proxy, is shown as the error it is", async () => {
  fakeApi(() => overview);
  open("/services/web");
  await screen.findByText("not found");
  expect(screen.queryByRole("heading", { name: "Service not found" })).toBeNull();
});

test("an unknown incident says so and links to the list", async () => {
  fakeApi(() => ({ status: 404, body: { detail: "no such incident" } }));
  open("/incidents/999");
  await screen.findByRole("heading", { name: "Incident not found" });
  const back = screen.getByRole("link", { name: "Back to all incidents" });
  expect(back.getAttribute("href")).toBe("/incidents");
});

test.each(["abc", "-1", "1.5", "0x10", "99999999999999999999"])(
  "/incidents/%s is not found, without asking",
  async (id) => {
    const asked = fakeApi(() => overview);
    open(`/incidents/${id}`);
    await screen.findByRole("heading", { name: "Incident not found" });
    expect(asked.filter(notTheBanner)).toEqual([]);
  },
);

test("the not-found of one page is not shown for the next", async () => {
  fakeApi((path) =>
    path.endsWith("/1")
      ? { body: incidentDetail() }
      : path.startsWith("/api/services/")
        ? { body: serviceDetail("app:finance:web", "web") }
        : { status: 404, body: { detail: "no such incident" } },
  );
  open("/incidents/2");
  await screen.findByRole("heading", { name: "Incident not found" });
  window.history.pushState(null, "", "/incidents/1");
  fireEvent.popState(window);
  await screen.findByText("Ask a follow-up");
});

test("an unknown page says so", async () => {
  fakeApi(() => overview);
  open("/nothing/here");
  await screen.findByRole("heading", { name: "Page not found" });
});
