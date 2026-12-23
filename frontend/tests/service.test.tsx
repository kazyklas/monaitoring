import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { serviceName, servicePath } from "@/lib/service-path";
import { fakeApi, incidentDetail, open, serviceDetail } from "./support";

const NAMES = [
  "disk 90% full",
  "a%2Fb",
  "100%",
  "/var/lib",
  "//",
  "a/b",
  "what?",
  "#1 queue",
  "a+b",
  "two  spaces",
  "Zürich Übersicht",
  "rocket \u{1F680}",
  "a/../b",
  "...",
];

test.each(NAMES)("the service page of %j asks for exactly that name", async (name) => {
  const key = `app:finance:${name}`;
  for (const target of [name, key]) {
    const asked = fakeApi(() => ({ body: serviceDetail(key, name) }));
    const view = open(servicePath(target)!);
    const heading = await screen.findByRole("heading", { level: 1 });
    expect(heading.textContent).toBe(name);
    expect(asked).toContain(`/api/services/${encodeURIComponent(target)}`);
    view.unmount();
  }
});

test.each([...NAMES, ".", ".."])("a click on %j in an incident opens its page", async (name) => {
  const key = `app:finance:${name}`;
  const signal = { source: "app:finance", subject: name, status: "failing", ts: "", message: "x" };
  const asked = fakeApi((path) =>
    path === "/api/incidents/1"
      ? { body: incidentDetail({ signals: [signal] }, [name]) }
      : { body: serviceDetail(key, name) },
  );
  open("/incidents/1");
  const heading = await screen.findByRole("heading", { level: 1 });
  fireEvent.click(heading.querySelector("a")!);
  await screen.findByRole("button", { name: /Mute 24 h/ });
  // "." and ".." cannot be part of an address, so those go by their key.
  const wanted = name === "." || name === ".." ? key : name;
  expect(asked).toContain(`/api/services/${encodeURIComponent(wanted)}`);
});

test("an address typed by hand with a broken escape is taken as it is", () => {
  expect(serviceName("/services/100%")).toBe("100%");
  expect(serviceName("/services/a/b")).toBe("a/b");
  expect(serviceName("/services")).toBe("");
});

test('a name "." without a known key gets no link', () => {
  expect(servicePath("..")).toBeNull();
});
