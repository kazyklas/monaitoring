// The Dashboard checks page: the form is turned into the body the API takes, numbers and
// addresses are checked before they are sent, a refusal is shown under its field, and
// without a login the page shows no address and no button that changes anything.
import { fireEvent, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { bodyOf, completeAddress, isMoreOpen, numberErrors, suggestName, yamlOf } from "@/pages/checks";
import { fakeApi, open } from "./support";

const form = {
  kind: "probe" as const,
  address: " https://example.org/ ",
  name: "site",
  more: false,
  severity: "",
  expect_status: "",
  expect_text: "",
  reject_text: "",
  group: "",
  link: "",
  failures_to_open: "3",
  timeout_s: "",
  tls: "",
};

const listing = (extra: Record<string, unknown> = {}) => ({
  editable: true,
  limit: 200,
  changes: [],
  checks: [
    { id: null, from: "file", kind: "probe", name: "nas", url: "https://nas.test/", used: true, why: "" },
    {
      id: 4,
      from: "dashboard",
      kind: "probe",
      name: "nas",
      entry: { name: "nas", url: "https://dash.test/" },
      used: false,
      why: "The config file has a check with this name, so this one is not used",
      by: "admin",
      changed: "2027-01-02T09:00:00+00:00",
    },
  ],
  ...extra,
});

test("the name comes from the address and empty fields are not sent", () => {
  expect(suggestName("https://Example.org:8443/x?y=1")).toBe("example.org");
  expect(suggestName("tcp://db.home:5432")).toBe("db.home");
  expect(bodyOf(form)).toEqual({ name: "site", url: "https://example.org/", failures_to_open: 3 });
});

test("an address without a scheme is completed the way the server does it", () => {
  expect(completeAddress("example.org")).toBe("https://example.org");
  expect(completeAddress("192.168.0.10:8080")).toBe("http://192.168.0.10:8080");
  expect(completeAddress("example.org:443")).toBe("https://example.org:443");
  expect(completeAddress("tcp://db.home:5432")).toBe("tcp://db.home:5432");
});

test("a number that is not a number is named under its field, not sent as a guess", () => {
  expect(numberErrors({ ...form, failures_to_open: "20x", timeout_s: "" })).toEqual({
    failures_to_open: "Write a number, without decimals.",
  });
  expect(numberErrors({ ...form, failures_to_open: "", timeout_s: "abc" })).toEqual({
    timeout_s: "Write a number, for example 5 or 2.5.",
  });
  expect(numberErrors({ ...form, failures_to_open: "", timeout_s: "2.5" })).toEqual({});
});

test("More opens for a check that has a value in any of its fields", () => {
  for (const key of ["severity", "expect_status", "expect_text", "reject_text", "group", "link", "failures_to_open", "timeout_s", "tls"]) {
    expect(isMoreOpen({ [key]: "x" })).toBe(true);
  }
  expect(isMoreOpen({ name: "site", url: "https://example.org/" })).toBe(false);
});

test("a check as YAML has the form of the config file", () => {
  expect(yamlOf({ name: "site", url: "https://example.org/" }, "probe")).toBe(
    'probes:\n  - name: "site"\n    url: "https://example.org/"\n',
  );
});

test("a check from the file is marked, and one that is not used says why", async () => {
  fakeApi((path) => (path.startsWith("/api/checks") ? { body: listing() } : undefined));
  open("/checks");
  expect(await screen.findByText(/The config file has a check with this name/)).toBeTruthy();
  expect(screen.getByText("From the config file.")).toBeTruthy();
  expect(screen.getByText("Not used")).toBeTruthy();
  // The checks made here come first, the file's below them.
  const own = screen.getByText("Checks you added here");
  const file = screen.getByText("Checks from the config file");
  expect(own.compareDocumentPosition(file) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("without a login no address is shown and no button changes a check", async () => {
  fakeApi((path) =>
    path.startsWith("/api/checks")
      ? { body: { editable: true, limited: true, limit: 200, changes: [], checks: [{ id: null, from: "dashboard", kind: "probe", name: "hook", used: true, why: "" }] } }
      : undefined,
  );
  open("/checks");
  expect(await screen.findByText(/Log in under Settings to see the addresses/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Change" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Show all as YAML" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Add a check" })).toBeNull();
});

test("a refusal from the API is shown under its field and opens More for it", async () => {
  fakeApi((path) => (path.startsWith("/api/checks") ? { body: listing() } : undefined));
  open("/checks");
  fireEvent.click(await screen.findByRole("button", { name: "Add a check" }));
  fireEvent.change(screen.getByLabelText(/Address, for example/), { target: { value: "example.org" } });
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "site" } });
  fireEvent.click(screen.getByRole("button", { name: "More" }));
  fireEvent.change(screen.getByLabelText("Timeout in seconds"), { target: { value: "5" } });
  vi.stubGlobal(
    "fetch",
    async () =>
      new Response(JSON.stringify({ detail: "Write a number up to 60.", field: "timeout_s" }), { status: 400 }),
  );
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Write a number up to 60.")).toBeTruthy();
  expect(screen.getByText("Write a number up to 60.").closest("label")?.textContent).toContain(
    "Timeout in seconds",
  );
});
