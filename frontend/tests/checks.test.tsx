// The Checks page: the form is turned into the body the API takes, and a check from the
// config file or one that is not used says so in words.
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { bodyOf, suggestName, yamlOf } from "@/pages/checks";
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

test("the name comes from the address and empty fields are not sent", () => {
  expect(suggestName("https://Example.org:8443/x?y=1")).toBe("example.org");
  expect(suggestName("tcp://db.home:5432")).toBe("db.home");
  expect(bodyOf(form)).toEqual({ name: "site", url: "https://example.org/", failures_to_open: 3 });
});

test("a check as YAML has the form of the config file", () => {
  expect(yamlOf({ name: "site", url: "https://example.org/" }, "probe")).toBe(
    'probes:\n  - name: "site"\n    url: "https://example.org/"\n',
  );
});

test("a check from the file is marked, and one that is not used says why", async () => {
  fakeApi((path) =>
    path.startsWith("/api/checks")
      ? {
          body: {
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
                why: "the config file has a check with this name, so this one is not used",
                by: "admin",
                changed: "2027-01-02T09:00:00+00:00",
              },
            ],
          },
        }
      : undefined,
  );
  open("/checks");
  expect(await screen.findByText(/the config file has a check with this name/)).toBeTruthy();
  expect(screen.getByText("From the config file.")).toBeTruthy();
  expect(screen.getByText("Not used")).toBeTruthy();
});
