// The real routes under the real browser router, with the API answered from a table.

import { cleanup, render } from "@testing-library/react";
import { createBrowserRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { afterEach, vi } from "vitest";
import { resetSession } from "@/lib/session";
import { routes } from "@/routes";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.clear();
  resetSession();
});

class SilentEventSource {
  addEventListener() {}
}

export type Answer = { status?: number; body: unknown };

/** Returns the list of requested paths. */
export function fakeApi(answer: (path: string) => Answer | undefined): string[] {
  const asked: string[] = [];
  vi.stubGlobal("EventSource", SilentEventSource);
  vi.stubGlobal("CSS", { escape: (s: string) => s }); // jsdom has none; the gauges use it
  vi.stubGlobal("fetch", async (path: string) => {
    asked.push(path);
    const a = answer(path) ?? { status: 404, body: { detail: "not found" } };
    return new Response(JSON.stringify(a.body), { status: a.status ?? 200 });
  });
  return asked;
}

export function open(address: string, table = routes) {
  window.history.replaceState(null, "", address);
  return render(<RouterProvider router={createBrowserRouter(table)} />);
}

export function serviceDetail(key: string, name: string) {
  return {
    service: { name, key, kind: "app", status: "down", links: [], buckets: [] },
    daily: [],
    probes: [],
    incidents: [],
    logs: null,
  };
}

export function incidentDetail(over: Record<string, unknown> = {}, affected = ["web"]) {
  const now = new Date().toISOString();
  return {
    incident: {
      id: 1,
      title: "it broke",
      severity: "major",
      state: "open",
      opened_at: now,
      down_since: now,
      affected,
      muted: false,
    },
    signals: [],
    notifications: [],
    diagnoses: [],
    evidence: { signals: "one line of evidence" },
    messages: [],
    investigating: false,
    evidence_at: null,
    collecting: false,
    answering: null,
    now,
    ai: { enabled: true, deeper: false, deeper_left: null, deeper_limit: null },
    ...over,
  };
}
