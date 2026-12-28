import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { getToken, setToken } from "@/lib/api";
import { closeLive } from "@/lib/live";
import { incidentDetail, open } from "./support";

const TOKEN = "t".repeat(20);

/** A monaitoring with auth.read: login: a session is all that the fake cookie jar holds. */
function server(
  over: { read?: "open" | "login"; exposed?: boolean; keeps?: boolean; refuse?: number } = {},
) {
  const { read = "login", exposed = false, keeps = true, refuse = 0 } = over;
  const state = { session: false, sent: [] as { method: string; path: string; auth: string }[] };
  const sources: { onerror?: () => void; readyState: number }[] = [];
  vi.stubGlobal("CSS", { escape: (s: string) => s });
  vi.stubGlobal(
    "EventSource",
    class {
      onerror?: () => void;
      readyState = 0;
      constructor() {
        sources.push(this);
      }
      addEventListener() {}
      close() {}
    },
  );
  vi.stubGlobal("fetch", async (path: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const headers = init.headers as Record<string, string>;
    state.sent.push({ method, path, auth: headers.Authorization ?? "" });
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (path === "/api/session") {
      if (method === "GET")
        return json({
          read,
          signed_in: state.session,
          actor: state.session ? "admin-token" : null,
          exposed,
        });
      if (method === "DELETE") {
        state.session = false;
        return new Response(null, { status: 204 });
      }
      if (refuse === 429)
        return json({ detail: "too many wrong admin tokens; try again in 42 seconds" }, 429);
      if (JSON.parse(init.body as string).token !== TOKEN)
        return json({ detail: "wrong admin token" }, 401);
      state.session = keeps;
      return new Response(null, { status: 204 });
    }
    if (read === "login" && !state.session) return json({ detail: "login required" }, 401);
    if (path === "/api/incidents/1") return json(incidentDetail());
    return json({ detail: "not found" }, 404);
  });
  return { state, sources, close: closeLive };
}

async function typeToken(token: string) {
  fireEvent.change(await screen.findByLabelText("Admin token"), { target: { value: token } });
  fireEvent.click(screen.getByRole("button", { name: "Log in" }));
}

test("the login page, then back to the page that was opened", async () => {
  server();
  open("/incidents/1");
  await screen.findByRole("heading", { name: "Log in to monaitoring" });
  expect(document.body.textContent).toContain("sudo cat /var/lib/monaitoring/admin-token");
  await typeToken(TOKEN);
  await screen.findByText("it broke");
  expect(window.location.pathname).toBe("/incidents/1");
  expect(getToken()).toBe(TOKEN); // kept for the buttons
});

test("a wrong token is announced", async () => {
  server();
  open("/");
  await typeToken("nope");
  expect((await screen.findByRole("alert")).textContent).toContain("That is not the admin token");
  expect(getToken()).toBe("");
});

test("too many wrong tokens: say how long to wait", async () => {
  server({ refuse: 429 });
  open("/");
  await typeToken(TOKEN);
  expect((await screen.findByRole("alert")).textContent).toBe(
    "Too many wrong tokens. Try again in 42 seconds.",
  );
});

test("a browser that does not keep the cookie is told, and does not go round", async () => {
  const { state } = server({ keeps: false });
  setToken(TOKEN);
  open("/");
  expect((await screen.findByRole("alert")).textContent).toContain("did not keep the login");
  const logins = () => state.sent.filter((r) => r.method === "POST").length;
  expect(logins()).toBe(1);
});

test("a stored token logs in by itself, without a header on the way", async () => {
  const { state } = server();
  setToken(TOKEN);
  open("/incidents/1");
  await screen.findByText("it broke");
  expect(screen.queryByRole("heading", { name: "Log in to monaitoring" })).toBeNull();
  expect(state.sent.filter((r) => r.path === "/api/session").map((r) => r.auth)).not.toContain(
    `Bearer ${TOKEN}`,
  );
});

test("a session that ends while the page is open shows the login page", async () => {
  const { state, sources } = server();
  setToken(TOKEN);
  open("/incidents/1");
  await screen.findByText("it broke");
  state.session = false;
  setToken("");
  const stream = sources[sources.length - 1];
  stream.readyState = 2; // the browser gave up: a 401
  stream.onerror?.();
  await screen.findByRole("heading", { name: "Log in to monaitoring" });
});

const BAR = /Everybody in your network can read this dashboard/;

test("the bar is for who can change it", async () => {
  server({ read: "open", exposed: true });
  open("/");
  await waitFor(() => expect(screen.queryByText("Loading...")).toBeTruthy());
  expect(screen.queryByText(BAR)).toBeNull(); // no token in this browser
});

test("the bar, with a token in this browser", async () => {
  server({ read: "open", exposed: true });
  setToken(TOKEN);
  open("/");
  await screen.findByText(BAR);
  expect(screen.getByText("How to set it").getAttribute("href")).toMatch(/\/docs\/access\/#home-network$/);
});

test("no bar once the key is set", async () => {
  server({ read: "open", exposed: false });
  setToken(TOKEN);
  open("/incidents/1");
  await screen.findByText("it broke");
  expect(screen.queryByText(BAR)).toBeNull();
});

test("sign out forgets the session and the token", async () => {
  const { state } = server();
  const settings = {
    problems: [],
    detectors: {},
    notify_rules: {},
    retention: {},
    probes: [],
    notifiers: [],
    links: { url: null, source: null, own: [] },
    failing: [],
    apps: [],
    models: {},
    mutes: [],
    discovery_errors: {},
    digest: {},
    tools: [],
    settle: {},
  };
  const answer = globalThis.fetch;
  vi.stubGlobal("fetch", async (path: string, init: RequestInit = {}) =>
    path === "/api/settings" && state.session
      ? new Response(JSON.stringify(settings))
      : answer(path, init),
  );
  setToken(TOKEN);
  open("/settings");
  fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
  await screen.findByRole("heading", { name: "Log in to monaitoring" });
  expect(getToken()).toBe("");
  expect(state.session).toBe(false);
});
