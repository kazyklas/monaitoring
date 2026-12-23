import { afterEach, expect, test, vi } from "vitest";
import { api, setToken } from "@/lib/api";

afterEach(() => {
  setToken("");
  vi.unstubAllGlobals();
});

async function refusal(body: string, type: string) {
  vi.stubGlobal("fetch", async () =>
    new Response(body, { status: 401, statusText: "Unauthorized", headers: { "Content-Type": type } }),
  );
  return api.post("/api/incidents/1/ack").then(
    () => "",
    (e: Error) => e.message,
  );
}

const json = (detail: string) => refusal(JSON.stringify({ detail }), "application/json");

test("a refusal shows what monaitoring says about the proxy", async () => {
  expect(await json("the proxy sent no user name in Remote-User")).toBe(
    "the proxy sent no user name in Remote-User",
  );
  expect(await json("admin token required")).toContain("Needs the admin token");
  expect(await refusal("<html>401</html>", "text/html")).toContain("Needs the admin token");
});

test("a saved token and a proxy that asks for a password: say to remove the token", async () => {
  setToken("t".repeat(20));
  expect(await refusal("", "text/plain")).toContain("remove the admin token under Settings");
  expect(await json("admin token required")).toContain("Needs the admin token");
});
