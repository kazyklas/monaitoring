// Makes the pictures of the website and the README from `monaitoring demo`, so that they can
// be made again after a change of the dashboard:
//
//   cd frontend && npm ci && npm run build && cd ..
//   nix shell nixpkgs#nodejs_22 nixpkgs#chromium nixpkgs#libwebp -c node scripts/screenshots.mjs
//
// Needs Node 22, uv, cwebp (libwebp) and a Chromium ($CHROMIUM, else `chromium` on the
// PATH). No npm packages: it speaks Chromium's own protocol over a WebSocket. The demo and
// the browser get the same fixed time, so the same code gives the same pictures.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const AT = "2026-03-12T09:30:00Z";
const MAX_EACH = 200 * 1024;
const MAX_TOTAL = 1024 * 1024;
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "website", "assets");
const work = mkdtempSync(join(tmpdir(), "screenshots-"));
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const children = [];

function start(command, args, options) {
  const child = spawn(command, args, { detached: true, ...options });
  child.on("error", (e) => console.error(`cannot start ${command}: ${e.message}`));
  children.push(child);
  return child;
}

function stopAll() {
  for (const child of children) {
    try {
      process.kill(-child.pid, "SIGINT"); // the whole group: `uv run` and what it started
    } catch {
      /* gone already */
    }
  }
}

async function freePort() {
  const server = createServer();
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address();
  await new Promise((ok) => server.close(ok));
  return port;
}

async function until(what, check, seconds = 60) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const found = await check().catch(() => null);
    if (found) return found;
    if (Date.now() > end) throw new Error(`waited ${seconds} s for ${what}`);
    await sleep(100);
  }
}

async function browser() {
  const chrome = start(process.env.CHROMIUM || "chromium", [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--hide-scrollbars",
    "--lang=en-US",
    "--remote-debugging-port=0",
    `--user-data-dir=${join(work, "profile")}`,
    "about:blank",
  ]);
  let text = "";
  chrome.stderr.on("data", (d) => (text += d));
  const address = await until("Chromium", async () => text.match(/listening on (ws:\S+)/)?.[1]);
  const ws = new WebSocket(address);
  await new Promise((ok, no) => {
    ws.addEventListener("open", ok);
    ws.addEventListener("error", no);
  });
  let id = 0;
  const waiting = new Map();
  ws.addEventListener("message", (m) => {
    const answer = JSON.parse(m.data);
    const call = waiting.get(answer.id);
    if (!call) return;
    waiting.delete(answer.id);
    if (answer.error) call.no(new Error(answer.error.message));
    else call.ok(answer.result);
  });
  const send = (method, params = {}, sessionId) =>
    new Promise((ok, no) => {
      waiting.set(++id, { ok, no });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  return { send, close: () => ws.close() };
}

async function picture(send, { url, name, theme, width, height, mobile, ready }) {
  const { browserContextId } = await send("Target.createBrowserContext");
  const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const page = (method, params) => send(method, params, sessionId);
  await page("Page.enable");
  await page("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile });
  await page("Emulation.setTimezoneOverride", { timezoneId: "UTC" });
  await page("Emulation.setEmulatedMedia", {
    features: [
      { name: "prefers-color-scheme", value: theme },
      { name: "prefers-reduced-motion", value: "reduce" },
    ],
  });
  // The browser's clock stands where the demo's does.
  await page("Page.addScriptToEvaluateOnNewDocument", {
    source: `{ const R = Date, now = R.parse("${AT}") + 5000;
      window.Date = class extends R {
        constructor(...a) { if (a.length) super(...a); else super(now); }
        static now() { return now; }
      }; }`,
  });
  await page("Page.navigate", { url });
  const evaluate = async (expression) =>
    (await page("Runtime.evaluate", { expression, returnByValue: true })).result.value;
  await until(`the page ${url}`, () =>
    evaluate(`(() => { const t = document.body.innerText;
      return t.includes(${JSON.stringify(ready)}) && !t.includes("Loading...") &&
        !t.includes("Reconnecting"); })()`),
  );
  await sleep(1500); // fonts, the charts and the last answers
  // The demo's own banner is not part of the product; the texts beside the pictures say
  // that the data is made up.
  await evaluate(`for (const e of document.querySelectorAll('[role="status"]'))
    if (e.textContent.startsWith("Demo:")) e.remove();`);
  await sleep(200);
  const { data } = await page("Page.captureScreenshot", { format: "png" });
  const png = join(work, `${name}-${theme}.png`);
  writeFileSync(png, Buffer.from(data, "base64"));
  const file = join(out, `${name}-${theme}.webp`);
  execFileSync("cwebp", ["-quiet", "-q", "82", "-m", "6", "-sharp_yuv", png, "-o", file]);
  await send("Target.disposeBrowserContext", { browserContextId });
  console.log(`${file}: ${2 * width}x${2 * height}, ${Math.round(statSync(file).size / 1024)} KB`);
  return statSync(file).size;
}

try {
  mkdirSync(out, { recursive: true });
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  start("uv", ["run", "monaitoring", "demo", "--port", String(port), "--at", AT], {
    cwd: root,
    stdio: "ignore",
  });
  const get = async (path) => (await fetch(base + path)).json();
  const incidents = await until("the demo", () => get("/api/incidents"));
  const broken = incidents.find((i) => i.affected.includes("paperless-db"));
  if ((await fetch(base + "/")).status !== 200) {
    throw new Error("the dashboard is not built: run `npm run build` in frontend/");
  }
  const { send, close } = await browser();
  const pages = [
    { name: "overview", path: "/", width: 1280, height: 860, ready: "Open incidents" },
    { name: "incident", path: `/incidents/${broken.id}`, width: 1280, height: 860,
      ready: "PostgreSQL" },
    { name: "phone", path: "/", width: 390, height: 844, mobile: true, ready: "open incidents" },
  ];
  let total = 0;
  for (const { path, mobile = false, ...shot } of pages) {
    for (const theme of ["light", "dark"]) {
      const size = await picture(send, { ...shot, url: base + path, theme, mobile });
      if (size > MAX_EACH) throw new Error(`${shot.name} is over 200 KB`);
      total += size;
    }
  }
  close();
  console.log(`together ${Math.round(total / 1024)} KB`);
  if (total > MAX_TOTAL) throw new Error("the pictures are over 1 MB together");
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
} finally {
  stopAll();
  await sleep(1000);
  rmSync(work, { recursive: true, force: true });
  process.exit();
}
