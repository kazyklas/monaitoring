// Text colours must be readable: 4.5 to 1 (WCAG AA) on every ground, in every theme block.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

const css = readFileSync("src/index.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");

type Rgba = [number, number, number, number];

/** The declarations of the first rule with exactly this selector. */
function block(selector: string): Record<string, string> {
  const at = css.indexOf(`${selector} {`);
  const body = css.slice(css.indexOf("{", at) + 1, css.indexOf("}", at));
  return Object.fromEntries([...body.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map((m) => [m[1]!, m[2]!.trim()]));
}

function colour(vars: Record<string, string>, name: string): Rgba {
  const v = vars[name]!;
  const ref = v.match(/^var\((--[\w-]+)\)$/);
  if (ref) return colour(vars, ref[1]!);
  if (v.startsWith("#")) return [1, 3, 5].map((i) => parseInt(v.slice(i, i + 2), 16)).concat(1) as Rgba;
  const n = v.match(/[\d.]+/g)!.map(Number);
  return [n[0]!, n[1]!, n[2]!, n[3] ?? 1];
}

const over = (top: Rgba, ground: Rgba, a = top[3]) =>
  [0, 1, 2].map((i) => top[i]! * a + ground[i]! * (1 - a)).concat(1) as Rgba;

function luminance(c: Rgba): number {
  const [r, g, b] = c.slice(0, 3).map((x) => {
    const s = x / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrast(a: Rgba, b: Rgba): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const dark = block(":root");
test.each([
  ["dark", dark],
  ["light by the system", { ...dark, ...block(':root:not([data-theme="dark"])') }],
  ["light by choice", { ...dark, ...block(':root[data-theme="light"]') }],
])("text colours reach 4.5 to 1: %s", (_, vars) => {
  const bg = colour(vars, "--bg");
  const grounds = {
    page: bg,
    card: over(colour(vars, "--surface"), bg),
    "surface 2": over(colour(vars, "--surface-2"), bg),
  };
  const pale: string[] = [];
  for (const name of ["--text", "--text-2", "--accent", "--ok", "--warn", "--bad", "--muted"]) {
    const text = colour(vars, name);
    const on: Record<string, Rgba> = { ...grounds };
    // The boxes and badges with a tint of their own colour (bg-bad/10, bg-accent-soft).
    if (name === "--accent") on["its tint"] = over(colour(vars, "--accent-soft"), bg);
    if (["--ok", "--warn", "--bad"].includes(name)) on["its tint"] = over(text, bg, 0.1);
    for (const [ground, c] of Object.entries(on)) {
      const ratio = contrast(text, c);
      if (ratio < 4.5) pale.push(`${name} on ${ground}: ${ratio.toFixed(2)}`);
    }
  }
  for (const ground of ["--accent", "--accent-2"]) {
    const ratio = contrast(colour(vars, "--on-accent"), colour(vars, ground));
    if (ratio < 4.5) pale.push(`a button on ${ground}: ${ratio.toFixed(2)}`);
  }
  expect(pale).toEqual([]);
});
