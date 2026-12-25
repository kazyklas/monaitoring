import { expect, test } from "vitest";
import { settingText } from "@/lib/format";

test("the values of the config are written for people", () => {
  expect(settingText("remind_critical", [3600, 21600, 86400, 5400])).toBe("1h, 6h, 1d, 90m");
  expect(settingText("remind_major", [])).toBe("never");
  expect(settingText("limits", { "k10temp/Tctl": 90 })).toBe("k10temp/Tctl 90");
  expect([settingText("limits", {}), settingText("ignore", []), settingText("url", null)]).toEqual(["-", "-", "null"]);
});
