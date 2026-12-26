import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { UpsCard } from "@/components/ups";
import "./support"; // removes what a test before has rendered

test("one line for each UPS, with the numbers that are known", () => {
  const known = { model: "", charge: 40.2, runtime_s: 754, load: 23 };
  render(
    <UpsCard
      ups={[
        { ...known, name: "rack", state: "on battery", on_battery: true, alert: true },
        { name: "nas", model: "", state: "no connection", on_battery: null, alert: true, charge: null, runtime_s: null, load: null },
      ]}
    />,
  );
  const [rack, nas] = screen.getAllByRole("listitem");
  expect(rack!.textContent).toBe("UPS rack · on battery · 40% charge · 12 min left · load 23%");
  expect(nas!.textContent).toBe("UPS nas · no connection");
});
