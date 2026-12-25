import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { GraphicsCard } from "@/components/graphics";
import type { Gpu } from "@/lib/types";
import "./support"; // removes what a test before has rendered

function gpu(name: string, more: Partial<Gpu> = {}): Gpu {
  return {
    name,
    temperature_c: null,
    memory_used_mb: null,
    memory_total_mb: null,
    utilization_percent: null,
    model: name,
    index: null,
    uuid: null,
    bus: null,
    maker: "nvidia",
    memory_temperature_c: null,
    temperature_limit_c: null,
    power_w: null,
    power_limit_w: null,
    fan_percent: null,
    fan_rpm: null,
    slowed_heat: null,
    slowed_power: null,
    ecc_errors: null,
    integrated: false,
    asleep: false,
    ...more,
  };
}

test("what is known is said, what is not is left out", () => {
  const full = gpu("Card A", {
    temperature_c: 71.4,
    utilization_percent: 98,
    memory_used_mb: 2048,
    memory_total_mb: 4096,
    power_w: 210.4,
    power_limit_w: 300,
    fan_percent: 38,
    slowed_heat: true,
  });
  const chip = gpu("Chip", { integrated: true, temperature_c: 94, memory_temperature_c: 60 });
  render(<GraphicsCard gpus={[full, gpu("Card B", { asleep: true }), gpu("Card C", { fan_rpm: 900 }), chip]} />);
  const [a, b, c, d] = screen.getAllByRole("listitem");
  expect(a!.textContent).toContain("71 °C, 98% busy, 210 of 300 W, fan 38%");
  expect(a!.textContent).toContain("slows itself down: too hot");
  expect(a!.textContent).toContain("2.0 GiB of 4.0 GiB");
  expect(b!.textContent).toBe("Card Basleep to save power");
  expect(c!.textContent).toBe("Card Cfan 900 rpm");
  expect(d!.textContent).toBe("Chipbuilt into the processor94 °C, memory 60 °C");
});

test("four cards, the rest on request", () => {
  render(<GraphicsCard gpus={Array.from({ length: 8 }, (_, i) => gpu(`Card ${i}`))} />);
  expect(screen.getAllByRole("listitem")).toHaveLength(4);
  fireEvent.click(screen.getByRole("button", { name: "Show all 8" }));
  expect(screen.getAllByRole("listitem")).toHaveLength(8);
});

test("no box without a card", () => {
  const { container } = render(<GraphicsCard gpus={[]} />);
  expect(container.textContent).toBe("");
});
