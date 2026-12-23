import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { expect, test } from "vitest";
import { FailingChannels } from "@/components/failing";

test("a channel that is not working is named, with its error and what waits", () => {
  const since = new Date().toISOString();
  const failing = [{ notifier: "ntfy:0", error: "HTTP 403", since, waiting: 1 }];
  render(
    <MemoryRouter>
      <FailingChannels failing={failing} />
    </MemoryRouter>,
  );
  expect(screen.getByRole("link", { name: "Settings" }).getAttribute("href")).toBe("/settings");
  expect(screen.getByText(/Check that the service is running/)).toBeTruthy();
  expect(screen.getByText("Alerts to ntfy:0 are not arriving")).toBeTruthy();
  expect(screen.getByText("HTTP 403")).toBeTruthy();
  expect(screen.getByText(/1 message waiting/)).toBeTruthy();
});

test("in Settings the sentence has no link to itself", () => {
  const failing = [{ notifier: "ntfy:0", error: "HTTP 403", since: new Date().toISOString(), waiting: 0 }];
  const { container } = render(<FailingChannels failing={failing} inSettings />);
  expect(container.textContent).toContain("then use Send test.");
  expect(container.querySelector("a")).toBeNull();
});

test("nothing is shown while all channels work", () => {
  const { container } = render(<FailingChannels failing={[]} />);
  expect(container.textContent).toBe("");
});
