import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { DashboardAddress } from "@/components/dashboard-address";

afterEach(cleanup);

const none = { url: null, source: null, own: [] };
const at = (origin: string) => ({ origin, hostname: new URL(origin).hostname });
const offered = () => screen.queryByText(/for the links in messages\?/);

test("an address that other devices can use is offered for the config", () => {
  const { container } = render(<DashboardAddress links={none} channels={1} here={at("http://myhost.lan:9130")} />);
  expect(screen.getByText(/Messages have no link/)).toBeTruthy();
  expect(offered()).toBeTruthy();
  expect(container.textContent).toContain("server:\n  public_url: http://myhost.lan:9130");
});

test("a loopback address is never offered", () => {
  for (const origin of ["http://localhost:9130", "http://127.0.0.1:9130", "http://[::1]:9130"]) {
    render(<DashboardAddress links={none} channels={1} here={at(origin)} />);
    expect(offered()).toBeNull();
    expect(screen.getByText(/Set server.public_url/)).toBeTruthy();
    cleanup();
  }
});

test("nothing is offered once the config has the address", () => {
  const links = { url: "https://mon.test", source: "config" as const, own: [] };
  const { container } = render(<DashboardAddress links={links} channels={1} here={at("http://myhost.lan")} />);
  expect(container.textContent).toContain("https://mon.test, from the config");
  expect(offered()).toBeNull();
});

test("a guess from the proxy is named, and the address can still be set", () => {
  const links = { url: "https://mon.test", source: "caddy" as const, own: [] };
  const { container } = render(<DashboardAddress links={links} channels={1} here={at("https://mon.test")} />);
  expect(container.textContent).toContain("found in the settings of Caddy.");
  expect(offered()).toBeTruthy();
});

test("channels with a base_url of their own are not told they have no link", () => {
  const links = { url: null, source: null, own: ["ntfy"] };
  render(<DashboardAddress links={links} channels={1} here={at("http://myhost.lan")} />);
  expect(screen.getByText(/Each channel links to its own address/)).toBeTruthy();
  expect(offered()).toBeNull();
});
