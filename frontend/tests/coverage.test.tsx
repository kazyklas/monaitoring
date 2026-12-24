import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { expect, test } from "vitest";
import { WatchingCard, WatchingLine } from "@/components/coverage";
import type { Area } from "@/lib/types";
import { fakeApi } from "./support";

function area(id: string, title: string, state: Area["state"], over: Partial<Area> = {}): Area {
  return { id, title, state, detail: "", reason: "", fix: "", docs: "#dashboard", told: false, ...over };
}

const body = {
  areas: [
    area("websites", "Websites", "watching", { detail: "3 websites" }),
    area("gpu", "Graphics card", "missing", { reason: "No card was found." }),
    area("dns", "DNS", "unset", { reason: "No name is looked up.", fix: "Add names." }),
    area("log", "System log", "no_access", { reason: "monaitoring may not read it.", fix: "Add the group." }),
    area("messages", "Messages", "watching", { told: true, detail: "1 channel: phone" }),
  ],
  suggestions: [{ id: "websites", text: "Containers publish ports.", docs: "#cfg-probes" }],
  hidden: [],
};

function show(element: React.ReactElement) {
  return render(<MemoryRouter>{element}</MemoryRouter>);
}

test("the card lists what needs help first, each with its state in words and what to do", async () => {
  fakeApi(() => ({ body }));
  show(<WatchingCard />);
  const items = await screen.findAllByRole("listitem");
  expect(items.map((li) => li.querySelector("span")!.textContent)).toEqual([
    "System log",
    "DNS",
    "Websites",
    "Messages",
    "Graphics card",
  ]);
  expect(within(items[0]!).getByText("No access")).toBeTruthy();
  expect(items[0]!.textContent).toContain("Add the group.");
  expect(within(items[0]!).getByRole("link").getAttribute("href")).toMatch(/docs\/#dashboard$/);
  expect(within(items[2]!).getByText("Watching")).toBeTruthy();
  expect(within(items[2]!).queryByRole("link")).toBeNull();
  expect(within(items[3]!).getByText("Set up")).toBeTruthy();
});

test("a suggestion is hidden with its button", async () => {
  let hidden = false;
  const asked = fakeApi((path) => {
    if (path.endsWith("/hide")) {
      hidden = true;
      return { body: {} };
    }
    const s = body.suggestions;
    return { body: { ...body, suggestions: hidden ? [] : s, hidden: hidden ? s : [] } };
  });
  show(<WatchingCard />);
  fireEvent.click(await screen.findByRole("button", { name: "I do not need this" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Show again" })).toBeTruthy());
  expect(asked).toContain("/api/coverage/suggestions/websites/hide");
});

test("the line counts without what is off or not here, and says who needs help", async () => {
  fakeApi(() => ({ body }));
  const { container } = show(<WatchingLine />);
  await waitFor(() => expect(container.textContent).toBe("Watching 2 of 4 areas · 1 needs your help"));
  expect(screen.getByRole("link").getAttribute("href")).toBe("/settings#watching");
});
