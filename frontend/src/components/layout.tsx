import {
  Activity,
  Boxes,
  LayoutGrid,
  ListChecks,
  ScrollText,
  Settings,
  Siren,
  type LucideIcon,
} from "lucide-react";
import { useEffect } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { Part } from "@/components/errors";
import { ExposedBar } from "@/components/exposed";
import { LoginPage } from "@/components/login";
import { PauseButton } from "@/components/pause";
import { SettleBanner } from "@/components/settle";
import { useConnection, useLiveQuery } from "@/lib/live";
import { useSession } from "@/lib/session";
import type { OpenCount, SessionInfo } from "@/lib/types";
import { cn } from "@/lib/utils";

const NAV: { to: string; label: string; icon: LucideIcon; end?: boolean }[] = [
  { to: "/", label: "Overview", icon: LayoutGrid, end: true },
  { to: "/incidents", label: "Incidents", icon: Siren },
  { to: "/images", label: "Images", icon: Boxes },
  { to: "/checks", label: "Dashboard checks", icon: ListChecks },
  { to: "/digest", label: "Digest", icon: ScrollText },
  { to: "/settings", label: "Settings", icon: Settings },
];

function Logo() {
  return (
    <NavLink to="/" className="flex min-w-0 items-center gap-2.5">
      <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-accent to-accent-2 text-white shadow-glow">
        <Activity className="size-[18px]" aria-hidden />
      </span>
      <span className="min-w-0 leading-tight">
        <span className="block truncate text-[15px] font-semibold tracking-tight">monaitoring</span>
        <span className="block truncate text-[11px] text-fg-2">AI host monitoring</span>
      </span>
    </NavLink>
  );
}

function LivePill({ live }: { live: boolean }) {
  return (
    <span
      className={cn(
        "status-mark inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium",
        live ? "border-ok/30 bg-ok/10 text-ok" : "border-border bg-surface-2 text-fg-2",
      )}
      title={live ? "Live updates connected" : "Live updates disconnected; retrying"}
    >
      <span
        className={cn("size-1.5 rounded-full", live ? "pulse-dot bg-ok-fill text-ok" : "bg-muted")}
      />
      {live ? "Live" : "Reconnecting"}
    </span>
  );
}

/** How many incidents are open, in the title and the icon of the browser tab: it is seen
 * while the tab is in the background. Gone with the pages, so a login page names nothing. */
function useTabMark() {
  const { data } = useLiveQuery<OpenCount>("/api/open", ["incident"]);
  const count = data?.open_count ?? 0;
  const host = data?.host;
  useEffect(() => {
    const name = host ? `monaitoring · ${host}` : "monaitoring";
    document.title = count > 0 ? `(${count}) ${name}` : name;
    const icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    const plain = icon?.getAttribute("href");
    // The dot of index.html in red. The number in the title says it without colour.
    if (count > 0 && plain) icon!.setAttribute("href", plain.replace(/%23[0-9a-f]{6}/i, "%23e11d48"));
    return () => {
      document.title = "monaitoring";
      if (plain) icon!.setAttribute("href", plain);
    };
  }, [count, host]);
}

export function Layout() {
  const { needsLogin, notice, epoch, info } = useSession();
  // The address stays, so the login leads back to the page that was opened.
  if (needsLogin) return <LoginPage notice={notice} />;
  return <Shell key={epoch} session={info} />;
}

function Shell({ session }: { session: SessionInfo | null }) {
  const live = useConnection();
  const location = useLocation();
  useTabMark();
  return (
    <div className="min-h-dvh lg:flex">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 z-30 hidden h-dvh w-60 shrink-0 flex-col gap-6 p-4 lg:flex">
        <div className="glass flex h-full flex-col gap-6 rounded-3xl p-4">
          <Logo />
          <PauseButton panel="left-0 top-full" />
          <nav className="flex flex-col gap-1" aria-label="Main">
            {NAV.map((n) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.end}
                className={({ isActive }) =>
                  cn(
                    "group flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-accent-soft text-fg shadow-glow"
                      : "text-fg-2 hover:bg-surface-2 hover:text-fg",
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    <n.icon
                      className={cn("size-[18px]", isActive ? "text-accent" : "text-fg-2 group-hover:text-fg")}
                      aria-hidden
                    />
                    {n.label}
                  </>
                )}
              </NavLink>
            ))}
          </nav>
          <div className="mt-auto rounded-2xl border border-border bg-bg/40 p-3">
            <div className="text-[11px] tracking-wider text-fg-2 uppercase">Connection</div>
            <div className="mt-2">
              <LivePill live={live} />
            </div>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile / tablet top bar */}
        <header className="sticky top-0 z-30 px-3 pt-3 lg:hidden">
          <div className="glass relative flex h-14 items-center justify-between gap-3 rounded-2xl px-3">
            <Logo />
            <div className="flex shrink-0 items-center gap-2">
              <PauseButton className="static" panel="right-0 top-full" />
              <LivePill live={live} />
            </div>
          </div>
        </header>

        {/* wrap-anywhere: a path or error without spaces breaks, instead of pushing the page wider. */}
        <main className="mx-auto w-full max-w-[1400px] px-3 pt-4 pb-28 wrap-anywhere sm:px-5 lg:px-6 lg:py-6">
          <ExposedBar session={session} />
          <Part resetKey={location.key}>
            <SettleBanner />
          </Part>
          <Part resetKey={location.key}>
            <Outlet />
          </Part>
        </main>

        {/* Mobile bottom tab bar */}
        <nav
          aria-label="Main"
          className="fixed inset-x-3 bottom-3 z-30 lg:hidden"
          style={{ paddingBottom: "env(safe-area-inset-bottom)" }}
        >
          <div className="glass grid grid-cols-5 gap-1 rounded-2xl p-1.5">
            {NAV.map((n) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.end}
                className={({ isActive }) =>
                  cn(
                    "flex flex-col items-center gap-0.5 rounded-xl py-1.5 text-[11px] font-medium",
                    isActive ? "bg-accent-soft text-accent" : "text-fg-2",
                  )
                }
              >
                <n.icon className="size-5" aria-hidden />
                {n.label}
              </NavLink>
            ))}
          </div>
        </nav>
      </div>
    </div>
  );
}
