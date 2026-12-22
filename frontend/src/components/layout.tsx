import { Activity } from "lucide-react";
import { NavLink, Outlet } from "react-router";
import { useConnection } from "@/lib/live";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/incidents", label: "Incidents" },
  { to: "/digest", label: "Digest" },
  { to: "/settings", label: "Settings" },
];

export function Layout() {
  const live = useConnection();
  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b border-border bg-bg/90 backdrop-blur">
        <div className="mx-auto flex h-12 max-w-7xl items-center gap-4 px-4">
          <NavLink to="/" className="flex items-center gap-2 font-semibold">
            <Activity className="size-4 text-accent" aria-hidden />
            monaitoring
          </NavLink>
          <nav className="flex gap-1 overflow-x-auto">
            {NAV.map((n) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.end}
                className={({ isActive }) =>
                  cn(
                    "rounded-md px-2.5 py-1 text-sm whitespace-nowrap",
                    isActive ? "bg-surface-2 text-fg" : "text-fg-2 hover:text-fg",
                  )
                }
              >
                {n.label}
              </NavLink>
            ))}
          </nav>
          <span
            className="ml-auto flex items-center gap-1.5 text-xs text-fg-2"
            title={live ? "Live updates connected" : "Live updates disconnected; retrying"}
          >
            <span className={cn("size-1.5 rounded-full", live ? "bg-ok" : "bg-muted")} />
            <span className="hidden sm:inline">{live ? "live" : "reconnecting"}</span>
          </span>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-4">
        <Outlet />
      </main>
    </div>
  );
}
