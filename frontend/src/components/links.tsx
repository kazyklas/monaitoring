import { ExternalLink } from "lucide-react";
import type { MouseEvent } from "react";
import type { ServiceLink } from "@/lib/types";
import { cn } from "@/lib/utils";

// The API only sends http(s) links; checked again here because the value lands in an href.
export function safeHref(url: string): string | null {
  return /^https?:\/\//i.test(url) ? url : null;
}

// "https://jellyfin.example.com/" -> "jellyfin.example.com"
export function linkLabel(url: string): string {
  return url.replace(/^https?:\/\//i, "").replace(/\/$/, "");
}

const SOURCE: Record<ServiceLink["source"], string> = {
  caddy: "from Caddy",
  traefik: "from Traefik",
  config: "from the config",
};

export function linkSource(link: ServiceLink): string {
  return SOURCE[link.source] ?? link.source;
}

// Opens the service in a new tab. Sits on top of a clickable tile, so a click here must not
// also open the tile's detail page.
export function OpenLinkButton({ link, name, className }: { link: ServiceLink; name: string; className?: string }) {
  const href = safeHref(link.url);
  if (!href) return null;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={`Open ${linkLabel(link.url)} (${linkSource(link)})`}
      aria-label={`Open ${name} in a new tab`}
      onClick={(e: MouseEvent) => e.stopPropagation()}
      className={cn(
        "relative z-10 inline-flex size-6 shrink-0 items-center justify-center rounded-full text-fg-2 transition-colors hover:bg-surface-2 hover:text-accent focus-visible:outline-2 focus-visible:outline-accent",
        className,
      )}
    >
      <ExternalLink className="size-3.5" aria-hidden />
    </a>
  );
}
