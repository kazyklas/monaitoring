import { CopyLine } from "@/components/copy";
import type { DashboardLinks } from "@/lib/types";

/** An address that only works on the computer itself. */
function onlyHere(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    /^127\.\d+\.\d+\.\d+$/.test(hostname) ||
    hostname === "[::1]" ||
    hostname === "0.0.0.0"
  );
}

/**
 * Which address the links in messages use. While none is set in the config, and the
 * dashboard is open under an address that other devices can use, it is offered here.
 * Nothing is stored.
 */
export function DashboardAddress({
  links,
  channels,
  here = window.location,
}: {
  links: DashboardLinks;
  channels: number;
  here?: Pick<Location, "origin" | "hostname">;
}) {
  const own = links.own.join(", ");
  const allOwn = channels > 0 && links.own.length === channels;
  const offer = links.source !== "config" && !allOwn && !onlyHere(here.hostname);
  return (
    <div className="mt-2 flex flex-col gap-2 border-t border-border pt-2 text-sm break-words text-fg-2">
      {links.url ? (
        <p>
          Links in messages use <code className="num break-all text-fg">{links.url}</code>,{" "}
          {links.source === "config"
            ? "from the config"
            : `found in the settings of ${links.source === "traefik" ? "Traefik" : "Caddy"}`}
          .
          {own && ` Own address (base_url): ${own}.`}
        </p>
      ) : allOwn ? (
        <p>Each channel links to its own address (base_url).</p>
      ) : (
        <p>
          Messages have no link{own && ` (except via ${own}, with a base_url)`}.
          {!offer && " Set server.public_url in the config to the address you open the dashboard with from your phone."}
        </p>
      )}
      {offer && (
        <>
          <p>
            Use <code className="num break-all text-fg">{here.origin}</code> for the links in messages? Add
            this to the config:
          </p>
          <CopyLine text={`server:\n  public_url: ${here.origin}`} />
          <p className="text-xs">
            If the config has a <code className="num">server:</code> section already, add only the second line to
            it. Then restart monaitoring.
          </p>
        </>
      )}
    </div>
  );
}
