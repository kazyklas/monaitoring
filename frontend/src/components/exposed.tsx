import { TriangleAlert } from "lucide-react";
import { getToken } from "@/lib/api";
import type { SessionInfo } from "@/lib/types";

const DOCS = "https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/access/#home-network";

/** The network can read the dashboard and nobody decided that. Said to who can change it. */
export function ExposedBar({ session }: { session: SessionInfo | null }) {
  if (!session?.exposed || !(session.signed_in || getToken())) return null;
  return (
    <div className="mb-4 flex items-start gap-3 rounded-2xl border border-warn/40 bg-warn/10 p-4 text-sm">
      <TriangleAlert className="mt-0.5 size-5 shrink-0 text-warn" aria-hidden />
      <p className="min-w-0 break-words">
        <strong>Warning:</strong> Everybody in your network can read this dashboard. Set{" "}
        <code className="num">auth.read: login</code> or <code className="num">auth.read: open</code>.{" "}
        <a href={DOCS} className="font-medium text-accent underline">
          How to set it
        </a>
      </p>
    </div>
  );
}
