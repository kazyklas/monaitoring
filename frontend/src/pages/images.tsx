import {
  ArrowUpCircle,
  ArrowUpRight,
  ChevronsUp,
  CheckCircle2,
  CircleDashed,
  CircleHelp,
  HardDrive,
  Pin,
  RotateCw,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { CopyLine } from "@/components/copy";
import { Table } from "@/components/ui/table";
import { Tabs } from "@/components/ui/tabs";
import { ago, bytes, full } from "@/lib/format";
import { useLiveQuery } from "@/lib/live";
import type { DiskUse, ImageRow, ImageStatus, ImagesReport } from "@/lib/types";
import { cn } from "@/lib/utils";

// Never colour alone: every status has an icon and a word.
export const IMAGE_STATUS: Record<ImageStatus, { label: string; color: string; icon: LucideIcon }> = {
  update_available: { label: "Newer image", color: "border-warn/40 bg-warn/10 text-warn", icon: ArrowUpCircle },
  up_to_date: { label: "Up to date", color: "border-ok/30 bg-ok/10 text-ok", icon: CheckCircle2 },
  pinned: { label: "Pinned", color: "text-fg-2", icon: Pin },
  local: { label: "Local", color: "text-fg-2", icon: HardDrive },
  unchecked: { label: "Not checked", color: "text-fg-2", icon: CircleDashed },
  unknown: { label: "Unknown", color: "text-muted", icon: CircleHelp },
};

// The headings of the table. On a phone there is none, so two cells say theirs themselves.
const COLUMN = { used: "Used by", newer: "Newer version" };

/** In front of the cell on a phone: "Newer version: newest" would say both. */
function versionLabel(row: ImageRow): string {
  const nothingNewer = row.versioned && row.newer == null && row.newer_major == null && !row.versions_error;
  return nothingNewer ? "Version: " : `${COLUMN.newer}: `;
}

const PHONE_LABEL = "max-md:before:text-xs max-md:before:text-fg-2 max-md:before:content-[attr(data-label)]";

type Filter = "all" | "updates" | "versions" | "recreate" | "used";

const TITLES: Record<Filter, string> = {
  all: "All images",
  updates: "Tag moved to a newer image",
  versions: "Newer versions",
  recreate: "Recreate needed",
  used: "In use",
};

function NewerBadges({ row }: { row: ImageRow }) {
  return (
    <>
      {row.newer && (
        <Badge className="status-mark border-warn/40 bg-warn/10 whitespace-nowrap text-warn" title="Newest version in the same major">
          <ArrowUpRight className="size-3.5 shrink-0" aria-hidden />
          <span className="num">{row.newer}</span>
        </Badge>
      )}
      {row.newer_major && (
        <Badge className="status-mark border-accent/40 bg-accent-soft whitespace-nowrap text-accent" title="Newest version in a higher major: may need a migration">
          <ChevronsUp className="size-3.5 shrink-0" aria-hidden />
          major <span className="num">{row.newer_major}</span>
        </Badge>
      )}
    </>
  );
}

const NO_VERSION =
  "monaitoring finds no version in this tag. It only sees when the registry has another image for it.";
const NEWEST =
  "The tag list of the registry has no newer version of this kind. Rebuilds of the same version are not counted, and neither is a higher number whose image is much older than yours.";

function Word({ text, explained }: { text: string; explained: string }) {
  return (
    <span className="relative whitespace-nowrap text-fg-2" title={explained}>
      {text}
      <span className="sr-only">. {explained}</span>
    </span>
  );
}

function NewerCell({ row, majors }: { row: ImageRow; majors: boolean }) {
  const found = row.newer != null || row.newer_major != null;
  const problem = row.versions_error && (
    <div className="max-w-[220px] text-[11px] break-words text-fg-2">Version list: {row.versions_error}</div>
  );
  if (found || problem) {
    return (
      <div className="flex flex-col items-start gap-1 max-md:inline-flex max-md:align-top">
        <NewerBadges row={row} />
        {problem}
      </div>
    );
  }
  if (row.versioned === false) return <Word text="cannot tell" explained={NO_VERSION} />;
  // With majors hidden there may be a newer major: only say what is known.
  if (row.versioned) return <Word text={majors ? "newest" : "newest in its major"} explained={NEWEST} />;
  return <span className="text-fg-2">-</span>;
}

function StatusBadge({ row }: { row: ImageRow }) {
  const s = IMAGE_STATUS[row.status];
  return (
    <Badge className={cn("status-mark", s.color)} title={row.detail ?? undefined}>
      <s.icon className="size-3.5 shrink-0" aria-hidden />
      {s.label}
    </Badge>
  );
}

// Volumes hold data, so no command here removes more than the one volume somebody names.
function MoreDisk({ d }: { d: DiskUse }) {
  const root = d.own_user ? "" : "sudo ";
  const logPath = d.engine === "Docker" ? "{{.LogPath}}" : "{{.HostConfig.LogConfig.Path}}";
  return (
    <>
      {d.adding && (
        <p className="text-fg-2">Still adding up the volumes and what containers wrote...</p>
      )}
      {d.too_slow && (
        <>
          <p>Adding up the volumes took too long. See them yourself with:</p>
          <CopyLine text={`${d.command} system df -v`} />
        </>
      )}
      {d.volumes_bytes != null && (
        <>
          <p>
            {d.volumes_count === 1
              ? "1 volume that no container uses takes "
              : `${d.volumes_count} volumes that no container uses take `}
            {bytes(d.volumes_bytes)}. A volume holds data.
          </p>
          <ul className="list-disc pl-5">
            {d.volumes.map((v) => (
              <li key={v.name} className="break-words">
                {v.name}: {bytes(v.size_bytes)}
                {v.project && ` (Compose project ${v.project})`}
              </li>
            ))}
          </ul>
          <CopyLine text={`${d.command} volume ls -f dangling=true`} />
          <CopyLine text={`${d.command} volume rm NAME`} />
          <p className="text-xs text-fg-2">
            Look first, and remove one volume by its name. What is in it is gone for good.
          </p>
        </>
      )}
      {d.written.length > 0 && (
        <>
          <p>
            Written inside containers. It is lost at the next update of the container, so such a
            folder needs a volume.
          </p>
          <ul className="list-disc pl-5">
            {d.written.map((w) => (
              <li key={w.name} className="break-words">
                {w.name}: {bytes(w.size_bytes)}
                {!w.running && " (stopped)"}
              </li>
            ))}
          </ul>
          <CopyLine text={`${d.command} diff NAME`} />
        </>
      )}
      {d.logs.length > 0 && (
        <>
          <p className="break-words">
            Logs without a size limit: {d.logs.join(", ")}
            {d.logs_more > 0 && ` and ${d.logs_more} more`}.
          </p>
          {d.engine === "Docker" ? (
            <>
              <p className="text-xs text-fg-2">
                Set a limit in /etc/docker/daemon.json, or with logging: in Compose:
              </p>
              <CopyLine
                text={'{"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}'}
              />
            </>
          ) : (
            <>
              <p className="text-xs text-fg-2">
                Set a limit in containers.conf, below [containers]:
              </p>
              <CopyLine text="log_size_max = 10485760" />
            </>
          )}
          <p className="text-xs text-fg-2">
            A limit only counts for containers that are made anew. The size of one log:
          </p>
          <CopyLine
            text={`${d.command} inspect -f '${logPath}' NAME | xargs ${root}ls -lh`}
          />
        </>
      )}
    </>
  );
}

// What can be freed. monaitoring deletes nothing: it says the command.
function DiskCard({ disk }: { disk: DiskUse[] }) {
  if (disk.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Disk space</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {disk.map((d, i) => (
          <div key={i} className="flex min-w-0 flex-col gap-2">
            <p className="break-words">
              <span className="font-medium">
                {d.engine}
                {d.own_user && " of a normal user"}:
              </span>{" "}
              {d.counting && "counting..."}
              {d.refused &&
                "the socket proxy does not allow counting. With docker-socket-proxy, set SYSTEM=1."}
              {d.unused_bytes != null &&
                `${bytes(d.images_bytes)} of images, ${bytes(d.unused_bytes)} of them are used by no container. `}
              {d.build_cache_bytes != null && `Build cache: ${bytes(d.build_cache_bytes)}.`}
            </p>
            {d.prune_images && (
              <>
                <CopyLine text={d.prune_images} />
                <p className="text-xs text-fg-2">
                  It removes every image that no container uses. They are downloaded again when you
                  need them, but one that you built yourself has to be built again.
                </p>
              </>
            )}
            {d.prune_cache && <CopyLine text={d.prune_cache} />}
            <MoreDisk d={d} />
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function ImagesPage() {
  const { data, error } = useLiveQuery<ImagesReport>("/api/images?disk=true", ["images"]);
  const [filter, setFilter] = useState<Filter>("all");
  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;

  if (!data.enabled) {
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold tracking-tight">Images</h1>
        <Card>
          <CardContent className="pt-5 text-sm text-fg-2">
            The Images page is off. Set <code className="num">images.enabled: true</code> to list the
            Podman or Docker images on this host, and <code className="num">images.registry_check: true</code>{" "}
            to ask their registries whether a tag has a newer image.
          </CardContent>
        </Card>
      </div>
    );
  }

  const rows = data.images.filter((r) => {
    if (filter === "updates") return r.status === "update_available";
    if (filter === "versions") return r.newer != null || r.newer_major != null;
    if (filter === "recreate") return r.recreate.length > 0;
    if (filter === "used") return r.containers.length > 0;
    return true;
  });
  const used = data.images.filter((r) => r.containers.length > 0).length;
  const recreateRows = data.images.filter((r) => r.recreate.length > 0).length;
  const versionRows = data.images.filter((r) => r.newer != null || r.newer_major != null).length;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Images</h1>
          <p className="text-xs text-fg-2">
            {data.refreshed_at ? <>Listed {ago(data.refreshed_at)}</> : "Listing..."}
            {" · "}
            {data.registry_check ? "registry check on" : "registry check off (images.registry_check)"}
          </p>
        </div>
        <Tabs<Filter>
          value={filter}
          onChange={setFilter}
          items={[
            { value: "all", label: "All", count: data.images.length },
            { value: "updates", label: "Newer image", count: data.counts.update_available },
            { value: "versions", label: "Newer versions", count: versionRows },
            { value: "recreate", label: "Recreate", count: recreateRows },
            { value: "used", label: "In use", count: used },
          ]}
        />
      </div>

      {data.error && (
        <p className="rounded-xl border border-bad/40 bg-bad/10 px-4 py-3 text-sm text-bad">{data.error}</p>
      )}

      {data.recreate_count > 0 && (
        <p className="status-mark flex items-center gap-2 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-sm text-warn">
          <RotateCw className="size-4 shrink-0" aria-hidden />
          <span>
            <span className="num">{data.recreate_count}</span> container
            {data.recreate_count === 1 ? " runs" : "s run"} an older image than its tag now points to:
            the image was pulled, the container never recreated.
          </span>
        </p>
      )}

      <DiskCard disk={data.disk ?? []} />

      <Card>
        <CardHeader>
          <CardTitle>
            {TITLES[filter]}
          </CardTitle>
          <span className="num text-xs text-fg-2">{rows.length}</span>
        </CardHeader>
        <CardContent>
          {rows.length === 0 ? (
            <p className="text-sm text-fg-2">
              {data.images.length === 0 ? "No images found." : "Nothing here."}
            </p>
          ) : (
            <div className="-mx-5">
              {/* On a phone each row is a block: name, status, newer version, used by. */}
              <Table className="text-sm max-md:block md:min-w-[860px]">
                <thead className="max-md:hidden">
                  <tr className="border-b border-border text-left text-xs text-fg-2">
                    <th className="px-5 py-2 font-medium">Image</th>
                    <th className="px-3 py-2 font-medium">{COLUMN.used}</th>
                    <th className="px-3 py-2 font-medium">Created</th>
                    <th className="px-3 py-2 text-right font-medium">Size</th>
                    <th className="px-3 py-2 font-medium">{COLUMN.newer}</th>
                    <th className="px-5 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="max-md:block">
                  {rows.map((r) => (
                    <tr key={`${r.engine}-${r.reference}-${r.image_id}`} className="border-b border-border/60 last:border-0 align-top max-md:flex max-md:flex-col max-md:py-2">
                      <td className="px-5 py-2.5 max-md:-order-1 max-md:py-1">
                        <div className="num font-medium break-all">{r.reference}</div>
                        <div className="num text-[11px] text-fg-2">
                          {r.engine ? `${r.engine} · ${r.image_id}` : r.image_id}
                        </div>
                      </td>
                      <td
                        className={cn("px-3 py-2.5 max-md:order-last max-md:px-5 max-md:py-1", PHONE_LABEL)}
                        data-label={`${COLUMN.used}: `}
                      >
                        {r.containers.length === 0 ? (
                          <span className="text-fg-2">unused</span>
                        ) : (
                          <div className="flex flex-wrap gap-1 max-md:inline-flex">
                            {r.containers.map((c) => (
                              <Badge
                                key={c}
                                className={cn(r.recreate.includes(c) && "border-warn/40 text-warn")}
                                title={r.recreate.includes(c) ? "runs an older image: recreate it" : undefined}
                              >
                                {r.recreate.includes(c) && <RotateCw className="size-3" aria-hidden />}
                                {c}
                                {r.recreate.includes(c) && <span className="sr-only"> (recreate needed)</span>}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="num px-3 py-2.5 whitespace-nowrap text-fg-2 max-md:hidden" title={full(r.created)}>
                        {r.created ? ago(r.created) : "-"}
                      </td>
                      <td className="num px-3 py-2.5 text-right whitespace-nowrap text-fg-2 max-md:hidden">{bytes(r.size_bytes)}</td>
                      <td
                        className={cn("px-3 py-2.5 max-md:order-2 max-md:px-5 max-md:py-1", PHONE_LABEL)}
                        data-label={versionLabel(r)}
                      >
                        <NewerCell row={r} majors={data.majors} />
                      </td>
                      <td className="px-5 py-2.5 max-md:order-1 max-md:py-1">
                        <StatusBadge row={r} />
                        {r.detail && r.status !== "update_available" && <div className="mt-1 max-w-[260px] text-[11px] text-fg-2">{r.detail}</div>}
                        {r.checked_at && (
                          <div className="num mt-0.5 text-[11px] text-fg-2" title={full(r.checked_at)}>
                            checked {ago(r.checked_at)}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
