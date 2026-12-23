// The address of a service page, and the name read back from it. Names come from apps,
// containers and probes, so any character can be in them.

import type { SignalRecord } from "./types";

/**
 * The name in the address of a service page. Read from the raw pathname and decoded once
 * here: React Router's "*" parameter turns a "%2F" that is part of a name into "/".
 */
export function serviceName(pathname: string): string {
  const raw = pathname.replace(/^\/+services(\/|$)/i, "");
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw; // typed by hand, for example /services/100%
  }
}

/**
 * The link for one affected name of an incident. A browser drops "." and ".." from an
 * address, even when encoded, so those two are linked by their key ("source:subject").
 */
export function servicePath(name: string, signals: SignalRecord[] = []): string | null {
  let target = name;
  if (name === "." || name === "..") {
    const signal = signals.find((s) => s.subject === name);
    if (!signal) return null;
    target = `${signal.source}:${signal.subject}`;
  }
  return `/services/${encodeURIComponent(target)}`;
}
