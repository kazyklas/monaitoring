export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "-";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

export function duration(fromIso: string, toIso?: string | null): string {
  const end = toIso ? new Date(toIso).getTime() : Date.now();
  const s = Math.max(0, Math.round((end - new Date(fromIso).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m % 60} min`;
  return `${Math.round(h / 24)} d`;
}

export function clock(iso: string | null | undefined): string {
  if (!iso) return "-";
  const d = new Date(iso);
  const today = new Date();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === today.toDateString()) return time;
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

/** Date and time with the time zone, for tooltips. */
export function full(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleString([], { timeZoneName: "short" }) : "-";
}

export function bytes(n: number | null | undefined): string {
  if (n == null) return "-";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function ms(n: number | null | undefined): string {
  if (n == null) return "-";
  return n >= 1000 ? `${(n / 1000).toFixed(1)} s` : `${Math.round(n)} ms`;
}

export function pct(n: number | null | undefined, digits = 0): string {
  return n == null ? "-" : `${n.toFixed(digits)}%`;
}

/** 21600 -> "6h", the way the config writes it. */
const written = (s: number) =>
  s % 86400 === 0 ? `${s / 86400}d` : s % 3600 === 0 ? `${s / 3600}h` : `${Math.round(s / 60)}m`;

/** A value of the config as text, for Settings: lists with commas, pairs as "name value". */
export function settingText(key: string, v: unknown): string {
  if (Array.isArray(v)) {
    // The times of reminders have no unit in their name.
    if (key.startsWith("remind_")) return v.map(written).join(", ") || "never";
    // Each planned pause is a whole phrase.
    return v.join(key === "pauses" ? "\n" : ", ") || "-";
  }
  if (v !== null && typeof v === "object") {
    return Object.entries(v).map(([name, value]) => `${name} ${value}`).join(", ") || "-";
  }
  return String(v);
}
