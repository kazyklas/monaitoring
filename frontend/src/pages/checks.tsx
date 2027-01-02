import { Lock } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ApiError, api } from "@/lib/api";
import { useLiveQuery } from "@/lib/live";
import type { CheckEntry, CheckList, CheckTest } from "@/lib/types";

const input =
  "h-9 w-full min-w-0 rounded-full border border-border bg-bg/50 px-4 text-sm outline-none focus:border-accent focus:shadow-glow";
const SEVERITIES = ["info", "minor", "major", "critical"];

/** The form of one check. Every field is text until it is sent. */
interface Form {
  kind: "probe" | "dns";
  address: string;
  name: string;
  more: boolean;
  severity: string;
  expect_status: string;
  expect_text: string;
  reject_text: string;
  group: string;
  link: string;
  failures_to_open: string;
  timeout_s: string;
  tls: string;
}

/** The fields behind "More", in the order of the form. */
const MORE_FIELDS = [
  "severity",
  "expect_status",
  "expect_text",
  "reject_text",
  "group",
  "link",
  "failures_to_open",
  "timeout_s",
  "tls",
] as const;

/** Errors by field. `general` is for the whole check. */
type Errors = Partial<Record<keyof Form | "url" | "general", string>>;

const EMPTY: Form = {
  kind: "probe",
  address: "",
  name: "",
  more: false,
  severity: "",
  expect_status: "",
  expect_text: "",
  reject_text: "",
  group: "",
  link: "",
  failures_to_open: "",
  timeout_s: "",
  tls: "",
};

/** A name from the address: the host, without scheme, port or path. */
export function suggestName(address: string): string {
  const rest = address.trim().replace(/^[a-z]+:\/\//i, "").replace(/^ping:/i, "");
  return rest.split(/[/:?#]/)[0].toLowerCase();
}

/**
 * The address as it is checked. Without a scheme: https:// for a name, http:// for host:port,
 * https:// for port 443. The same rule as the server (dashboard_checks.complete_address).
 */
export function completeAddress(text: string): string {
  const address = text.trim();
  if (address.includes("://") || /^(tcp|ping):/i.test(address)) return address;
  const match = /:(\d+)$/.exec(address);
  if (match && match[1] !== "443") return `http://${address}`;
  return `https://${address}`;
}

/** The numbers of the form that are not numbers: the words that say what to write. */
export function numberErrors(form: Form): Errors {
  const errors: Errors = {};
  for (const key of ["expect_status", "failures_to_open"] as const) {
    const value = form[key].trim();
    if (value && !/^\d+$/.test(value)) errors[key] = "Write a number, without decimals.";
  }
  const timeout = form.timeout_s.trim();
  if (timeout && !/^\d+(\.\d+)?$/.test(timeout)) errors.timeout_s = "Write a number, for example 5 or 2.5.";
  return errors;
}

/** The body the API takes. Empty fields are left out, so that the defaults apply. */
export function bodyOf(form: Form): Record<string, unknown> {
  if (form.kind === "dns") return { kind: "dns", name: form.name.trim() };
  const body: Record<string, unknown> = {
    name: form.name.trim(),
    url: completeAddress(form.address),
  };
  const text: (keyof Form)[] = ["severity", "expect_text", "reject_text", "group", "link", "tls"];
  for (const key of text) if (String(form[key]).trim()) body[key] = String(form[key]).trim();
  for (const key of ["expect_status", "failures_to_open"] as const)
    if (form[key].trim()) body[key] = Number.parseInt(form[key], 10);
  if (form.timeout_s.trim()) body.timeout_s = Number.parseFloat(form.timeout_s);
  return body;
}

/** Whether a saved check has a value behind "More", so that the section opens by itself. */
export function isMoreOpen(entry: Record<string, unknown>): boolean {
  return MORE_FIELDS.some((key) => entry[key] !== undefined && entry[key] !== null && entry[key] !== "");
}

/** One check as YAML for the config file. The values are text or numbers, quoted as JSON. */
export function yamlOf(entry: Record<string, unknown>, kind: "probe" | "dns"): string {
  if (kind === "dns") return `detectors:\n  dns:\n    names:\n      - ${JSON.stringify(entry.name)}\n`;
  const lines = Object.entries(entry).map(
    ([key, value], i) => `${i === 0 ? "  - " : "    "}${key}: ${JSON.stringify(value)}`,
  );
  return `probes:\n${lines.join("\n")}\n`;
}

export function ChecksPage() {
  const { data, error } = useLiveQuery<CheckList>("/api/checks", ["services"]);
  const [editing, setEditing] = useState<number | "new" | null>(null);
  const [form, setForm] = useState<Form>(EMPTY);
  const [nameTouched, setNameTouched] = useState(false);
  const [errors, setErrors] = useState<Errors>({});
  const [test, setTest] = useState<CheckTest | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [yaml, setYaml] = useState<{ title: string; text: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (error && !data) return <p className="text-bad">{error}</p>;
  if (!data) return <p className="text-fg-2">Loading...</p>;
  const editable = data.editable;
  const limited = data.limited === true;

  function set<K extends keyof Form>(key: K, value: Form[K]) {
    setForm((f) => ({ ...f, [key]: value }));
    setTest(null);
  }

  function open(check: CheckEntry | null) {
    setErrors({});
    setTest(null);
    setNotice(null);
    if (!check) {
      setNameTouched(false);
      setForm(EMPTY);
      setEditing("new");
      return;
    }
    setNameTouched(true);
    const e = check.entry ?? {};
    const text = (key: string) => (e[key] === undefined || e[key] === null ? "" : String(e[key]));
    setForm({
      ...EMPTY,
      kind: check.kind,
      address: text("url"),
      name: text("name") || check.name,
      severity: text("severity"),
      expect_status: text("expect_status"),
      expect_text: text("expect_text"),
      reject_text: text("reject_text"),
      group: text("group"),
      link: text("link"),
      failures_to_open: text("failures_to_open"),
      timeout_s: text("timeout_s"),
      tls: text("tls"),
      more: isMoreOpen(e),
    });
    setEditing(check.id);
  }

  /** Shows a refusal under its field. A field behind "More" opens that part of the form. */
  function refuse(err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    const field = err instanceof ApiError ? err.field : undefined;
    if (field === "url" || field === "name" || (MORE_FIELDS as readonly string[]).includes(field ?? "")) {
      setErrors({ [field as string]: message });
      if (field !== "url" && field !== "name") setForm((f) => ({ ...f, more: true }));
    } else {
      setErrors({ general: message });
    }
  }

  /** The form with the address completed and the numbers checked; null when a number is wrong. */
  function readyForm(): Form | null {
    const bad = numberErrors(form);
    if (Object.keys(bad).length > 0) {
      setErrors(bad);
      if (Object.keys(bad).some((k) => (MORE_FIELDS as readonly string[]).includes(k)))
        setForm((f) => ({ ...f, more: true }));
      return null;
    }
    const done = { ...form, address: completeAddress(form.address) };
    setForm(done);
    return done;
  }

  async function runTest() {
    setErrors({});
    const ready = readyForm();
    if (!ready) return;
    setTesting(true);
    try {
      setTest(await api.post<CheckTest>("/api/checks/test", bodyOf(ready)));
    } catch (err) {
      refuse(err);
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    setErrors({});
    const ready = readyForm();
    if (!ready) return;
    setSaving(true);
    try {
      const body = bodyOf(ready);
      if (editing === "new") await api.post("/api/checks", body);
      else await api.put(`/api/checks/${editing}`, body);
      setEditing(null);
      setForm(EMPTY);
    } catch (err) {
      refuse(err);
    } finally {
      setSaving(false);
    }
  }

  async function remove(check: CheckEntry) {
    if (!window.confirm(`Remove ${check.name}? Its open problem closes without "Recovered".`)) return;
    setNotice(null);
    try {
      await api.del(`/api/checks/${check.id}`);
    } catch (err) {
      setNotice((err as Error).message);
    }
  }

  async function undo() {
    setNotice(null);
    try {
      await api.post("/api/checks/undo");
      setNotice("The last change is taken back.");
    } catch (err) {
      setNotice((err as Error).message);
    }
  }

  async function showAll() {
    // The API answers text, not JSON, so it is read here.
    const resp = await fetch("/api/checks/yaml", { credentials: "same-origin" });
    setYaml({ title: "All checks in use", text: resp.ok ? await resp.text() : "" });
  }

  const last = data.changes.find((c) => !c.undone);
  // The checks made here come first; the ones from the config file below them.
  const own = data.checks.filter((c) => c.from === "dashboard");
  const fromFile = data.checks.filter((c) => c.from === "file");
  const fieldError = (key: keyof Errors) =>
    errors[key] ? <span className="text-xs text-bad">{errors[key]}</span> : null;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard checks</h1>
        {!limited && (
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => void showAll()}>Show all as YAML</Button>
            {editable && editing === null && <Button onClick={() => open(null)}>Add a check</Button>}
          </div>
        )}
      </div>
      {limited && (
        <p className="text-sm text-fg-2">
          Log in under Settings to see the addresses. Without a login, only the names and whether
          they are used are shown.
        </p>
      )}
      {!editable && (
        <p className="text-sm text-fg-2">
          Editing here is off (<code className="num">server.edit_in_dashboard</code>). The checks
          below are only shown.
        </p>
      )}
      {notice && <p className="text-sm text-fg-2" role="status">{notice}</p>}

      {editable && !limited && editing !== null && (
        <Card>
          <CardHeader>
            <CardTitle>{editing === "new" ? "Add a check" : "Change a check"}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <label className="flex flex-col gap-1 text-sm">
              What to check
              <select className={input} value={form.kind} onChange={(e) => set("kind", e.target.value as Form["kind"])}>
                <option value="probe">A website, port or ping</option>
                <option value="dns">A DNS name</option>
              </select>
            </label>
            {form.kind === "probe" && (
              <label className="flex flex-col gap-1 text-sm">
                Address, for example https://example.org or tcp://db.home:5432
                <input
                  className={input}
                  value={form.address}
                  onChange={(e) => {
                    const address = e.target.value;
                    setForm((f) => ({ ...f, address, name: nameTouched ? f.name : suggestName(address) }));
                    setTest(null);
                  }}
                  onBlur={() => setForm((f) => ({ ...f, address: completeAddress(f.address) }))}
                />
                <span className="text-xs text-fg-2">
                  Without a scheme: https:// is added, or http:// after a port (not 443).
                </span>
                {fieldError("url")}
              </label>
            )}
            <label className="flex flex-col gap-1 text-sm">
              Name
              <input
                className={input}
                value={form.name}
                onChange={(e) => {
                  setNameTouched(true);
                  set("name", e.target.value);
                }}
              />
              {fieldError("name")}
            </label>
            {form.kind === "probe" && (
              <button
                type="button"
                className="self-start text-sm text-accent underline"
                aria-expanded={form.more}
                onClick={() => set("more", !form.more)}
              >
                {form.more ? "Less" : "More"}
              </button>
            )}
            {form.kind === "probe" && form.more && (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="flex flex-col gap-1 text-sm">
                  Severity
                  <select className={input} value={form.severity} onChange={(e) => set("severity", e.target.value)}>
                    <option value="">Default (major)</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </select>
                  {fieldError("severity")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Expected status
                  <input className={input} inputMode="numeric" value={form.expect_status} onChange={(e) => set("expect_status", e.target.value)} />
                  {fieldError("expect_status")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Text the page must have
                  <input className={input} value={form.expect_text} onChange={(e) => set("expect_text", e.target.value)} />
                  {fieldError("expect_text")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Text the page must not have
                  <input className={input} value={form.reject_text} onChange={(e) => set("reject_text", e.target.value)} />
                  {fieldError("reject_text")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Group
                  <input className={input} value={form.group} onChange={(e) => set("group", e.target.value)} />
                  {fieldError("group")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Link for people
                  <input className={input} value={form.link} onChange={(e) => set("link", e.target.value)} />
                  {fieldError("link")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Failed checks in a row before it alerts
                  <input className={input} inputMode="numeric" value={form.failures_to_open} onChange={(e) => set("failures_to_open", e.target.value)} />
                  {fieldError("failures_to_open")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Timeout in seconds
                  <input className={input} inputMode="decimal" value={form.timeout_s} onChange={(e) => set("timeout_s", e.target.value)} />
                  {fieldError("timeout_s")}
                </label>
                <label className="flex flex-col gap-1 text-sm">
                  Certificate
                  <select className={input} value={form.tls} onChange={(e) => set("tls", e.target.value)}>
                    <option value="">Check it (default)</option>
                    <option value="ignore">Do not check it (own certificate)</option>
                  </select>
                  {fieldError("tls")}
                </label>
              </div>
            )}
            {errors.general && <p className="text-sm text-bad">{errors.general}</p>}
            {test && (
              <div className="rounded-xl border border-border p-3 text-sm">
                <p className={test.works ? "text-ok" : "text-bad"}>
                  {test.works ? "It works." : "It does not work."}
                </p>
                <p className="text-fg-2">
                  {test.status !== null && `Status ${test.status}. `}
                  {test.ms !== null && `Answered in ${test.ms} ms. `}
                  {test.certificate_until &&
                    `Certificate valid until ${new Date(test.certificate_until).toLocaleDateString()}.`}
                </p>
                {test.reason && <p className="break-words">{test.reason}</p>}
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              {form.kind === "probe" && (
                <Button variant="outline" disabled={testing || !form.address.trim()} onClick={() => void runTest()}>
                  {testing ? "Testing..." : "Test now"}
                </Button>
              )}
              <Button disabled={saving || !form.name.trim() || (form.kind === "probe" && !form.address.trim())} onClick={() => void save()}>
                Save
              </Button>
              <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
            </div>
          </CardContent>
        </Card>
      )}

      <CheckList
        title="Checks you added here"
        list={own}
        empty="None yet."
        editable={editable && !limited}
        showYaml={!limited}
        onChange={open}
        onRemove={remove}
        onYaml={(c) => setYaml({ title: c.name, text: yamlOf(c.entry ?? {}, c.kind) })}
      />
      <CheckList title="Checks from the config file" list={fromFile} empty="None." editable={false} showYaml={false} />

      {yaml && (
        <Card>
          <CardHeader>
            <CardTitle>{yaml.title} as YAML</CardTitle>
            <Button size="sm" variant="ghost" onClick={() => setYaml(null)}>Close</Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto text-xs whitespace-pre">{yaml.text || "Nothing to show."}</pre>
          </CardContent>
        </Card>
      )}

      {!limited && (
        <Card>
          <CardHeader>
            <CardTitle>Last change</CardTitle>
            {editable && last && (
              <Button size="sm" variant="outline" onClick={() => void undo()}>Undo</Button>
            )}
          </CardHeader>
          <CardContent className="text-sm">
            {last ? (
              <p className="break-words">
                {last.what === "added" ? "Added" : last.what === "changed" ? "Changed" : "Removed"}{" "}
                <strong>{last.name}</strong> by {last.by} at {new Date(last.ts).toLocaleString()}.
              </p>
            ) : (
              <p className="text-fg-2">No change yet.</p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function CheckList({
  title,
  list,
  empty,
  editable,
  showYaml,
  onChange,
  onRemove,
  onYaml,
}: {
  title: string;
  list: CheckEntry[];
  empty: string;
  editable: boolean;
  showYaml: boolean;
  onChange?: (c: CheckEntry) => void;
  onRemove?: (c: CheckEntry) => void;
  onYaml?: (c: CheckEntry) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {list.length === 0 && <p className="text-sm text-fg-2">{empty}</p>}
        {list.map((c) => {
          const address = c.url ?? (c.entry?.url as string | undefined);
          return (
            <div
              key={`${c.from}-${c.id}-${c.name}`}
              className="flex flex-col gap-1.5 border-b border-border pb-2 last:border-0"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                <span className="flex min-w-0 items-center gap-1.5 font-medium break-all">
                  {c.from === "file" && <Lock className="size-3.5 shrink-0" aria-hidden />}
                  {c.name}
                </span>
                <span className={c.used ? "text-xs text-ok" : "text-xs text-warn"}>
                  {c.used ? "Watched" : "Not used"}
                </span>
              </div>
              {address && <div className="text-xs break-all text-fg-2">{address}</div>}
              {c.from === "file" && <div className="text-xs text-fg-2">From the config file.</div>}
              {!c.used && c.why && <div className="text-xs break-words text-warn">{c.why}.</div>}
              {c.from === "dashboard" && (editable || showYaml) && (
                <div className="flex flex-wrap gap-2">
                  {editable && <Button size="sm" variant="outline" onClick={() => onChange?.(c)}>Change</Button>}
                  {editable && <Button size="sm" variant="outline" onClick={() => onRemove?.(c)}>Remove</Button>}
                  {showYaml && (
                    <Button size="sm" variant="ghost" onClick={() => onYaml?.(c)}>Show as YAML</Button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
