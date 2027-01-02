// Mirrors the public API (see /docs for the OpenAPI schema).

/** "info" is shown here only; no channel gets it by default. */
export type Severity = "info" | "minor" | "major" | "critical";
export type IncidentState = "open" | "diagnosed" | "recovered" | "resolved";
export type ServiceStatus = "ok" | "degraded" | "down" | "muted" | "unknown";

export interface Incident {
  id: number;
  fingerprint: string;
  title: string;
  severity: Severity;
  state: IncidentState;
  opened_at: string;
  down_since: string;
  recovered_at: string | null;
  resolved_at: string | null;
  affected: string[];
  cause_marker: string | null;
  ack_by: string | null;
  flapping: boolean;
  user_state: "down" | "recovered" | null;
  muted: boolean;
  muted_until: string | null;
  /** The pause it opened in, or the boot or NixOS rebuild it opened shortly after. */
  host_event: HostEvent | null;
}

export interface HostEvent {
  id: number;
  /** "boot", "rebuild", "pause" or "quiet_hours" */
  kind: string;
  ts: string;
  /** "host boot", "NixOS rebuild to generation 42", ...; for a pause the reason */
  detail: string;
  /** Only a pause: when it ends. */
  until: string | null;
}

/** GET /api/settle: notifications are held (pause, boot, rebuild or quiet hours) until `until`. */
export interface SettleStatus {
  enabled: boolean;
  active: boolean;
  until: string | null;
  cause: HostEvent | null;
  notify_critical: boolean;
  /** Quiet hours go on after `until`: only critical problems are sent up to then. */
  quiet_until?: string | null;
  /** Only `monaitoring demo`: everything on the page is made up. */
  demo?: boolean;
}

export interface IncidentRow extends Incident {
  summary: string | null;
  probable_cause: string | null;
  confidence: number | null;
  diagnosis_tier: number | null;
}

export interface UptimeBucket {
  start: string;
  checks: number;
  ok: number;
  avg_latency_ms: number | null;
}

export interface ServiceLink {
  url: string;
  source: "caddy" | "traefik" | "config";
}

export interface Service {
  name: string;
  key: string;
  kind: string;
  status: ServiceStatus;
  url: string | null;
  latency_ms: number | null;
  uptime_24h: number | null;
  buckets: UptimeBucket[];
  open_incident: number | null;
  last_checked: string | null;
  links: ServiceLink[];
  /** Automatic restarts of a systemd service in the last 24 h; null: none seen. */
  restarts_24h: number | null;
  /** A website or DNS name that is checked. Else "ok" only says: no open problem. */
  own_check: boolean;
  /** The heading it stands under; null: with the other services. */
  group: string | null;
}

export interface Disk {
  path: string;
  total_bytes: number;
  used_bytes: number;
  percent: number;
  free_bytes: number;
  /** File entries (inodes) in use; null where they are not counted. */
  inodes_percent: number | null;
  read_only: boolean;
  /** It could be written before: made read-only, usually after an error. */
  failed: boolean;
  /** monaitoring keeps its data here. */
  state: boolean;
  /** What is wrong, in words. */
  problem: string | null;
}

export interface Drive {
  name: string;
  health: "good" | "worn" | "warning" | "failing" | "asleep" | "unknown";
  /** What is wrong, in a few words. */
  note: string;
  /** "sda": can be another one after a restart. */
  device: string;
  temperature_c: number | null;
  wear_percent: number | null;
  wear_about: boolean;
  age_years: number | null;
  size_bytes: number;
  bad_sectors: number | null;
  media_errors: number | null;
  folders: string[];
}

/** A UPS that NUT or apcupsd knows, or the battery of a laptop. */
export interface Ups {
  name: string;
  model: string;
  state: string;
  /** null: not known just now. */
  on_battery: boolean | null;
  alert: boolean;
  charge: number | null;
  runtime_s: number | null;
  load: number | null;
  /** Of a laptop battery: percent of what it held when new. */
  health: number | null;
  laptop: boolean;
}

export interface Gpu {
  /** The model; with the PCI address when two cards are of one model. */
  name: string;
  temperature_c: number | null;
  memory_used_mb: number | null;
  memory_total_mb: number | null;
  utilization_percent: number | null;
  model: string;
  index: number | null;
  uuid: string | null;
  /** PCI address, "0000:01:00.0". */
  bus: string | null;
  maker: "nvidia" | "amd" | "intel";
  memory_temperature_c: number | null;
  /** What the card itself calls too hot. */
  temperature_limit_c: number | null;
  power_w: number | null;
  power_limit_w: number | null;
  /** What the driver asks of the fan. */
  fan_percent: number | null;
  fan_rpm: number | null;
  /** It slows itself down because it is too hot. */
  slowed_heat: boolean | null;
  /** ... because its power supply asks for it. */
  slowed_power: boolean | null;
  /** Memory errors that could not be corrected since the start. */
  ecc_errors: number | null;
  /** Built into the processor. */
  integrated: boolean;
  /** Switched off to save power, and not asked. */
  asleep: boolean;
}

/** Percent of the time in which programs waited, averaged over 10, 60 and 300 s. */
export interface PressureValues {
  avg10: number;
  avg60: number;
  avg300: number;
}

export interface PressureStat {
  some: PressureValues;
  full: PressureValues | null;
}

export interface Pressure {
  memory: PressureStat | null;
  io: PressureStat | null;
  cpu: PressureStat | null;
}

/** One temperature. `key` is the name for `limits` and `ignore` in the config. */
export interface Sensor {
  key: string;
  group: "processor" | "memory" | "drive" | "other";
  celsius: number | null;
  /** The number that an alert compares with; null: none. */
  limit: number | null;
  hot: boolean;
  /** Only for the full list: not taken as the hottest of its group. */
  aside: boolean;
}

export interface FanSpeed {
  key: string;
  rpm: number | null;
  /** Named in `fans` or learned: a stop is told. */
  always: boolean;
}

export interface Vitals {
  /** Traffic of the interface with the default route. */
  net?: { interface: string; rx_mbit: number; tx_mbit: number } | null;
  ts: string;
  cpu_percent: number | null;
  load: [number, number, number] | null;
  cpu_count: number;
  memory_total_bytes: number | null;
  memory_used_bytes: number | null;
  memory_percent: number | null;
  /** Where the memory alarm is; null: nothing alerts for memory. */
  memory_limit_percent?: number | null;
  disks: Disk[];
  /** Watched paths that are not in `disks`: no answer, or cannot be read. */
  disk_problems?: { path: string; kind: "waiting" | "no-answer" | "error" | "missing"; reason: string }[];
  gpus: Gpu[];
  uptime_s: number | null;
  last_switch: string | null;
  /** null = unknown; 0 = the machine has no swap. */
  swap_total_bytes: number | null;
  swap_used_bytes: number | null;
  /** Bytes per second; null until measured. */
  swap_in_per_s: number | null;
  swap_out_per_s: number | null;
  swap_devices: string[];
  /** null: the kernel reports no pressure (PSI). */
  pressure: Pressure | null;
  sensors: Sensor[];
  fans: FanSpeed[];
}

/** A service or container and what it uses. null = not known. */
export interface UsageEntry {
  name: string;
  kind: "service" | "container" | "other";
  /** Bytes that cannot be given back: without the file cache. */
  memory: number | null;
  cache: number | null;
  swap: number | null;
  limit: number | null;
  peak: number | null;
  processes: number | null;
  oom_kills: number | null;
  /** Processors in use. */
  cpu: number | null;
  read_bps: number | null;
  write_bps: number | null;
}

export interface UsageReport {
  at: string;
  processors: number;
  /** Why `entries` is empty, and what to do. */
  reason: string;
  entries: UsageEntry[];
}

/** A check or loop of monaitoring itself that stopped working. */
export interface BrokenCheck {
  check: string;
  title: string;
  error: string;
  since: string;
}

/** A channel that is not working: 3 or more tries failed over 5 minutes, nothing got through. */
export interface FailingNotifier {
  notifier: string;
  error: string;
  since: string;
  waiting: number;
}

export interface Overview {
  host: string;
  version: string;
  status: "ok" | "incidents";
  open_count: number;
  headline: string | null;
  /** The incident that the headline is about: the most serious one. */
  headline_id?: number | null;
  incidents: IncidentRow[];
  services: Service[];
  vitals: Vitals | null;
  diagnosis_enabled: boolean;
  failing: FailingNotifier[];
  checks?: BrokenCheck[];
  /** Log sources with an open incident of severity info; none of the numbers count those. */
  quiet_log_sources?: number;
  /** Until then no burst of log errors sends a message; null when that time is over. */
  log_learning_until?: string | null;
  /** What is left to set up, as sentences. */
  hints?: string[];
  /** Why a restart is needed and since when; "" when none is. */
  restart?: string;
  /** When the security updates end, from 60 days before; "" before that. */
  support?: string;
  /** Updates that wait, or that were not looked for; "" when there is nothing to say. */
  updates?: string;
  ups?: Ups[];
}

/** For the browser tab: the whole overview costs the server much more. */
export interface OpenCount {
  host: string;
  open_count: number;
}

export interface EvidenceItem {
  source: string;
  quote: string;
}

export interface DiagnosisResult {
  /** Only in a row of status "limit": the daily limit that was used up. */
  limit?: number;
  summary: string;
  probable_cause: string;
  confidence: number;
  severity: Severity;
  evidence: EvidenceItem[];
  related_change: string | null;
  suggested_fix: string[];
  verify: string[];
  affected: string[];
  /** A pull request with a proposed fix on the linked NixOS repository (any tier in nixos.pr_tiers; one per incident). */
  pull_request?: string | null;
  /** Set only when the model did not get all of the collected text. */
  seen?: SeenInfo | null;
  group?: DiagnosisGroup;
}

export interface SeenInfo {
  /** How much of the collected text the model got. */
  percent: number;
  /** What the server reads at once; null for anthropic and claude-code. */
  window: number | null;
  source: ContextSource | null;
}

export type ContextSource = "config" | "server" | "assumed" | "refusal" | "cut";

export interface ProviderInfo {
  provider: string;
  model: string | null;
  /** Where its credentials come from (a config folder, a key file, a variable); never the secret. */
  credentials?: string;
  /** openai only: how many tokens the server reads at once, and where the number is from. */
  context?: { tokens: number; source: ContextSource };
  /** claude-code only: what the provider needs and has. No secrets. */
  status?: ClaudeCodeStatus;
}

export interface ClaudeCodeStatus {
  cli: string | null;
  version: string | null;
  config_dir: string | null;
  /** "readable", "unreadable" or "missing"; null when no seed is configured. */
  seed: string | null;
  copy: string | null;
  last_error: string | null;
  problems: string[];
  hint: string | null;
}

export interface ModelInfo extends ProviderInfo {
  /** Tried in order when the provider before fails. */
  fallbacks?: ProviderInfo[];
}

/** What one model said to the button Test (`POST /api/models/test`). */
export interface ModelTest {
  tier: number;
  /** 0 is the first model of the tier. */
  fallback: number;
  provider: string;
  model: string;
  ok: boolean;
  error: string | null;
  seconds: number;
}

/** One answer for several problems that began at the same time. */
export interface DiagnosisGroup {
  /** The oldest of them. */
  first: number;
  /** How many the answer explains, this one included. */
  count: number;
  /** Only at the first one: up to 10 of the others. */
  others?: number[];
}

export interface Diagnosis {
  id: number;
  incident_id: number;
  tier: number;
  provider: string;
  model: string;
  started_at: string;
  duration_ms: number | null;
  tokens: number | null;
  /** "limit": no model was asked because of the daily limit. */
  status: "running" | "done" | "failed" | "limit";
  error: string | null;
  /** With status "limit" it holds only `limit`. */
  result: DiagnosisResult | null;
  tool_calls: ToolCall[];
  quote_check: {
    checked: number;
    missing: string[];
    original_confidence: number;
    confidence: number;
  } | null;
  /** A later provider of the tier's chain, run because the one before failed. */
  fallback?: boolean;
  /** "Was this right?", the owner's answer. */
  verdict?: "right" | "wrong" | null;
}

export interface SignalRecord {
  id: number;
  ts: string;
  source: string;
  subject: string;
  status: "failing" | "ok";
  severity: Severity;
  message: string;
  cause_marker: string | null;
  details: Record<string, unknown>;
}

export interface NotificationRecord {
  id: number;
  incident_id: number;
  ts: string;
  kind: string;
  priority: string;
  notifier: string;
  state: string;
  attempts: number;
  last_error: string | null;
}

export interface Message {
  id: number;
  ts: string;
  role: "user" | "assistant";
  text: string;
}

/** What the AI can do for one incident. */
export interface AiState {
  enabled: boolean;
  /** There is a second, stronger AI. */
  deeper: boolean;
  deeper_left: number | null;
  deeper_limit: number | null;
}

export interface IncidentDetail {
  /** Keys of the history: the services and containers whose memory is shown, at most 3. */
  memory_of?: string[];
  incident: Incident;
  signals: SignalRecord[];
  notifications: NotificationRecord[];
  diagnoses: Diagnosis[];
  evidence: Record<string, string>;
  messages: Message[];
  investigating: boolean;
  /** When the evidence was collected. */
  evidence_at: string | null;
  /** It is being collected just now. */
  collecting: boolean;
  /** Since when the AI works on a question, else null. */
  answering: string | null;
  /** The clock of the server when it answered. */
  now: string;
  ai: AiState;
  job_outputs?: JobOutput[];
  /** "What was it?", in the owner's words; empty when nothing was written. */
  owner_note?: string;
  /** What is known about the last time the same problem came. */
  last_time?: { incident_id: number; at: string; text: string } | null;
  /** What was done with links in messages. */
  link_presses?: { ts: string; action: "ack" | "mute8h"; until: string | null }[];
}

/** The output of the failed run of a job. */
export interface JobOutput {
  name: string;
  failed_at: string;
  exit_code: number | null;
  output: string;
}

export interface JobRun {
  started_at: string | null;
  ended_at: string | null;
  duration_s: number | null;
  exit_code: number | null;
  result: "ok" | "failed" | "running" | "lost";
}

export interface Job {
  name: string;
  source: "config" | "wrapper";
  state: "ok" | "waiting" | "running" | "late" | "overrun" | "failed" | "unreadable";
  /** "files": judged by the newest file in a folder, not by reports. */
  by: "report" | "files";
  every_s: number | null;
  grace_s: number | null;
  max_runtime_s: number | null;
  severity: Severity;
  known_at: string;
  last_success: string | null;
  last_failure: string | null;
  last_exit: number | null;
  last_duration_s: number | null;
  running_since: string | null;
  next_due: string | null;
  runs: JobRun[];
}

export interface ProbeRow {
  ts: string;
  ok: boolean;
  latency_ms: number | null;
  status_code: number | null;
  error: string | null;
}

export interface ServiceDetail {
  /** In the history; null: its memory is not kept. */
  memory_key?: string | null;
  service: Service;
  daily: UptimeBucket[];
  probes: ProbeRow[];
  incidents: IncidentRow[];
  logs: string[] | null;
}

export interface Mute {
  key: string;
  until: string;
  by: string | null;
  /** No end: stays until cleared. */
  forever: boolean;
}

export interface ToolCall {
  name: string;
  arguments: Record<string, string>;
  result: string;
  ok: boolean;
  duration_ms: number;
}

export interface Digest {
  id: number;
  ts: string;
  title: string;
  body: string;
  data: Record<string, unknown>;
}

/** Something in the config that is not right: a missing file, say. Never holds a value. */
export interface ConfigProblem {
  key: string;
  text: string;
  level: "error" | "warning" | "hint";
}

export type AreaState = "watching" | "starting" | "unset" | "off" | "missing" | "no_access" | "failing";

export interface Area {
  id: string;
  title: string;
  state: AreaState;
  detail: string;
  reason: string;
  fix: string;
  docs: string;
  /** Until when `reason` holds. */
  until?: string | null;
  /** Who is told (AI, messages, heartbeat): nothing is watched there. */
  told: boolean;
}

export interface Suggestion {
  id: string;
  text: string;
  docs: string;
}

export interface Coverage {
  areas: Area[];
  suggestions: Suggestion[];
  hidden: Suggestion[];
  /** Asked with `names=0` (`monaitoring doctor`). */
  names_left_out?: boolean;
}

/** The address the links in messages use; `own` are the channels with a `base_url`. */
export interface DashboardLinks {
  url: string | null;
  source: "config" | "caddy" | "traefik" | null;
  own: string[];
}

/** GET /api/session */
export interface SessionInfo {
  read: "open" | "login"; // whether reading needs a login
  signed_in: boolean;
  actor: string | null; // "admin-token", or the name from the user's proxy
  exposed: boolean; // the network can read it, and nobody decided that
}

export interface Settings {
  /** Nobody is logged in: addresses, paths and error texts read "log in to see this". */
  limited?: boolean;
  problems: ConfigProblem[];
  version: string;
  /** A newer release of monaitoring, when one is known (never to the limited). */
  newer?: { version: string; url: string; how: string } | null;
  detectors: Record<string, Record<string, unknown>>;
  notify_rules: Record<string, boolean | number | number[] | string | string[] | null>;
  retention: Record<string, number | "forever">;
  probes: { name: string; severity: Severity; expect_status: number | null }[];
  notifiers: {
    name: string;
    type: string;
    min_severity: Severity;
    /** "Seen" and "Mute 8 h" in its messages; `no_buttons` says why not. */
    buttons?: boolean;
    no_buttons?: string | null;
  }[];
  links: DashboardLinks;
  failing: FailingNotifier[];
  checks?: BrokenCheck[];
  apps: { name: string; max_severity: Severity; rate_limit_per_min: number }[];
  models: Record<string, ModelInfo | null>;
  tier2_budget: number | null;
  tier2_used_today: number;
  ai?: AiUse | null; // null: nobody is logged in
  mutes: Mute[];
  site_notes: boolean;
  discovered_probes: number;
  discovery_errors: Record<string, string>;
  digest: { enabled: boolean; at: string; when_quiet: boolean };
  heartbeat: boolean;
  tools: string[];
  containers: string | null;
  nixos: NixosRepoStatus | null;
  settle: {
    enabled: boolean;
    boot_s: number;
    rebuild_s: number;
    attribute_s: number;
    notify_critical: boolean;
  };
  pressure_available: boolean;
}

export interface Use {
  runs: number;
  failed: number;
  input: number;
  cached: number;
  output: number;
  unsplit: number;
  untold: number;
  amount: number | null;
}

export interface ModelUse {
  tier: number;
  provider: string;
  model: string;
  configured: boolean;
  subscription: boolean;
  today: Use;
  month: Use;
  /** The owner's answers to "Was this right?". */
  right?: number;
  wrong?: number;
}

export interface AiUse {
  limit: { limit: number; used: number; reached: boolean; every: boolean; until: string } | null;
  models: ModelUse[];
}

export interface NixosRepoStatus {
  repo: string;
  branch: string | null;
  path: string | null;
  commit: string | null;
  fetched_at: string | null;
  error: string | null;
  pr_enabled: boolean;
  /** Tiers whose models may open a pull request (with pr_enabled). */
  pr_tiers: number[];
  forge: "github" | "gitlab" | "gitea" | null;
  prs_today: number;
  max_prs_per_day: number;
  /** The last ten, newest first. What monaitoring did: whether one was merged is not known. */
  requests: NixosRequest[];
}

export interface NixosRequest {
  incident: number;
  branch: string;
  /** Empty while there is none. */
  url: string;
  state: "started" | "not pushed" | "opened" | "failed";
  at: string;
}

export type ImageStatus =
  | "up_to_date"
  | "update_available"
  | "pinned"
  | "local"
  | "unchecked"
  | "unknown";

export interface ImageRow {
  reference: string;
  /** registry/repository, normalised (docker.io/library/nginx). */
  repository: string | null;
  tag: string | null;
  image_id: string;
  created: string | null;
  size_bytes: number | null;
  containers: string[];
  /** "Docker" or "Podman", when there is more than one engine; "" otherwise. */
  engine: string;
  /** Containers still running an older image than this tag points to. */
  recreate: string[];
  status: ImageStatus;
  detail: string | null;
  checked_at: string | null;
  /** The newest version tag in the same major (16.4 -> 16.6); version tags only. */
  newer: string | null;
  /** The newest version tag in a higher major (16.4 -> 17.2), with images.majors. */
  newer_major: string | null;
  /** Whether the tag names a version; null when that was not asked. */
  versioned: boolean | null;
  /** Why the registry's tag list was not read, or not to its end. */
  versions_error: string | null;
}

export interface ImagesReport {
  enabled: boolean;
  available: boolean;
  registry_check: boolean;
  error: string | null;
  refreshed_at: string | null;
  counts: Record<ImageStatus, number>;
  recreate_count: number;
  newer_count: number;
  newer_major_count: number;
  majors: boolean;
  images: ImageRow[];
  /** One for each engine that has something to say; asked with `?disk=true`. */
  disk: DiskUse[];
}

/** What can be freed on the disk; a number is null when it is unknown or small. */
export interface DiskUse {
  engine: string;
  /** A normal user's engine: its commands are run by that user. */
  own_user: boolean;
  counting: boolean;
  /** A socket proxy does not allow the question. */
  refused: boolean;
  images_bytes: number | null;
  unused_bytes: number | null;
  build_cache_bytes: number | null;
  prune_images: string | null;
  prune_cache: string | null;
  /** How to ask this engine: "sudo docker", "podman". */
  command: string;
  /** Volumes and containers are still being added up. */
  adding: boolean;
  too_slow: boolean;
  /** Of the volumes that no container has. */
  volumes_bytes: number | null;
  volumes_count: number;
  volumes: { name: string; size_bytes: number; project: string }[];
  written: { name: string; size_bytes: number; running: boolean }[];
  /** Containers whose log has no size limit. */
  logs: string[];
  logs_more: number;
}

/** `GET /api/host/history`; times are seconds since 1970. */
export interface HistorySeries {
  key: string;
  /** [time, average, highest] */
  points: [number, number, number][];
}

export interface HostHistory {
  start: number;
  end: number;
  step_s: number;
  /** `history.days`; 0: no history is kept. */
  days: number;
  series: HistorySeries[];
}

/** One check of the Checks page: from the config file (`from: "file"`) or the dashboard. */
export interface CheckEntry {
  id: number | null;
  from: "file" | "dashboard";
  kind: "probe" | "dns";
  name: string;
  url?: string;
  entry?: Record<string, unknown>;
  used: boolean;
  why: string;
  has_headers?: boolean;
  by?: string;
  changed?: string;
}

export interface CheckChange {
  id: number;
  ts: string;
  by: string;
  what: "added" | "changed" | "removed";
  kind: "probe" | "dns";
  name: string;
  old: Record<string, unknown> | null;
  new: Record<string, unknown> | null;
  undone: boolean;
}

export interface CheckList {
  editable: boolean;
  /** No login: the addresses, values and changes are left out of the answer. */
  limited?: boolean;
  limit: number;
  checks: CheckEntry[];
  changes: CheckChange[];
}

export interface CheckTest {
  works: boolean;
  status: number | null;
  ms: number | null;
  reason: string;
  certificate_until: string | null;
}
