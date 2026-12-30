// The control plane's API (holmes_fleet/web.py). Same origin; the session is an HttpOnly cookie.

export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "investigating" | "investigated" | "acknowledged" | "resolved";
export type Investigation = "none" | "wanted" | "queued" | "running" | "done" | "failed";

export interface Subject {
  kind: string;
  id: string;
  name: string;
}

export interface IncidentSummary {
  id: number;
  title: string;
  server: string;
  severity: Severity;
  category: string;
  categories: string[];
  status: IncidentStatus;
  investigation: Investigation;
  opened_at: number;
  last_signal_at: number;
  resolved_at: number | null;
  resolved_by: "auto" | "user" | "noise" | null;
  acknowledged_at: number | null;
  reopen_count: number;
  signal_count: number;
  subjects: Subject[];
  firing: string[];
  message: string | null; // what the server said when it last fired
  summary: string | null;
  confidence: string | null;
}

/** An app somewhere in the fleet: enough to find it and go to it. */
export interface AppRef {
  server: string;
  id: string;
  name: string;
  state: string;
  role: string | null;
  project: string | null;
  image: string | null;
}

export interface ToolCall {
  tool: string;
  call: string;
  status: string;
  seconds: number | null;
}

export interface Run {
  id: number;
  trigger: "auto" | "engineer";
  status: "queued" | "running" | "done" | "failed";
  requested_at: number;
  requested_by: string | null;
  started_at: number | null;
  finished_at: number | null;
  model: string | null;
  summary: string | null;
  confidence: string | null;
  error: string | null;
  cost: number;
  tokens: number;
  llm_calls: number;
  progress: string | null;
  tool_calls: ToolCall[];
  report?: string;
  parts?: ReportParts;
}

/** The report around its "How to fix it" options (holmes_fleet/investigations.py split_report). */
export interface ReportParts {
  before: string;
  options: FixOption[];
  pick: string | null;
  recommended: string | null;
  intro?: string; // what the report says before the options (e.g. what both need)
  after: string;
}

export interface FixOption {
  id: string; // A, B
  title: string;
  body: string; // markdown
  risk: "low" | "medium" | "high" | null;
  commands: string[];
}

/** Something done about the incident, and whether it held (holmes_fleet/fixes.py). */
export interface Fix {
  id: number;
  investigation_id: number | null;
  option: string | null;
  title: string;
  how: "engineer" | "ai";
  by: string;
  note: string | null;
  status: "watching" | "held" | "came_back" | "replaced";
  applied_at: number;
  checked_at: number | null;
  detail: string | null;
}

/** The AI carrying out an option, once approved (holmes_fleet/plans.py). */
export interface Plan {
  id: number;
  investigation_id: number;
  option: string;
  title: string;
  requested_by: string;
  requested_at: number;
  status: "queued" | "planning" | "ready" | "cannot" | "approved" | "applying" | "done" | "failed" | "cancelled" | "expired";
  steps: { kind: "restart" | "setting"; summary: string; why: string | null; result: string | null; error: string | null }[];
  explanation: string | null;
  progress: string | null;
  error: string | null;
  cost: number;
  ready_at: number | null;
  expires_at: number | null;
  decided_by: string | null;
  decided_at: number | null;
  finished_at: number | null;
  fix_id: number | null;
}

export interface FixInput {
  option?: string;
  report?: number; // the report the option was read from: refused if a newer one came in
  title?: string;
  note?: string;
}

export interface EvidenceFile {
  name: string;
  size: number;
  kind: "metrics" | "json" | "log" | "text";
}

export interface Signal {
  id: string;
  ts: number;
  rule: string;
  status: string;
  severity: Severity;
  message: string;
  repeat: boolean;
  subject: Subject;
  value: unknown;
  threshold: unknown;
  evidence: "none" | "pending" | "complete" | "gone";
  files: EvidenceFile[];
}

export interface ChatMessage {
  id: number;
  role: "engineer" | "ai";
  author: string;
  text: string;
  ts: number;
  status: "waiting" | "answering" | "answered" | "failed" | "done";
  progress: string | null;
  error: string | null;
  cost: number;
  /** what the AI looked at to answer (its tool calls) */
  tool_calls?: { call: string; status: string | null }[];
}

/** Ask the AI about a server, one of its apps, or the whole fleet (no incident needed). */
export interface ConversationSummary {
  id: number;
  title: string;
  server: string | null;
  app: string | null;
  app_name: string | null;
  created_by: string;
  created_at: number;
  last_at: number;
  incident_id: number | null;
  questions?: number;
  pending?: boolean;
}

export interface ConversationDetail extends ConversationSummary {
  incident: Pick<IncidentSummary, "id" | "title" | "status" | "severity" | "investigation" | "resolved_by"> | null;
  /** Incidents still open about the same server or app (not the one opened from here). */
  open_here: Pick<IncidentSummary, "id" | "title" | "status" | "severity">[];
  messages: ChatMessage[];
  ai: AiStatus;
}

export interface AiStatus {
  state: "ready" | "not_running" | "not_set_up";
  model?: string | null;
  problem?: string | null;
  busy?: number | null;
  chatting?: number | null;
  paused?: string | null;
  investigations_24h: number;
  cost_24h: number;
  setup_hint: string;
  start_hint: string;
}

export interface Mute {
  fingerprint: string;
  rule: string;
  subject: { kind: string; id: string };
  incident_id: number;
  created_by: string;
  created_at: number;
  hits: number;
  last_hit_at: number | null;
}

export interface IncidentDetail extends IncidentSummary {
  timeline: { ts: number; kind: string; text: string }[];
  signals: Signal[];
  investigations: Run[];
  report: Run | null;
  chat: ChatMessage[];
  /** the conversation it was opened from (category "manual") */
  conversation?: { id: number; title: string } | null;
  ai: AiStatus;
  mutes: Mute[];
  fixes: Fix[];
  fix_watch_seconds: number;
  plans: Plan[];
  approvers: string[];
  can_approve: boolean;
}

export interface Overview {
  user: string;
  version: string;
  cmd: string; // how commands are named on the control plane: ./fleet (containers) or holmes-fleet
  puller: { running: boolean; last_round: number | null; start_hint: string };
  ai: AiStatus;
  servers: { total: number; problems: number };
  incidents: { open: number; critical: number; high: number; medium: number; low: number };
}

export interface Disk {
  mount: string;
  device: string;
  fstype: string;
  used_pct: number | null;
  inodes_used_pct: number | null;
  free_bytes: number | null;
}

/** What a server uses, as its watcher sent it with the last pull (null from an agent too old to send it). */
export interface Usage {
  at: number | null; // the pull it came with
  stale: boolean; // that pull is old, or the server can't be reached now
  cpu_pct: number | null;
  mem_used_pct: number | null;
  mem_total_bytes: number | null;
  mem_available_bytes: number | null;
  swap_used_pct: number | null;
  load1: number | null;
  disk: Disk | null; // the fullest
}

export interface UsageDetail extends Usage {
  psi_cpu: number | null;
  psi_memory: number | null;
  psi_io: number | null;
  disks: Disk[];
  trend: { step: number; cpu_pct: (number | null)[]; mem_used_pct: (number | null)[] };
}

export interface ServerSummary {
  name: string;
  address: string;
  state: string; // ok | new | unreachable | auth | host_key | agent | protocol
  error: string | null;
  since: number | null;
  last_ok_at: number | null;
  last_attempt_at: number | null;
  added_at: number;
  agent_version: string | null;
  hostname: string | null;
  os: string | null;
  kernel: string | null;
  cpus: number | null;
  memory_bytes: number | null;
  arch: string | null;
  booted_at: number | null;
  usage: Usage | null;
  watcher: string | null;
  missed_signals: number;
  apps: number;
  open_incidents: number;
  fingerprint: string;
  missing: number;
}

export interface LogSource {
  kind: string;
  ref: string;
  via: string;
  readable: boolean;
  note: string;
}

export interface App {
  id: string;
  name: string;
  kind: string;
  runtime: string;
  role: string;
  state: string;
  owner: string | null;
  image: string | null;
  unit: string | null;
  restart_count: number | null;
  exit_code: number | null;
  started_at: string | null;
  description: string | null;
  project: string | null; // Docker Compose / podman-compose project
  service: string | null;
  cpu_pct: number | null; // of the whole server, latest sample
  mem_limit_pct: number | null;
  memory_bytes: number | null;
  memory_limit_bytes: number | null;
  oom_kills: number | null;
  pids: number | null;
  log_sources: LogSource[];
  open_incidents: number;
  ignored: boolean;
}

/** One rule's settings, as the agent's config has them (only some keys are set in an override). */
export type RuleSettings = Record<string, number | string | boolean>;

/** The agent's config file (holmes_node/config.py), as the server last reported it. */
export interface AgentConfig {
  rules?: Record<string, RuleSettings>;
  apps?: Record<string, { ignore?: boolean; rules?: Record<string, RuleSettings> }>;
  logs?: Record<string, { add?: string[]; disable?: string[] }>;
  [key: string]: unknown;
}

export interface ServerSettings {
  config: AgentConfig;
  remote_changes: boolean;
  path: string;
  error: string | null;
  defaults: Record<string, RuleSettings>;
  at: number | null;
  // what the AI may restart there once a fix is approved (agent 0.3.0+; null from older agents)
  actions?: { restart_containers: "all" | string[]; restart_units: string[]; problem: string | null; file: string } | null;
}

export interface Change {
  id: number;
  server: string;
  kind: "config" | "scan" | "add" | "plan";
  summary: string;
  requested_by: string;
  requested_at: number;
  status: "waiting" | "applying" | "done" | "failed";
  error: string | null;
  done_at: number | null;
  result: Record<string, any> | null;
}

export interface PullerStatus {
  running: boolean;
  last_round: number | null;
}

/** A change to one server's agent config: see holmes_fleet/settings.py. */
export type Patch =
  | { op: "rule"; rule: string; app?: string | null; values?: Record<string, number | string | boolean | null>; reset?: boolean }
  | { op: "ignore"; app: string; value: boolean }
  | { op: "log_add" | "log_remove"; app: string; path: string }
  | { op: "log_disable"; app: string; ref: string; value: boolean };

export interface ServerDetail extends ServerSummary {
  usage: UsageDetail | null;
  host: Record<string, unknown>;
  capabilities: { name: string; available: boolean; detail: string; hint: string }[];
  inventory_at: number | null;
  app_list: App[];
  incidents: IncidentSummary[];
  settings: ServerSettings | null;
  changes: Change[];
  mutes: Mute[];
  puller: PullerStatus;
  agent_latest: string; // the agent this control plane installs
}

export interface EvidenceContent {
  name: string;
  size: number;
  kind: "metrics" | "json" | "log" | "text";
  truncated: boolean;
  text?: string;
  samples?: Record<string, unknown>[];
  signal_ts?: number;
}

/** A look at a server, run by the puller through the agent (holmes_fleet/looks.py). */
export interface LogSourceText {
  source: number;
  kind: string;
  ref: string;
  via: string;
  readable: boolean;
  text?: string;
  note?: string;
}

export interface LookResult {
  command?: string | null;
  exit_code?: number | null;
  output?: string;
  /** rows, where the output has a known shape (processes, ports, folders, files...) */
  parsed?: any;
  /** logs: what each source holds */
  sources?: LogSourceText[];
}

export interface Look {
  id: number;
  server: string;
  tool: string;
  args: Record<string, unknown>;
  requested_by: string;
  requested_at: number;
  status: "waiting" | "running" | "done" | "failed";
  error: string | null;
  done_at: number | null;
  result: LookResult | null;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

// Set by the app: called when the session is gone, so it can show the login page.
let onLoggedOut: () => void = () => {};
export function whenLoggedOut(fn: () => void) {
  onLoggedOut = fn;
}

async function request<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "X-Requested-With": "holmes-fleet" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "The control plane doesn't answer. Is it running? (./fleet start)");
  }
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  if (res.status === 401 && path !== "/api/login") onLoggedOut();
  if (!res.ok) throw new ApiError(res.status, data?.error ?? `${res.status} ${res.statusText}`);
  return data as T;
}

const enc = encodeURIComponent;

export const api = {
  me: () => request<{ user: string }>("GET", "/api/me"),
  login: (user: string, password: string) => request<{ user: string }>("POST", "/api/login", { user, password }),
  logout: () => request<{ ok: boolean }>("POST", "/api/logout", {}),
  overview: () => request<Overview>("GET", "/api/overview"),
  incidents: (q: Record<string, string>) =>
    request<{ incidents: IncidentSummary[]; counts: { open: number; resolved: number }; limited: boolean }>(
      "GET",
      "/api/incidents?" + new URLSearchParams(q).toString(),
    ),
  incident: (id: number) => request<IncidentDetail>("GET", `/api/incidents/${id}`),
  action: (id: number, action: "acknowledge" | "resolve" | "investigate" | "delete" | "noise" | "unmute", body: object = {}) =>
    request<{ result: string }>("POST", `/api/incidents/${id}/${action}`, body),
  fix: (id: number, fix: FixInput) => request<{ result: string }>("POST", `/api/incidents/${id}/fix`, fix),
  plan: (id: number, option: string, report?: number) =>
    request<{ plan: number }>("POST", `/api/incidents/${id}/plan`, { option, report }),
  decide: (plan: number, decision: "approve" | "cancel") =>
    request<{ result: string }>("POST", `/api/plans/${plan}/${decision}`, {}),
  ask: (id: number, text: string) => request<{ result: string }>("POST", `/api/incidents/${id}/chat`, { text }),
  evidence: (id: number, signal: string, file: string) =>
    request<EvidenceContent>("GET", `/api/incidents/${id}/evidence/${enc(signal)}/${enc(file)}`),
  servers: () => request<{ servers: ServerSummary[]; add_hint: string; puller: PullerStatus; agent_latest: string }>("GET", "/api/servers"),
  apps: () => request<{ apps: AppRef[] }>("GET", "/api/apps"),
  server: (name: string) => request<ServerDetail>("GET", `/api/servers/${enc(name)}`),
  change: (id: number) => request<Change>("GET", `/api/changes/${id}`),
  addServer: (step: "scan" | "add", name: string, address: string, fingerprint?: string) =>
    request<{ change: number }>("POST", "/api/servers/add", { step, name, address, fingerprint }),
  setting: (server: string, patch: Patch) =>
    request<{ change: number }>("POST", `/api/servers/${enc(server)}/settings`, { patch }),
  unmuteOne: (server: string, fingerprint: string) =>
    request<{ result: string }>("POST", `/api/servers/${enc(server)}/unmute`, { fingerprint }),
  removeServer: (server: string) => request<{ result: string }>("POST", `/api/servers/${enc(server)}/remove`, {}),
  conversations: (q: { server?: string; app?: string } = {}) =>
    request<{ conversations: ConversationSummary[] }>(
      "GET",
      "/api/conversations?" + new URLSearchParams(Object.entries(q).filter(([, v]) => v) as [string, string][]).toString(),
    ),
  startConversation: (text: string, server?: string | null, app?: string | null) =>
    request<{ conversation: number }>("POST", "/api/conversations", { text, server: server || null, app: app || null }),
  conversation: (id: number) => request<ConversationDetail>("GET", `/api/conversations/${id}`),
  askInConversation: (id: number, text: string) =>
    request<{ result: string }>("POST", `/api/conversations/${id}/ask`, { text }),
  openIncident: (id: number, title: string, severity: string, server?: string | null) =>
    request<{ incident: number }>("POST", `/api/conversations/${id}/incident`, { title, severity, server: server || null }),
  deleteConversation: (id: number) => request<{ result: string }>("POST", `/api/conversations/${id}/delete`, {}),
  /** Look at a server (processes, a file, an app's logs...): queued for the puller, then waited for. */
  look: async (server: string, tool: string, args: Record<string, unknown> = {}): Promise<Look> => {
    const { look } = await request<{ look: number }>("POST", `/api/servers/${enc(server)}/look`, { tool, args });
    for (let i = 0; i < 10; i++) {
      const found = await request<Look>("GET", `/api/looks/${look}?wait=1`);
      if (found.status === "done" || found.status === "failed") return found;
    }
    throw new ApiError(504, "the server didn't answer within a few minutes; is data collection running?");
  },
};
