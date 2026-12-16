export interface Migration {
  version: number
  name: string
  sql: string
}

/**
 * Versioned SQLite schema migrations (architecture §6.4). Each entry runs once
 * inside a transaction and is recorded in `schema_migrations`.
 */
export const MIGRATIONS: readonly Migration[] = [
  {
    version: 1,
    name: 'initial-v1-tables',
    sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE runs (
  run_id TEXT PRIMARY KEY,
  profile TEXT NOT NULL,
  mode TEXT NOT NULL,
  response_mode TEXT NOT NULL,
  trace_id TEXT,
  started_at TEXT NOT NULL,
  ended_at TEXT
);

CREATE TABLE events (
  event_id TEXT PRIMARY KEY,
  trace_id TEXT,
  seq INTEGER,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  pid INTEGER NOT NULL,
  source TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  schema TEXT NOT NULL,
  UNIQUE (trace_id, seq)
);
CREATE INDEX idx_events_ts ON events (ts);
CREATE INDEX idx_events_kind_ts ON events (kind, ts);
CREATE INDEX idx_events_pid_ts ON events (pid, ts);
CREATE INDEX idx_events_trace ON events (trace_id, seq);

CREATE TABLE baselines (
  baseline_id TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  generated_at TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  content_json TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX idx_baselines_single_active ON baselines (active) WHERE active = 1;

CREATE TABLE cases (
  case_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  trace_id TEXT,
  actor_pid INTEGER NOT NULL,
  start_ticks INTEGER NOT NULL,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  signals_json TEXT NOT NULL,
  packet_json TEXT NOT NULL,
  status TEXT NOT NULL,
  suppressed_by TEXT,
  degraded_reason TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_cases_status ON cases (status);
CREATE INDEX idx_cases_trace ON cases (trace_id);

CREATE TABLE analyses (
  analysis_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  analysis_origin TEXT NOT NULL,
  ai_generated INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence REAL NOT NULL,
  verdict_hash TEXT NOT NULL,
  evidence_refs_json TEXT NOT NULL,
  json TEXT NOT NULL,
  prompt_version TEXT,
  tools_version TEXT,
  model TEXT,
  latency_ms INTEGER,
  usage_json TEXT
);
CREATE INDEX idx_analyses_case ON analyses (case_id);

CREATE TABLE llm_steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT,
  analysis_id TEXT,
  run_id TEXT,
  step INTEGER,
  kind TEXT NOT NULL,
  prompt_version TEXT,
  tools_version TEXT,
  request_hash TEXT,
  tool_name TEXT,
  tool_version TEXT,
  tool_args_digest TEXT,
  tool_status TEXT,
  usage_json TEXT,
  latency_ms INTEGER,
  finish_reason TEXT,
  error_code TEXT
);
CREATE INDEX idx_llm_steps_case ON llm_steps (case_id, step);

CREATE TABLE alerts (
  alert_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL UNIQUE,
  analysis_id TEXT NOT NULL,
  analysis_origin TEXT NOT NULL,
  ai_generated INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence REAL NOT NULL,
  status TEXT NOT NULL,
  json TEXT NOT NULL
);

CREATE TABLE feedback (
  feedback_id TEXT PRIMARY KEY,
  alert_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  note TEXT,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (alert_id, verdict)
);

CREATE TABLE memory_items (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  scope_json TEXT NOT NULL,
  content_json TEXT NOT NULL,
  active INTEGER NOT NULL,
  source_feedback_id TEXT,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  generation INTEGER NOT NULL
);
CREATE INDEX idx_memory_items_active ON memory_items (active, type);

CREATE TABLE response_actions (
  id TEXT PRIMARY KEY,
  alert_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  action TEXT NOT NULL,
  executor TEXT NOT NULL,
  status TEXT NOT NULL,
  target_pid INTEGER,
  detail TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (alert_id, idempotency_key)
);
CREATE INDEX idx_response_actions_case ON response_actions (case_id);

CREATE TABLE config_events (
  generation INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,
  version TEXT,
  hash TEXT,
  loaded_at TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT
);
`,
  },
]

export const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]!.version
