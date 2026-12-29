"""SQLite storage for the Assured MRO results portal. One file, WAL mode, stdlib only."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = os.environ.get("PORTAL_DB", "/data/portal.db")
FILES_DIR = os.environ.get("PORTAL_FILES", os.path.join(os.path.dirname(DB_PATH) or ".", "files"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'employer',      -- employer | tpa
  plan TEXT NOT NULL DEFAULT 'ess',           -- ess | plus | tpa | custom
  notes TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  account_id INTEGER REFERENCES accounts(id),  -- NULL for MRO staff
  role TEXT NOT NULL DEFAULT 'client',         -- client | admin
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT,
  setup_hash TEXT,
  setup_expires TEXT,
  notify INTEGER NOT NULL DEFAULT 1,
  session_version INTEGER NOT NULL DEFAULT 1,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  last_login TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  employer TEXT,                -- the TPA's employer client (optional)
  donor_name TEXT NOT NULL,
  donor_id TEXT,                -- last 4 of an ID number, or an employee number
  ccf_number TEXT,
  collected_on TEXT,            -- YYYY-MM-DD
  verified_on TEXT NOT NULL,    -- YYYY-MM-DD
  program TEXT NOT NULL,
  reason TEXT NOT NULL,
  result TEXT NOT NULL,
  substances TEXT,
  comments TEXT,
  file_path TEXT,
  file_name TEXT,
  file_type TEXT,
  clearinghouse_on TEXT,        -- date the MRO reported it to the FMCSA Clearinghouse
  posted_by INTEGER REFERENCES users(id),
  posted_at TEXT NOT NULL,
  updated_at TEXT,
  first_viewed_at TEXT,
  voided INTEGER NOT NULL DEFAULT 0,
  void_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_account ON results(account_id, verified_on);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  user_id INTEGER,
  action TEXT NOT NULL,
  detail TEXT,
  ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS agreements (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  method TEXT NOT NULL DEFAULT 'portal',   -- portal | outside (signed elsewhere, e.g. Jotform Sign)
  version TEXT NOT NULL,
  text_sha256 TEXT,
  user_id INTEGER REFERENCES users(id),
  company_name TEXT NOT NULL,
  company_type TEXT,
  company_address TEXT,
  signer_name TEXT NOT NULL,
  signer_title TEXT,
  signer_email TEXT,
  signer_phone TEXT,
  plan TEXT,
  signature TEXT,                          -- the name the signer typed as their signature
  note TEXT,
  signed_at TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_agreements_account ON agreements(account_id);
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  name TEXT,
  redirect_uris TEXT NOT NULL,          -- JSON list
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                   -- access | refresh
  client_id TEXT NOT NULL,
  client_name TEXT,
  user_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_used TEXT
);
CREATE TABLE IF NOT EXISTS chat_leads (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  company TEXT,
  email TEXT NOT NULL,
  phone TEXT,
  message TEXT,
  transcript TEXT,
  created_at TEXT NOT NULL,
  ip TEXT,
  org_type TEXT,
  volume TEXT
);
CREATE TABLE IF NOT EXISTS client_labs (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  lab_name TEXT NOT NULL,
  account_number TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_client_labs_account ON client_labs(account_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _connect():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=15000")
    return c


# columns added after launch (SQLite can't add them with CREATE TABLE IF NOT EXISTS)
ADDED_COLUMNS = {
    "accounts": [
        ("source", "TEXT"),          # 'signup' when the client signed up on the website
        ("paid_on", "TEXT"),         # date staff confirmed the first payment (YYYY-MM-DD)
        ("told_paid_at", "TEXT"),    # when the client clicked "I've paid"
        ("contact_phone", "TEXT"),
        ("state", "TEXT"),
        ("volume", "TEXT"),
        ("programs", "TEXT"),
        ("mro_choice", "TEXT"),      # "Does your lab let you choose your own MRO?" Yes / No / Not sure
    ],
    "chat_leads": [
        ("org_type", "TEXT"),
        ("volume", "TEXT"),
    ],
}


def _add_columns(c):
    for table, cols in ADDED_COLUMNS.items():
        have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        for name, kind in cols:
            if name not in have:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")


def init_db():
    os.makedirs(FILES_DIR, exist_ok=True)
    try:
        os.chmod(FILES_DIR, 0o700)
    except OSError:
        pass
    c = _connect()
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        _add_columns(c)
        c.commit()
    finally:
        c.close()


@contextmanager
def tx():
    c = _connect()
    try:
        c.execute("BEGIN IMMEDIATE")
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


@contextmanager
def ro():
    c = _connect()
    try:
        yield c
    finally:
        c.close()


def get_settings(c) -> dict:
    return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}


def set_setting(c, key: str, value: str):
    c.execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, value))


def audit(c, user_id, action: str, ip: str | None = None, **detail):
    c.execute("INSERT INTO audit(ts, user_id, action, detail, ip) VALUES(?,?,?,?,?)",
              (utcnow(), user_id, action, json.dumps(detail, default=str) if detail else None, ip))
