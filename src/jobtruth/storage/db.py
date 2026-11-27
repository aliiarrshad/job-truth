"""SQLite connection management and schema initialization."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Iterator

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    title TEXT,
    company_name TEXT,
    platform TEXT,
    company_domain TEXT,
    recruiter_domain TEXT,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    confidence TEXT NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    category TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    detector_name TEXT NOT NULL,
    description TEXT NOT NULL,
    snippet TEXT,
    weight REAL NOT NULL DEFAULT 0.0,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS domain_cache (
    domain TEXT PRIMARY KEY,
    checked_at TEXT NOT NULL,
    has_mx INTEGER,
    has_spf INTEGER,
    registered_at TEXT,
    domain_age_days INTEGER,
    registrar TEXT,
    status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investigations_created_at
    ON investigations(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_evidence_investigation_id
    ON evidence_items(investigation_id);
"""


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: str) -> Iterator[sqlite3.Connection]:
    """Context manager handling transaction commit/rollback and closing."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    """Create database tables and indexes if they do not exist."""
    with db_session(db_path) as conn:
        conn.executescript(_SCHEMA_SQL)
