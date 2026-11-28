from contextlib import contextmanager
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(os.getenv("TRACEGUARD_DB", Path(__file__).parent / "traceguard.db"))


@contextmanager
def get_conn(db_path: Path | str | None = None):
    path = Path(db_path) if db_path else DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                tree_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                direct INTEGER NOT NULL DEFAULT 0,
                findings_json TEXT NOT NULL DEFAULT '[]',
                FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                package TEXT NOT NULL,
                mode TEXT NOT NULL,
                verdict TEXT NOT NULL,
                evidence_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS verifications (
                session_id TEXT NOT NULL,
                package TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (session_id, package),
                FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );
            """
        )


def save_session(
    session_id: str,
    filename: str,
    ecosystem: str,
    tree: dict,
    findings: list[dict],
    db_path: Path | str | None = None,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    findings_by_pkg: dict[tuple[str, str], list[dict]] = {}
    for f in findings:
        findings_by_pkg.setdefault((f["package"], f["version"]), []).append(f)

    with get_conn(db_path) as conn:
        conn.execute(
            "INSERT INTO sessions (id, filename, ecosystem, tree_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (session_id, filename, ecosystem, json.dumps(tree), now),
        )
        conn.executemany(
            "INSERT INTO packages (session_id, name, version, direct, findings_json) VALUES (?, ?, ?, ?, ?)",
            [
                (
                    session_id,
                    node["name"],
                    node["version"],
                    1 if node.get("direct") else 0,
                    json.dumps(findings_by_pkg.get((node["name"], node["version"] or "unspecified"), [])),
                )
                for node in tree.get("nodes", [])
            ],
        )


def get_session(session_id: str, db_path: Path | str | None = None) -> dict | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT id, filename, ecosystem, tree_json FROM sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if not row:
            return None

        pkg_rows = conn.execute(
            "SELECT findings_json FROM packages WHERE session_id = ?",
            (session_id,),
        ).fetchall()

        ver_rows = conn.execute(
            "SELECT session_id, package, status, notes, updated_at FROM verifications WHERE session_id = ? ORDER BY updated_at ASC",
            (session_id,),
        ).fetchall()

    findings: list[dict] = []
    for pr in pkg_rows:
        findings.extend(json.loads(pr["findings_json"]))

    verifications = [
        {
            "session_id": r["session_id"],
            "package": r["package"],
            "status": r["status"],
            "notes": r["notes"],
            "updated_at": r["updated_at"],
        }
        for r in ver_rows
    ]

    return {
        "session_id": row["id"],
        "filename": row["filename"],
        "ecosystem": row["ecosystem"],
        "tree": json.loads(row["tree_json"]),
        "findings": findings,
        "verifications": verifications,
    }


def save_investigation(
    session_id: str,
    package: str,
    mode: str,
    verdict: str,
    evidence: list[str],
    db_path: Path | str | None = None,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        conn.execute(
            "INSERT INTO investigations (session_id, package, mode, verdict, evidence_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, package, mode, verdict, json.dumps(evidence), now),
        )


def get_investigations(session_id: str, db_path: Path | str | None = None) -> list[dict]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT package, mode, verdict, evidence_json, created_at FROM investigations WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
    return [
        {
            "package": r["package"],
            "mode": r["mode"],
            "verdict": r["verdict"],
            "evidence": json.loads(r["evidence_json"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def list_sessions(limit: int = 50, db_path: Path | str | None = None) -> list[dict]:
    """Return recent scan sessions ordered newest first."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, filename, ecosystem, created_at FROM sessions ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "session_id": r["id"],
            "filename": r["filename"],
            "ecosystem": r["ecosystem"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def save_verification(
    session_id: str,
    package: str,
    status: str,
    notes: str = "",
    db_path: Path | str | None = None,
) -> str:
    """Upsert a developer's verification sign-off for a package in a session."""
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO verifications (session_id, package, status, notes, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(session_id, package) DO UPDATE SET
                status = excluded.status,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (session_id, package, status, notes, now),
        )
    return now


def get_verifications(session_id: str, db_path: Path | str | None = None) -> list[dict]:
    """Return all recorded verification sign-offs for a session."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT session_id, package, status, notes, updated_at FROM verifications WHERE session_id = ? ORDER BY updated_at ASC",
            (session_id,),
        ).fetchall()
    return [
        {
            "session_id": r["session_id"],
            "package": r["package"],
            "status": r["status"],
            "notes": r["notes"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]

