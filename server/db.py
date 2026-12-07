import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

_LOCK = threading.RLock()


def _now() -> float:
    return time.time()


def connect(db_path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(db_path), exist_ok=True) if os.path.dirname(db_path) else None
    conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, col: str, decl: str) -> None:
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def init_db(conn: sqlite3.Connection) -> None:
    with _LOCK:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS operators (
                name TEXT PRIMARY KEY,
                token TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'operator',
                created_at REAL,
                disabled INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                hostname TEXT,
                username TEXT,
                os TEXT,
                arch TEXT,
                pid INTEGER,
                proc_name TEXT,
                internal_ip TEXT,
                external_ip TEXT,
                sleep INTEGER DEFAULT 5,
                jitter INTEGER DEFAULT 20,
                first_seen REAL,
                last_seen REAL,
                status TEXT DEFAULT 'active',
                note TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                type TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at REAL,
                dispatched_at REAL,
                completed_at REAL,
                operator TEXT DEFAULT '',
                FOREIGN KEY(agent_id) REFERENCES agents(id)
            );

            CREATE TABLE IF NOT EXISTS results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                agent_id TEXT NOT NULL,
                output TEXT,
                error TEXT,
                created_at REAL,
                FOREIGN KEY(task_id) REFERENCES tasks(id),
                FOREIGN KEY(agent_id) REFERENCES agents(id)
            );

            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                actor TEXT,
                action TEXT,
                detail TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_tasks_agent_status ON tasks(agent_id, status);
            CREATE INDEX IF NOT EXISTS idx_results_task ON results(task_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
            """
        )
        # migrations for existing DBs
        for col, decl in [
            ("note", "TEXT DEFAULT ''"),
            ("tags", "TEXT DEFAULT ''"),
            ("kill_date", "TEXT DEFAULT ''"),
            ("last_ip", "TEXT DEFAULT ''"),
            ("build_id", "TEXT DEFAULT ''"),
        ]:
            _ensure_column(conn, "agents", col, decl)
        _ensure_column(conn, "tasks", "error", "TEXT DEFAULT ''")


def meta_get(conn: sqlite3.Connection, key: str) -> Optional[str]:
    with _LOCK:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None


def meta_set(conn: sqlite3.Connection, key: str, value: str) -> None:
    with _LOCK:
        conn.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )


def audit(conn: sqlite3.Connection, actor: str, action: str, detail: str = "") -> None:
    with _LOCK:
        conn.execute(
            "INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
            (_now(), actor, action, detail),
        )


def list_audit(conn: sqlite3.Connection, limit: int = 200) -> List[Dict[str, Any]]:
    with _LOCK:
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


# ---- operators ----

def upsert_operator(conn: sqlite3.Connection, name: str, token: str, role: str = "operator") -> None:
    with _LOCK:
        conn.execute(
            """INSERT INTO operators(name,token,role,created_at,disabled) VALUES(?,?,?,?,0)
               ON CONFLICT(name) DO UPDATE SET token=excluded.token, role=excluded.role, disabled=0""",
            (name, token, role, _now()),
        )


def get_operator_by_token(conn: sqlite3.Connection, token: str) -> Optional[Dict[str, Any]]:
    with _LOCK:
        row = conn.execute("SELECT * FROM operators WHERE token=? AND disabled=0", (token,)).fetchone()
        return dict(row) if row else None


def list_operators(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    with _LOCK:
        rows = conn.execute("SELECT name,role,created_at,disabled FROM operators ORDER BY name").fetchall()
        return [dict(r) for r in rows]


# ---- agents ----

def upsert_agent(conn: sqlite3.Connection, agent_id: str, info: Dict[str, Any], remote_ip: str) -> None:
    with _LOCK:
        existing = conn.execute("SELECT id FROM agents WHERE id=?", (agent_id,)).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE agents SET hostname=?, username=?, os=?, arch=?, pid=?, proc_name=?,
                    internal_ip=?, external_ip=?, last_ip=?, sleep=?, jitter=?, last_seen=?, status='active',
                    build_id=?
                WHERE id=?
                """,
                (
                    info.get("hostname"), info.get("username"), info.get("os"), info.get("arch"),
                    info.get("pid"), info.get("proc_name"), info.get("internal_ip"), remote_ip, remote_ip,
                    info.get("sleep", 5), info.get("jitter", 20), _now(), info.get("build_id", ""), agent_id,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO agents(id,hostname,username,os,arch,pid,proc_name,internal_ip,external_ip,last_ip,sleep,jitter,first_seen,last_seen,status,build_id)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    agent_id, info.get("hostname"), info.get("username"), info.get("os"), info.get("arch"),
                    info.get("pid"), info.get("proc_name"), info.get("internal_ip"), remote_ip, remote_ip,
                    info.get("sleep", 5), info.get("jitter", 20), _now(), _now(), "active", info.get("build_id", ""),
                ),
            )


def touch_agent(conn: sqlite3.Connection, agent_id: str, remote_ip: str) -> None:
    with _LOCK:
        conn.execute(
            "UPDATE agents SET last_seen=?, external_ip=?, last_ip=?, status='active' WHERE id=?",
            (_now(), remote_ip, remote_ip, agent_id),
        )


def list_agents(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    with _LOCK:
        rows = conn.execute("SELECT * FROM agents ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]


def get_agent(conn: sqlite3.Connection, agent_id: str) -> Optional[Dict[str, Any]]:
    with _LOCK:
        row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return dict(row) if row else None


def set_agent_note(conn: sqlite3.Connection, agent_id: str, note: str) -> None:
    with _LOCK:
        conn.execute("UPDATE agents SET note=? WHERE id=?", (note, agent_id))


def set_agent_tags(conn: sqlite3.Connection, agent_id: str, tags: str) -> None:
    with _LOCK:
        conn.execute("UPDATE agents SET tags=? WHERE id=?", (tags, agent_id))


def mark_agent_status(conn: sqlite3.Connection, agent_id: str, status: str) -> None:
    with _LOCK:
        conn.execute("UPDATE agents SET status=? WHERE id=?", (status, agent_id))


# ---- tasks ----

def add_task(conn: sqlite3.Connection, agent_id: str, task_type: str, payload: Dict[str, Any], operator: str = "operator") -> int:
    with _LOCK:
        cur = conn.execute(
            "INSERT INTO tasks(agent_id,type,payload,status,created_at,operator) VALUES(?,?,?,?,?,?)",
            (agent_id, task_type, json.dumps(payload), "pending", _now(), operator),
        )
        return int(cur.lastrowid)


def pop_pending_tasks(conn: sqlite3.Connection, agent_id: str, limit: int = 20) -> List[Dict[str, Any]]:
    with _LOCK:
        rows = conn.execute(
            "SELECT id,type,payload FROM tasks WHERE agent_id=? AND status='pending' ORDER BY id ASC LIMIT ?",
            (agent_id, limit),
        ).fetchall()
        ids = [r["id"] for r in rows]
        if ids:
            qmarks = ",".join("?" for _ in ids)
            conn.execute(
                f"UPDATE tasks SET status='dispatched', dispatched_at=? WHERE id IN ({qmarks})",
                (_now(), *ids),
            )
        out = []
        for r in rows:
            out.append({"id": r["id"], "type": r["type"], "payload": json.loads(r["payload"])})
        return out


def add_result(conn: sqlite3.Connection, task_id: int, agent_id: str, output: str = "", error: str = "") -> int:
    with _LOCK:
        cur = conn.execute(
            "INSERT INTO results(task_id,agent_id,output,error,created_at) VALUES(?,?,?,?,?)",
            (task_id, agent_id, output, error, _now()),
        )
        conn.execute(
            "UPDATE tasks SET status='completed', completed_at=?, error=? WHERE id=?",
            (_now(), error, task_id),
        )
        return int(cur.lastrowid)


def list_tasks(conn: sqlite3.Connection, agent_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    with _LOCK:
        if agent_id:
            rows = conn.execute(
                "SELECT * FROM tasks WHERE agent_id=? ORDER BY id DESC LIMIT ?", (agent_id, limit)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM tasks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_task(conn: sqlite3.Connection, task_id: int) -> Optional[Dict[str, Any]]:
    with _LOCK:
        row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return dict(row) if row else None


def cancel_task(conn: sqlite3.Connection, task_id: int) -> bool:
    with _LOCK:
        cur = conn.execute("UPDATE tasks SET status='cancelled', completed_at=? WHERE id=? AND status='pending'", (_now(), task_id))
        return cur.rowcount > 0


def list_results(conn: sqlite3.Connection, task_id: Optional[int] = None, agent_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    with _LOCK:
        if task_id is not None:
            rows = conn.execute("SELECT * FROM results WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit)).fetchall()
        elif agent_id is not None:
            rows = conn.execute("SELECT * FROM results WHERE agent_id=? ORDER BY id DESC LIMIT ?", (agent_id, limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM results ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
