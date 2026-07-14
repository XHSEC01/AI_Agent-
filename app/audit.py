"""封禁操作审计日志（SQLite）。"""
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from app.config import get_audit_config

ROOT_DIR = Path(__file__).resolve().parent.parent


def _db_path() -> Path:
    cfg = get_audit_config()
    rel = cfg.get("db_path", "data/audit.db")
    path = Path(rel)
    if not path.is_absolute():
        path = ROOT_DIR / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    return conn


def init_audit_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS block_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                operator TEXT NOT NULL,
                client_ip TEXT,
                action TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                environment TEXT NOT NULL,
                success INTEGER NOT NULL,
                detail TEXT
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_block_audit_created ON block_audit(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_block_audit_operator ON block_audit(operator)"
        )
        conn.commit()


def record_block(
    operator: str,
    target_ip: str,
    environment: str,
    success: bool,
    action: str = "block_ip",
    client_ip: str = "",
    detail: Optional[dict] = None,
) -> int:
    init_audit_db()
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO block_audit
            (created_at, operator, client_ip, action, target_ip, environment, success, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                operator,
                client_ip,
                action,
                target_ip,
                environment,
                1 if success else 0,
                json.dumps(detail or {}, ensure_ascii=False),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_block_records(limit: int = 50, operator: str = "") -> List[dict]:
    init_audit_db()
    limit = max(1, min(limit, 200))
    query = "SELECT * FROM block_audit"
    params: list = []
    if operator.strip():
        query += " WHERE operator = ?"
        params.append(operator.strip())
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with _connect() as conn:
        rows = conn.execute(query, params).fetchall()

    return [
        {
            "id": row["id"],
            "时间": row["created_at"],
            "操作人": row["operator"],
            "来源IP": row["client_ip"] or "",
            "动作": row["action"],
            "封禁IP": row["target_ip"],
            "环境": row["environment"],
            "成功": bool(row["success"]),
            "详情": json.loads(row["detail"] or "{}"),
        }
        for row in rows
    ]
