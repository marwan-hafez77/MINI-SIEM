"""SQLite persistence layer, CRUD helpers, and hardened read-only SQL runner for Mini SIEM."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
ALLOWED_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ALLOWED_ALERT_STATUSES = (
    "OPEN",
    "INVESTIGATING",
    "CONTAINED",
    "RESOLVED",
    "FALSE_POSITIVE",
)
ALLOWED_RULE_FIELDS = ("raw_log", "event_type", "source_ip", "dest_ip", "username", "hostname", "dest_port")

_FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|LOAD_EXTENSION|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|TRIGGER|VIEW|INDEX)\b",
    re.IGNORECASE,
)

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_code": "RULE-001",
        "name": "SSH Brute Force Attempt",
        "description": "Triggers when 3 or more failed authentication events occur from the same source IP within 5 minutes.",
        "severity": "HIGH",
        "event_type": "AUTH_FAIL",
        "field": "raw_log",
        "pattern": r"(Failed password|authentication failure|Invalid user|EventID=4625|logon failure)",
        "threshold_count": 3,
        "window_seconds": 300,
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "author": "system",
    },
    {
        "rule_code": "RULE-002",
        "name": "SQL Injection Probe",
        "description": "Detects common SQL injection operators and keywords in HTTP requests or raw logs.",
        "severity": "HIGH",
        "event_type": "HTTP_REQUEST",
        "field": "raw_log",
        "pattern": r"(?i)(union(\s|%20)+select|or(\s|%20)+1=1|sleep\(|benchmark\(|information_schema|;--|'--|%27--)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "author": "system",
    },
    {
        "rule_code": "RULE-003",
        "name": "Path Traversal & Sensitive File Probe",
        "description": "Detects directory traversal sequences and probes for sensitive system or web config files.",
        "severity": "MEDIUM",
        "event_type": "HTTP_REQUEST",
        "field": "raw_log",
        "pattern": r"(?i)(\.\./\.\./|%2e%2e%2f|/etc/passwd|/etc/shadow|wp-config\.php|\.git/config)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1083",
        "author": "system",
    },
    {
        "rule_code": "RULE-004",
        "name": "Obfuscated Shell / Base64 Pipe Execution",
        "description": "Detects piped downloaders and Base64 decode-to-shell patterns used by staged droppers.",
        "severity": "CRITICAL",
        "event_type": "PROCESS_EXEC",
        "field": "raw_log",
        "pattern": r"(?i)(base64\s+(-d|--decode)\s*\|\s*(ba)?sh|(curl|wget)\s+[^\n]*\|\s*(ba)?sh)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.004",
        "author": "system",
    },
    {
        "rule_code": "RULE-005",
        "name": "Encoded PowerShell Execution",
        "description": "Detects hidden or Base64-encoded PowerShell execution cradles.",
        "severity": "CRITICAL",
        "event_type": "PROCESS_EXEC",
        "field": "raw_log",
        "pattern": r"(?i)powershell(\.exe)?.*(-enc|-encodedcommand|-w\s+hidden|invoke-expression|\biex\b)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.001",
        "author": "system",
    },
    {
        "rule_code": "RULE-006",
        "name": "Privilege Escalation / Sudo Failure Burst",
        "description": "Detects unauthorized sudo attempts or privilege escalation binary usage.",
        "severity": "HIGH",
        "event_type": None,
        "field": "raw_log",
        "pattern": r"(?i)(user NOT in sudoers|sudo:.*authentication failure|chmod\s+\+s\s+|pkexec\s+)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548",
        "author": "system",
    },
    {
        "rule_code": "RULE-007",
        "name": "Port Scan / Rapid Firewall Denials",
        "description": "Triggers when a source IP accumulates 5 or more firewall deny/probe events within 2 minutes.",
        "severity": "MEDIUM",
        "event_type": "NETWORK_CONN",
        "field": "raw_log",
        "pattern": r"(?i)(DENY|DROP|BLOCK|SYN_SCAN|nmap|masscan|lateral_probe)",
        "threshold_count": 5,
        "window_seconds": 120,
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1046",
        "author": "system",
    },
    {
        "rule_code": "RULE-008",
        "name": "Suspicious Security Scanner User-Agent",
        "description": "Detects automated vulnerability scanners such as sqlmap, nuclei, nikto, or gobuster.",
        "severity": "MEDIUM",
        "event_type": "HTTP_REQUEST",
        "field": "raw_log",
        "pattern": r"(?i)(sqlmap|nuclei|nikto|gobuster|ffuf|dirbuster|wpscan)",
        "threshold_count": 1,
        "window_seconds": 300,
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1595.002",
        "author": "system",
    },
]

DEFAULT_HONEYPOTS: list[dict[str, str]] = [
    {
        "name": "Decoy Finance DB Host",
        "trap_type": "IP_DECOY",
        "indicator": "10.0.99.250",
        "description": "Unlisted decoy PostgreSQL endpoint; any traffic indicates internal reconnaissance or lateral movement.",
    },
    {
        "name": "Metasploit C2 Trap Port",
        "trap_type": "PORT_TRAP",
        "indicator": "4444",
        "description": "Outbound or inbound traffic on port 4444 triggers immediate high-fidelity C2 alert.",
    },
    {
        "name": "Canary Backup Admin Account",
        "trap_type": "CANARY_USER",
        "indicator": "svc_backup_admin",
        "description": "Disabled bait service account; any login attempt signals credential harvesting or spraying.",
    },
    {
        "name": "Canary Shadow Backup File",
        "trap_type": "CANARY_FILE",
        "indicator": "/etc/shadow.bak",
        "description": "Honeytoken file placed on servers to detect credential discovery or ransomware tampering.",
    },
    {
        "name": "Honey Env Config Endpoint",
        "trap_type": "HONEY_URL",
        "indicator": "/.env.production",
        "description": "Deceptive web route monitoring for automated secret harvesting and reconnaissance.",
    },
]


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted in ISO-8601."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_db_path(db_path: str | Path | None = None) -> str:
    """Resolve database path relative to project root unless absolute or :memory:."""
    raw = db_path or os.getenv("SIEM_DB_PATH") or "siem.db"
    raw_str = str(raw)
    if raw_str == ":memory:" or raw_str.startswith("file:"):
        return raw_str
    path = Path(raw_str)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with row access and safe pragmas."""
    resolved = resolve_db_path(db_path)
    conn = sqlite3.connect(resolved, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    if resolved != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(db_path: str | Path | None = None) -> str:
    """Initialize SQLite schema and seed default rules and honeypots idempotently."""
    resolved = resolve_db_path(db_path)
    with get_connection(resolved) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                dest_ip TEXT,
                dest_port INTEGER DEFAULT 0,
                protocol TEXT DEFAULT 'TCP',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                username TEXT,
                hostname TEXT,
                action TEXT DEFAULT 'ALLOW',
                source_feed TEXT DEFAULT 'manual',
                raw_log TEXT NOT NULL,
                enrichment_json TEXT DEFAULT '{}',
                mitre_tactic TEXT,
                mitre_technique TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs(source_ip);
            CREATE INDEX IF NOT EXISTS idx_logs_event_type ON logs(event_type);
            CREATE INDEX IF NOT EXISTS idx_logs_severity ON logs(severity);

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                rule_id TEXT,
                rule_name TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                source_ip TEXT,
                dest_ip TEXT,
                username TEXT,
                hostname TEXT,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                description TEXT NOT NULL,
                matched_log_ids TEXT DEFAULT '[]',
                confidence REAL DEFAULT 0.85,
                analyst_notes TEXT DEFAULT '',
                ai_triage_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);

            CREATE TABLE IF NOT EXISTS rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                severity TEXT NOT NULL,
                event_type TEXT,
                pattern TEXT NOT NULL,
                field TEXT NOT NULL DEFAULT 'raw_log',
                threshold_count INTEGER NOT NULL DEFAULT 1,
                window_seconds INTEGER NOT NULL DEFAULT 300,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                author TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS honeypots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                trap_type TEXT NOT NULL,
                indicator TEXT NOT NULL,
                description TEXT DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at TEXT
            );

            CREATE TABLE IF NOT EXISTS purple_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                scenario_name TEXT NOT NULL,
                mode TEXT NOT NULL,
                source_mode TEXT NOT NULL,
                summary TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS response_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_type TEXT NOT NULL,
                target_value TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT DEFAULT '',
                alert_id INTEGER,
                created_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
            );
            """
        )

        now = utc_now_iso()
        for rule in DEFAULT_RULES:
            conn.execute(
                """
                INSERT OR IGNORE INTO rules (
                    rule_code, name, description, severity, event_type,
                    pattern, field, threshold_count, window_seconds,
                    mitre_tactic, mitre_technique, enabled, author, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    rule["rule_code"],
                    rule["name"],
                    rule["description"],
                    rule["severity"],
                    rule["event_type"],
                    rule["pattern"],
                    rule["field"],
                    rule["threshold_count"],
                    rule["window_seconds"],
                    rule["mitre_tactic"],
                    rule["mitre_technique"],
                    rule["author"],
                    now,
                ),
            )

        for hp in DEFAULT_HONEYPOTS:
            conn.execute(
                """
                INSERT OR IGNORE INTO honeypots (
                    name, trap_type, indicator, description, enabled, hit_count
                ) VALUES (?, ?, ?, ?, 1, 0)
                """,
                (hp["name"], hp["trap_type"], hp["indicator"], hp["description"]),
            )
        conn.commit()
    return resolved


def insert_log(conn: sqlite3.Connection, event: dict[str, Any], commit: bool = True) -> int:
    """Insert a normalized log event and return its row ID."""
    now = utc_now_iso()
    enrichment = event.get("enrichment", {})
    if isinstance(enrichment, str):
        enrichment_json = enrichment
    else:
        enrichment_json = json.dumps(enrichment, ensure_ascii=False)

    severity = str(event.get("severity") or "LOW").upper()
    if severity not in ALLOWED_SEVERITIES:
        severity = "LOW"

    cur = conn.execute(
        """
        INSERT INTO logs (
            timestamp, source_ip, dest_ip, dest_port, protocol,
            event_type, severity, username, hostname, action,
            source_feed, raw_log, enrichment_json, mitre_tactic,
            mitre_technique, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.get("timestamp") or now,
            event.get("source_ip") or "",
            event.get("dest_ip") or "",
            int(event.get("dest_port") or 0),
            str(event.get("protocol") or "TCP").upper(),
            str(event.get("event_type") or "SYSLOG").upper(),
            severity,
            event.get("username") or "",
            event.get("hostname") or "",
            str(event.get("action") or "ALLOW").upper(),
            event.get("source_feed") or "manual",
            str(event.get("raw_log") or ""),
            enrichment_json,
            event.get("mitre_tactic") or "",
            event.get("mitre_technique") or "",
            now,
        ),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def get_logs(
    conn: sqlite3.Connection,
    limit: int = 250,
    severities: list[str] | None = None,
    event_types: list[str] | None = None,
    source_ip: str | None = None,
    search_text: str | None = None,
    source_feed: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch filtered log events safely with parameterized SQL."""
    clauses: list[str] = []
    params: list[Any] = []

    if severities:
        clean_sevs = [s.upper() for s in severities if s.upper() in ALLOWED_SEVERITIES]
        if clean_sevs:
            placeholders = ",".join("?" for _ in clean_sevs)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(clean_sevs)

    if event_types:
        clean_types = [t.upper() for t in event_types if t]
        if clean_types:
            placeholders = ",".join("?" for _ in clean_types)
            clauses.append(f"event_type IN ({placeholders})")
            params.extend(clean_types)

    if source_ip and source_ip.strip():
        clauses.append("(source_ip LIKE ? OR dest_ip LIKE ?)")
        ip_term = f"%{source_ip.strip()}%"
        params.extend([ip_term, ip_term])

    if source_feed and source_feed != "ALL":
        clauses.append("source_feed = ?")
        params.append(source_feed)

    if search_text and search_text.strip():
        clauses.append("(raw_log LIKE ? OR username LIKE ? OR hostname LIKE ?)")
        term = f"%{search_text.strip()}%"
        params.extend([term, term, term])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit), 5000)))
    rows = conn.execute(
        f"SELECT * FROM logs {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def insert_alert(conn: sqlite3.Connection, alert: dict[str, Any], commit: bool = True) -> int:
    """Insert a security alert and return its row ID."""
    now = utc_now_iso()
    severity = str(alert.get("severity") or "MEDIUM").upper()
    if severity not in ALLOWED_SEVERITIES:
        severity = "MEDIUM"

    matched_ids = alert.get("matched_log_ids", [])
    if not isinstance(matched_ids, str):
        matched_ids = json.dumps(matched_ids)

    cur = conn.execute(
        """
        INSERT INTO alerts (
            created_at, rule_id, rule_name, alert_type, severity, status,
            source_ip, dest_ip, username, hostname, mitre_tactic,
            mitre_technique, description, matched_log_ids, confidence,
            analyst_notes, ai_triage_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert.get("created_at") or now,
            alert.get("rule_id") or "",
            alert["rule_name"],
            alert.get("alert_type") or "RULE_MATCH",
            severity,
            alert.get("status") or "OPEN",
            alert.get("source_ip") or "",
            alert.get("dest_ip") or "",
            alert.get("username") or "",
            alert.get("hostname") or "",
            alert.get("mitre_tactic") or "",
            alert.get("mitre_technique") or "",
            alert["description"],
            matched_ids,
            float(alert.get("confidence", 0.85)),
            alert.get("analyst_notes") or "",
            alert.get("ai_triage_json"),
        ),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def get_alerts(
    conn: sqlite3.Connection,
    statuses: list[str] | None = None,
    severities: list[str] | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Query alerts ordered newest-first with optional status and severity filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if statuses:
        clean_statuses = [s.upper() for s in statuses if s.upper() in ALLOWED_ALERT_STATUSES]
        if clean_statuses:
            placeholders = ",".join("?" for _ in clean_statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(clean_statuses)

    if severities:
        clean_sevs = [s.upper() for s in severities if s.upper() in ALLOWED_SEVERITIES]
        if clean_sevs:
            placeholders = ",".join("?" for _ in clean_sevs)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(clean_sevs)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit), 2000)))
    rows = conn.execute(
        f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?",
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_alert_by_id(conn: sqlite3.Connection, alert_id: int) -> dict[str, Any] | None:
    """Return a single alert dict by ID."""
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
    return dict(row) if row else None


def get_logs_by_ids(conn: sqlite3.Connection, log_ids: list[int]) -> list[dict[str, Any]]:
    """Fetch log records matching a list of integer IDs."""
    clean_ids = [int(x) for x in log_ids if isinstance(x, (int, str)) and str(x).isdigit()]
    if not clean_ids:
        return []
    placeholders = ",".join("?" for _ in clean_ids)
    rows = conn.execute(
        f"SELECT * FROM logs WHERE id IN ({placeholders}) ORDER BY timestamp ASC, id ASC",
        clean_ids,
    ).fetchall()
    return [dict(r) for r in rows]


def update_alert(
    conn: sqlite3.Connection,
    alert_id: int,
    status: str | None = None,
    analyst_notes: str | None = None,
    ai_triage: dict[str, Any] | None = None,
) -> None:
    """Update status, analyst notes, or cached AI triage JSON for an alert."""
    updates: list[str] = []
    params: list[Any] = []
    if status is not None and status.upper() in ALLOWED_ALERT_STATUSES:
        updates.append("status = ?")
        params.append(status.upper())
    if analyst_notes is not None:
        updates.append("analyst_notes = ?")
        params.append(analyst_notes)
    if ai_triage is not None:
        updates.append("ai_triage_json = ?")
        params.append(json.dumps(ai_triage, ensure_ascii=False))
    if not updates:
        return
    params.append(int(alert_id))
    conn.execute(f"UPDATE alerts SET {', '.join(updates)} WHERE id = ?", params)
    conn.commit()


def get_rules(conn: sqlite3.Connection, enabled_only: bool = False) -> list[dict[str, Any]]:
    """List detection rules."""
    sql = "SELECT * FROM rules"
    if enabled_only:
        sql += " WHERE enabled = 1"
    sql += " ORDER BY id ASC"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def upsert_rule(conn: sqlite3.Connection, rule: dict[str, Any]) -> int:
    """Insert or update a detection rule after validating its regex pattern."""
    pattern = str(rule["pattern"])
    re.compile(pattern)  # Raises re.error if invalid

    severity = str(rule.get("severity") or "MEDIUM").upper()
    if severity not in ALLOWED_SEVERITIES:
        severity = "MEDIUM"

    field = str(rule.get("field") or "raw_log")
    if field not in ALLOWED_RULE_FIELDS:
        field = "raw_log"

    event_type = rule.get("event_type")
    if event_type:
        event_type = str(event_type).upper()
    else:
        event_type = None

    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO rules (
            rule_code, name, description, severity, event_type, pattern,
            field, threshold_count, window_seconds, mitre_tactic,
            mitre_technique, enabled, author, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(rule_code) DO UPDATE SET
            name = excluded.name,
            description = excluded.description,
            severity = excluded.severity,
            event_type = excluded.event_type,
            pattern = excluded.pattern,
            field = excluded.field,
            threshold_count = excluded.threshold_count,
            window_seconds = excluded.window_seconds,
            mitre_tactic = excluded.mitre_tactic,
            mitre_technique = excluded.mitre_technique,
            enabled = excluded.enabled,
            author = excluded.author
        """,
        (
            str(rule["rule_code"]).strip(),
            str(rule["name"]).strip(),
            str(rule.get("description") or ""),
            severity,
            event_type,
            pattern,
            field,
            max(1, int(rule.get("threshold_count") or 1)),
            max(10, int(rule.get("window_seconds") or 300)),
            rule.get("mitre_tactic") or "",
            rule.get("mitre_technique") or "",
            1 if rule.get("enabled", True) else 0,
            rule.get("author") or "analyst",
            now,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM rules WHERE rule_code = ?", (str(rule["rule_code"]).strip(),)).fetchone()
    return int(row["id"])


def toggle_rule(conn: sqlite3.Connection, rule_id: int, enabled: bool) -> None:
    """Enable or disable a detection rule."""
    conn.execute("UPDATE rules SET enabled = ? WHERE id = ?", (1 if enabled else 0, int(rule_id)))
    conn.commit()


def delete_rule(conn: sqlite3.Connection, rule_id: int) -> None:
    """Delete a rule by ID."""
    conn.execute("DELETE FROM rules WHERE id = ?", (int(rule_id),))
    conn.commit()


def get_honeypots(conn: sqlite3.Connection, enabled_only: bool = False) -> list[dict[str, Any]]:
    """Return configured honeypot and canary traps."""
    sql = "SELECT * FROM honeypots"
    if enabled_only:
        sql += " WHERE enabled = 1"
    sql += " ORDER BY id ASC"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def add_honeypot(
    conn: sqlite3.Connection,
    name: str,
    trap_type: str,
    indicator: str,
    description: str = "",
) -> int:
    """Add or update a honeypot trap."""
    conn.execute(
        """
        INSERT INTO honeypots (name, trap_type, indicator, description, enabled, hit_count)
        VALUES (?, ?, ?, ?, 1, 0)
        ON CONFLICT(name) DO UPDATE SET
            trap_type = excluded.trap_type,
            indicator = excluded.indicator,
            description = excluded.description
        """,
        (name.strip(), trap_type.upper(), indicator.strip(), description.strip()),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM honeypots WHERE name = ?", (name.strip(),)).fetchone()
    return int(row["id"])


def toggle_honeypot(conn: sqlite3.Connection, honeypot_id: int, enabled: bool) -> None:
    """Toggle a honeypot trap active status."""
    conn.execute("UPDATE honeypots SET enabled = ? WHERE id = ?", (1 if enabled else 0, int(honeypot_id)))
    conn.commit()


def record_honeypot_hit(conn: sqlite3.Connection, honeypot_id: int, commit: bool = True) -> None:
    """Increment hit counter and update last_hit_at for a triggered honeypot."""
    conn.execute(
        "UPDATE honeypots SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?",
        (utc_now_iso(), int(honeypot_id)),
    )
    if commit:
        conn.commit()


def add_response_action(
    conn: sqlite3.Connection,
    target_type: str,
    target_value: str,
    action: str,
    reason: str = "",
    alert_id: int | None = None,
) -> int:
    """Record an active SOC containment/response action."""
    cur = conn.execute(
        """
        INSERT INTO response_actions (target_type, target_value, action, reason, alert_id, created_at, active)
        VALUES (?, ?, ?, ?, ?, ?, 1)
        """,
        (
            target_type.upper(),
            target_value.strip(),
            action.upper(),
            reason.strip(),
            alert_id,
            utc_now_iso(),
        ),
    )
    if alert_id is not None:
        conn.execute("UPDATE alerts SET status = 'CONTAINED' WHERE id = ? AND status IN ('OPEN', 'INVESTIGATING')", (int(alert_id),))
    conn.commit()
    return int(cur.lastrowid)


def get_response_actions(conn: sqlite3.Connection, active_only: bool = False) -> list[dict[str, Any]]:
    """Retrieve SOC containment/response actions."""
    sql = "SELECT * FROM response_actions"
    if active_only:
        sql += " WHERE active = 1"
    sql += " ORDER BY id DESC"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def is_ip_blocked(conn: sqlite3.Connection, ip: str) -> bool:
    """Check if an IP currently has an active block containment action."""
    if not ip:
        return False
    row = conn.execute(
        "SELECT 1 FROM response_actions WHERE target_type = 'IP' AND target_value = ? AND active = 1 LIMIT 1",
        (ip.strip(),),
    ).fetchone()
    return row is not None


def save_purple_report(
    conn: sqlite3.Connection,
    scenario_name: str,
    mode: str,
    source_mode: str,
    summary: str,
    payload: dict[str, Any],
) -> int:
    """Persist an AI Red/Blue/Purple/De-obfuscation report."""
    cur = conn.execute(
        """
        INSERT INTO purple_reports (created_at, scenario_name, mode, source_mode, summary, payload_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now_iso(),
            scenario_name,
            mode.upper(),
            source_mode.upper(),
            summary,
            json.dumps(payload, ensure_ascii=False),
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_purple_reports(conn: sqlite3.Connection, limit: int = 25) -> list[dict[str, Any]]:
    """List saved AI/Purple Team reports."""
    rows = conn.execute(
        "SELECT * FROM purple_reports ORDER BY id DESC LIMIT ?",
        (max(1, min(int(limit), 200)),),
    ).fetchall()
    return [dict(r) for r in rows]


def get_dashboard_metrics(conn: sqlite3.Connection) -> dict[str, Any]:
    """Compute top-level KPI metrics for the SOC overview."""
    total_logs = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status IN ('OPEN', 'INVESTIGATING')").fetchone()[0]
    critical_high = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE severity IN ('CRITICAL', 'HIGH') AND status IN ('OPEN', 'INVESTIGATING')"
    ).fetchone()[0]
    honeypot_hits = conn.execute("SELECT COALESCE(SUM(hit_count), 0) FROM honeypots").fetchone()[0]
    active_blocks = conn.execute("SELECT COUNT(*) FROM response_actions WHERE active = 1").fetchone()[0]
    enabled_rules = conn.execute("SELECT COUNT(*) FROM rules WHERE enabled = 1").fetchone()[0]
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    return {
        "total_logs": int(total_logs),
        "total_alerts": int(total_alerts),
        "open_alerts": int(open_alerts),
        "critical_high": int(critical_high),
        "honeypot_hits": int(honeypot_hits),
        "active_blocks": int(active_blocks),
        "enabled_rules": int(enabled_rules),
    }


def reset_siem_data(conn: sqlite3.Connection, keep_custom_rules: bool = True) -> None:
    """Clear logs, alerts, response actions, and reset honeypot hit counters."""
    conn.execute("DELETE FROM response_actions")
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM logs")
    conn.execute("DELETE FROM purple_reports")
    conn.execute("UPDATE honeypots SET hit_count = 0, last_hit_at = NULL")
    if not keep_custom_rules:
        conn.execute("DELETE FROM rules WHERE author != 'system'")
    conn.commit()


def _strip_sql_comments_and_strings(sql: str) -> tuple[str, str]:
    """Return (comment_free_sql, sql_without_comments_or_literals) for safe inspection."""
    out_chars: list[str] = []
    n = len(sql)
    i = 0
    in_single = False
    in_double = False
    stripped_literals: list[str] = []

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if not in_single and not in_double:
            if ch == "-" and nxt == "-":
                while i < n and sql[i] != "\n":
                    i += 1
                out_chars.append(" ")
                stripped_literals.append(" ")
                continue
            if ch == "/" and nxt == "*":
                i += 2
                while i < n - 1 and not (sql[i] == "*" and sql[i + 1] == "/"):
                    i += 1
                i += 2
                out_chars.append(" ")
                stripped_literals.append(" ")
                continue

        if ch == "'" and not in_double:
            out_chars.append(ch)
            if in_single and nxt == "'":
                out_chars.append(nxt)
                i += 2
                continue
            in_single = not in_single
            stripped_literals.append(" ")
            i += 1
            continue

        if ch == '"' and not in_single:
            out_chars.append(ch)
            if in_double and nxt == '"':
                out_chars.append(nxt)
                i += 2
                continue
            in_double = not in_double
            stripped_literals.append(" ")
            i += 1
            continue

        out_chars.append(ch)
        stripped_literals.append(" " if (in_single or in_double) else ch)
        i += 1

    return "".join(out_chars).strip(), "".join(stripped_literals).strip()


def validate_readonly_sql(sql: str) -> str:
    """Validate that SQL is a single read-only SELECT/WITH query and return cleaned SQL."""
    if not sql or not sql.strip():
        raise ValueError("SQL query cannot be empty.")

    cleaned, skeleton = _strip_sql_comments_and_strings(sql)
    cleaned = cleaned.rstrip().rstrip(";").strip()
    skeleton = skeleton.rstrip().rstrip(";").strip()

    if not cleaned:
        raise ValueError("SQL query cannot be empty after stripping comments.")
    if ";" in skeleton:
        raise ValueError("Multiple SQL statements are not permitted.")

    first_token_match = re.match(r"^\s*([A-Za-z_]+)", skeleton)
    if not first_token_match:
        raise ValueError("Unable to parse SQL statement.")
    first_token = first_token_match.group(1).upper()
    if first_token not in ("SELECT", "WITH"):
        raise ValueError(f"Only SELECT/WITH read-only queries are permitted (got {first_token}).")

    forbidden = _FORBIDDEN_SQL_KEYWORDS.search(skeleton)
    if forbidden:
        raise ValueError(f"Forbidden SQL keyword detected: {forbidden.group(1).upper()}")

    return cleaned


def _readonly_authorizer(
    action_code: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger_name: str | None,
) -> int:
    """SQLite C-level authorizer allowing only SELECT/READ/FUNCTION opcodes."""
    if action_code in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def run_readonly_query(
    db_path: str | Path | None,
    sql: str,
    max_rows: int = 200,
    params: tuple[Any, ...] | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a validated read-only SQLite SELECT query with authorizer & step cap."""
    cleaned_sql = validate_readonly_sql(sql)
    resolved = resolve_db_path(db_path)

    if resolved == ":memory:":
        raise ValueError("run_readonly_query requires a file-backed database path or connection.")

    uri = f"file:{Path(resolved).resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    steps = 0

    def _progress_guard() -> int:
        nonlocal steps
        steps += 1
        return 1 if steps > 2000 else 0  # Abort if > 2000 * 1000 VM ops

    try:
        conn.row_factory = sqlite3.Row
        conn.set_authorizer(_readonly_authorizer)
        conn.set_progress_handler(_progress_guard, 1000)

        cur = conn.execute(cleaned_sql, params or ())
        columns = [desc[0] for desc in cur.description] if cur.description else []
        fetched = cur.fetchmany(max_rows + 1)
        truncated = len(fetched) > max_rows
        rows = [dict(r) for r in fetched[:max_rows]]
        return {
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": truncated,
            "executed_sql": cleaned_sql,
        }
    finally:
        conn.close()


def get_schema_summary() -> str:
    """Return concise SQLite schema description for NL2SQL prompting."""
    return """
SQLite SIEM Schema:
1. logs (id, timestamp, source_ip, dest_ip, dest_port, protocol, event_type, severity, username, hostname, action, source_feed, raw_log, enrichment_json, mitre_tactic, mitre_technique, created_at)
   - severity values: 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
   - event_type values: 'AUTH_FAIL', 'AUTH_SUCCESS', 'HTTP_REQUEST', 'PROCESS_EXEC', 'DNS_QUERY', 'FILE_ACCESS', 'NETWORK_CONN', 'SYSLOG', 'HONEYPOT_HIT'
2. alerts (id, created_at, rule_id, rule_name, alert_type, severity, status, source_ip, dest_ip, username, hostname, mitre_tactic, mitre_technique, description, matched_log_ids, confidence, analyst_notes, ai_triage_json)
   - alert_type values: 'RULE_MATCH', 'CORRELATION', 'ANOMALY', 'HONEYPOT', 'AI_RED_TEAM'
   - status values: 'OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'
3. rules (id, rule_code, name, description, severity, event_type, pattern, field, threshold_count, window_seconds, mitre_tactic, mitre_technique, enabled, author, created_at)
4. honeypots (id, name, trap_type, indicator, description, enabled, hit_count, last_hit_at)
5. response_actions (id, target_type, target_value, action, reason, alert_id, created_at, active)
6. purple_reports (id, created_at, scenario_name, mode, source_mode, summary, payload_json)
""".strip()
