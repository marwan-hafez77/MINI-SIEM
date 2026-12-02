"""Detection rule engine, event correlation, anomaly detection, honeypots, enrichment & attack graph builder."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from database import (
    get_honeypots,
    get_logs_by_ids,
    get_rules,
    insert_alert,
    insert_log,
    record_honeypot_hit,
    utc_now_iso,
)

_KNOWN_BAD_PREFIXES: dict[str, dict[str, Any]] = {
    "185.220.101.": {"asn": "AS205100 (Tor Exit Node)", "geo": "DE / Tor Exit", "rep": "MALICIOUS", "intel_score": 95},
    "198.51.100.": {"asn": "AS64512 (Bulletproof Hosting)", "geo": "NL / Off-shore", "rep": "MALICIOUS", "intel_score": 92},
    "91.214.124.": {"asn": "AS49505 (Suspicious VPS)", "geo": "RU / Eastern Europe", "rep": "SUSPICIOUS", "intel_score": 88},
    "45.155.205.": {"asn": "AS209588 (Scanner Range)", "geo": "RO / Scanner ASN", "rep": "MALICIOUS", "intel_score": 90},
    "203.0.113.": {"asn": "AS64500 (Simulated C2)", "geo": "SG / Proxy", "rep": "SUSPICIOUS", "intel_score": 82},
}

_CRITICAL_ASSETS = {"prod-db-01", "dc-01", "filesrv-01", "k8s-ctrl-01", "vault-01"}
_HIGH_ASSETS = {"bastion-01", "web-prod-01", "api-gw-01", "auth-gw-01"}
_STANDARD_PORTS = {0, 22, 53, 80, 443, 445, 3306, 5432, 6379, 8080, 8443}


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) to detect encoded payloads and DNS tunneling."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def _classify_ip(ip_str: str) -> str:
    """Classify IP address scope cleanly."""
    if not ip_str:
        return "UNKNOWN"
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "INVALID"
    if ip_obj.is_loopback:
        return "LOOPBACK"
    if str(ip_obj) == "169.254.169.254" or ip_obj.is_link_local:
        return "CLOUD_METADATA_LINK_LOCAL"
    if ip_obj.is_private:
        return "INTERNAL_PRIVATE"
    return "EXTERNAL_PUBLIC"


def _extract_payload_for_entropy(event: dict[str, Any]) -> str:
    """Extract the most informative token (DNS subdomain or command argument) for entropy analysis."""
    raw = str(event.get("raw_log") or "")
    if m_dns := re.search(r"query=([A-Za-z0-9_.-]+)", raw):
        domain = m_dns.group(1)
        return domain.split(".")[0]
    if m_enc := re.search(r"(?:-EncodedCommand|-enc)\s+([A-Za-z0-9+/=]{16,})", raw, re.IGNORECASE):
        return m_enc.group(1)
    if m_b64 := re.search(r"echo\s+([A-Za-z0-9+/=]{16,})", raw):
        return m_b64.group(1)
    if m_cmd := re.search(r'cmd="([^"]+)"', raw):
        return m_cmd.group(1)
    return ""


def enrich_event(event: dict[str, Any]) -> dict[str, Any]:
    """Attach Threat Intel, Geo/ASN, IP scope, Asset Criticality, and Entropy enrichment."""
    src_ip = str(event.get("source_ip") or "")
    dst_ip = str(event.get("dest_ip") or "")
    hostname = str(event.get("hostname") or "").lower()

    src_scope = _classify_ip(src_ip)
    dst_scope = _classify_ip(dst_ip)

    intel = {"asn": "Internal / Corporate", "geo": "Corporate LAN", "rep": "BENIGN", "intel_score": 5}
    for prefix, info in _KNOWN_BAD_PREFIXES.items():
        if src_ip.startswith(prefix) or dst_ip.startswith(prefix):
            intel = dict(info)
            break
    else:
        if src_scope == "EXTERNAL_PUBLIC" or dst_scope == "EXTERNAL_PUBLIC":
            intel = {"asn": "Public ISP / Cloud", "geo": "External Internet", "rep": "NEUTRAL", "intel_score": 25}
        elif dst_scope == "CLOUD_METADATA_LINK_LOCAL" or "169.254.169.254" in str(event.get("raw_log") or ""):
            intel = {"asn": "Cloud IMDSv1", "geo": "Link-Local Metadata", "rep": "HIGH_RISK_TARGET", "intel_score": 85}

    if hostname in _CRITICAL_ASSETS:
        asset_tier = "TIER-0 (CRITICAL)"
    elif hostname in _HIGH_ASSETS:
        asset_tier = "TIER-1 (HIGH)"
    else:
        asset_tier = "TIER-2 (STANDARD)"

    entropy_token = _extract_payload_for_entropy(event)
    entropy = calculate_shannon_entropy(entropy_token)

    enrichment = {
        "source_scope": src_scope,
        "dest_scope": dst_scope,
        "threat_intel": intel,
        "asset_criticality": asset_tier,
        "payload_entropy": entropy,
        "entropy_sample_len": len(entropy_token),
    }

    enriched = dict(event)
    enriched["enrichment"] = enrichment

    # Infer basic MITRE hints if missing
    if not enriched.get("mitre_tactic"):
        raw_lower = str(enriched.get("raw_log") or "").lower()
        etype = str(enriched.get("event_type") or "").upper()
        if etype == "AUTH_FAIL":
            enriched["mitre_tactic"] = "Credential Access"
            enriched["mitre_technique"] = "T1110"
        elif "169.254.169.254" in raw_lower:
            enriched["mitre_tactic"] = "Credential Access"
            enriched["mitre_technique"] = "T1552.005"
        elif "vssadmin" in raw_lower or ".locked" in raw_lower:
            enriched["mitre_tactic"] = "Impact"
            enriched["mitre_technique"] = "T1490"
        elif "encodedcommand" in raw_lower or "base64" in raw_lower:
            enriched["mitre_tactic"] = "Execution"
            enriched["mitre_technique"] = "T1059"
        elif "union" in raw_lower and "select" in raw_lower:
            enriched["mitre_tactic"] = "Initial Access"
            enriched["mitre_technique"] = "T1190"
    return enriched


def _parse_iso(ts: str) -> datetime:
    try:
        clean = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def _append_log_to_existing_open_alert(
    conn: sqlite3.Connection,
    rule_id: str,
    source_ip: str,
    log_id: int,
) -> bool:
    """If an OPEN alert already exists for this rule & source_ip, append log_id to avoid spam."""
    row = conn.execute(
        """
        SELECT id, matched_log_ids FROM alerts
        WHERE rule_id = ? AND COALESCE(source_ip, '') = ? AND status IN ('OPEN', 'INVESTIGATING')
        ORDER BY id DESC LIMIT 1
        """,
        (rule_id, source_ip or ""),
    ).fetchone()
    if not row:
        return False
    try:
        ids = json.loads(row["matched_log_ids"] or "[]")
    except json.JSONDecodeError:
        ids = []
    if log_id not in ids:
        ids.append(log_id)
        conn.execute(
            "UPDATE alerts SET matched_log_ids = ? WHERE id = ?",
            (json.dumps(ids), row["id"]),
        )
    return True


def check_honeypots(
    conn: sqlite3.Connection,
    event: dict[str, Any],
    log_id: int,
    commit: bool = True,
) -> list[int]:
    """Evaluate event against enabled honeypot & canary traps."""
    created_ids: list[int] = []
    traps = get_honeypots(conn, enabled_only=True)
    raw = str(event.get("raw_log") or "")
    raw_lower = raw.lower()
    src_ip = str(event.get("source_ip") or "").strip()
    dst_ip = str(event.get("dest_ip") or "").strip()
    dst_port = str(event.get("dest_port") or 0)
    username = str(event.get("username") or "").strip().lower()

    for hp in traps:
        ttype = hp["trap_type"].upper()
        ind = str(hp["indicator"]).strip()
        ind_lower = ind.lower()
        hit = False

        if ttype == "IP_DECOY" and (src_ip == ind or dst_ip == ind):
            hit = True
        elif ttype == "PORT_TRAP" and dst_port == ind:
            hit = True
        elif ttype == "CANARY_USER" and (username == ind_lower or ind_lower in raw_lower):
            hit = True
        elif ttype in ("CANARY_FILE", "HONEY_URL") and ind_lower in raw_lower:
            hit = True

        if hit:
            record_honeypot_hit(conn, hp["id"], commit=False)
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": f"HP-{hp['id']}",
                    "rule_name": f"Honeypot Triggered: {hp['name']}",
                    "alert_type": "HONEYPOT",
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "username": event.get("username") or "",
                    "hostname": event.get("hostname") or "",
                    "mitre_tactic": "Discovery / Deception",
                    "mitre_technique": "T1087 / T1046",
                    "description": f"Canary trap '{hp['name']}' ({ttype}: {ind}) triggered by {src_ip or event.get('hostname')}. Raw: {raw[:220]}",
                    "matched_log_ids": [log_id],
                    "confidence": 0.99,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    if commit and created_ids:
        conn.commit()
    return created_ids


def evaluate_rules(
    conn: sqlite3.Connection,
    event: dict[str, Any],
    log_id: int,
    commit: bool = True,
) -> list[int]:
    """Evaluate a single ingested log against all enabled detection rules."""
    created_ids: list[int] = []
    rules = get_rules(conn, enabled_only=True)
    event_ts = _parse_iso(str(event.get("timestamp") or utc_now_iso()))
    src_ip = str(event.get("source_ip") or "")

    for rule in rules:
        if rule["event_type"] and str(event.get("event_type") or "").upper() != str(rule["event_type"]).upper():
            continue

        field_name = rule.get("field") or "raw_log"
        target_val = str(event.get(field_name) or "")
        try:
            if not re.search(rule["pattern"], target_val):
                continue
        except re.error:
            continue

        threshold = max(1, int(rule.get("threshold_count") or 1))
        window_sec = max(10, int(rule.get("window_seconds") or 300))

        if threshold == 1:
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": rule["rule_code"],
                    "rule_name": rule["name"],
                    "alert_type": "RULE_MATCH",
                    "severity": rule["severity"],
                    "status": "OPEN",
                    "source_ip": src_ip,
                    "dest_ip": event.get("dest_ip") or "",
                    "username": event.get("username") or "",
                    "hostname": event.get("hostname") or "",
                    "mitre_tactic": rule.get("mitre_tactic") or event.get("mitre_tactic") or "",
                    "mitre_technique": rule.get("mitre_technique") or event.get("mitre_technique") or "",
                    "description": f"{rule['description']} Matched on {event.get('hostname') or src_ip}: {str(event.get('raw_log') or '')[:220]}",
                    "matched_log_ids": [log_id],
                    "confidence": 0.90,
                },
                commit=False,
            )
            created_ids.append(alert_id)
        else:
            cutoff = (event_ts - timedelta(seconds=window_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
            clauses = ["timestamp >= ?"]
            params: list[Any] = [cutoff]
            if rule["event_type"]:
                clauses.append("event_type = ?")
                params.append(str(rule["event_type"]).upper())
            if src_ip:
                clauses.append("source_ip = ?")
                params.append(src_ip)
            elif event.get("username"):
                clauses.append("username = ?")
                params.append(str(event["username"]))

            candidates = conn.execute(
                f"SELECT id, {field_name} FROM logs WHERE {' AND '.join(clauses)} ORDER BY id ASC",
                params,
            ).fetchall()

            matched_ids: list[int] = []
            for row in candidates:
                val = str(row[field_name] or "")
                if re.search(rule["pattern"], val):
                    matched_ids.append(int(row["id"]))

            if len(matched_ids) >= threshold:
                if not _append_log_to_existing_open_alert(conn, rule["rule_code"], src_ip, log_id):
                    alert_id = insert_alert(
                        conn,
                        {
                            "rule_id": rule["rule_code"],
                            "rule_name": rule["name"],
                            "alert_type": "RULE_MATCH",
                            "severity": rule["severity"],
                            "status": "OPEN",
                            "source_ip": src_ip,
                            "dest_ip": event.get("dest_ip") or "",
                            "username": event.get("username") or "",
                            "hostname": event.get("hostname") or "",
                            "mitre_tactic": rule.get("mitre_tactic") or "",
                            "mitre_technique": rule.get("mitre_technique") or "",
                            "description": (
                                f"Threshold rule {rule['rule_code']} triggered: {len(matched_ids)} matching "
                                f"events from {src_ip or event.get('username')} within {window_sec}s."
                            ),
                            "matched_log_ids": matched_ids,
                            "confidence": 0.92,
                        },
                        commit=False,
                    )
                    created_ids.append(alert_id)

    if commit:
        conn.commit()
    return created_ids


def detect_anomalies(
    conn: sqlite3.Connection,
    event: dict[str, Any],
    log_id: int,
    commit: bool = True,
) -> list[int]:
    """Run statistical and entropy anomaly detection on newly ingested events."""
    created_ids: list[int] = []
    enrichment = event.get("enrichment") or {}
    entropy = float(enrichment.get("payload_entropy") or 0.0)
    sample_len = int(enrichment.get("entropy_sample_len") or 0)
    src_ip = str(event.get("source_ip") or "")
    dst_ip = str(event.get("dest_ip") or "")
    dst_port = int(event.get("dest_port") or 0)
    etype = str(event.get("event_type") or "")

    # 1. DNS Tunneling Entropy Anomaly
    if etype == "DNS_QUERY" and sample_len >= 28 and entropy >= 3.8:
        if not _append_log_to_existing_open_alert(conn, "ANOM-DNS-ENTROPY", src_ip, log_id):
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": "ANOM-DNS-ENTROPY",
                    "rule_name": "High-Entropy DNS Subdomain (Tunneling Anomaly)",
                    "alert_type": "ANOMALY",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "username": event.get("username") or "",
                    "hostname": event.get("hostname") or "",
                    "mitre_tactic": "Exfiltration",
                    "mitre_technique": "T1048.003",
                    "description": f"Anomalous DNS subdomain length ({sample_len} chars) and Shannon entropy ({entropy} bits/char) from {src_ip}.",
                    "matched_log_ids": [log_id],
                    "confidence": 0.88,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    # 2. High-Entropy Process / Obfuscation Anomaly
    if etype == "PROCESS_EXEC" and sample_len >= 40 and entropy >= 4.45:
        if not _append_log_to_existing_open_alert(conn, "ANOM-PROC-ENTROPY", src_ip, log_id):
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": "ANOM-PROC-ENTROPY",
                    "rule_name": "High-Entropy Command Payload Anomaly",
                    "alert_type": "ANOMALY",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "username": event.get("username") or "",
                    "hostname": event.get("hostname") or "",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027",
                    "description": f"Command execution with high Shannon entropy ({entropy}, len={sample_len}) on {event.get('hostname') or src_ip}.",
                    "matched_log_ids": [log_id],
                    "confidence": 0.86,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    # 3. Rare External Outbound Port Anomaly
    if (
        etype == "NETWORK_CONN"
        and dst_port not in _STANDARD_PORTS
        and enrichment.get("dest_scope") == "EXTERNAL_PUBLIC"
    ):
        if not _append_log_to_existing_open_alert(conn, "ANOM-RARE-PORT", src_ip, log_id):
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": "ANOM-RARE-PORT",
                    "rule_name": f"Anomalous External Connection on Non-Standard Port {dst_port}",
                    "alert_type": "ANOMALY",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "username": event.get("username") or "",
                    "hostname": event.get("hostname") or "",
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "T1571",
                    "description": f"Internal/monitored host {src_ip} connected to external {dst_ip}:{dst_port} outside standard service ports.",
                    "matched_log_ids": [log_id],
                    "confidence": 0.82,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    # 4. Source IP Volume Burst Z-Score Anomaly
    if src_ip:
        counts_rows = conn.execute(
            "SELECT source_ip, COUNT(*) AS cnt FROM logs WHERE source_ip != '' GROUP BY source_ip"
        ).fetchall()
        if len(counts_rows) >= 3:
            counts = [r["cnt"] for r in counts_rows]
            ip_count = next((r["cnt"] for r in counts_rows if r["source_ip"] == src_ip), 0)
            mean = sum(counts) / len(counts)
            variance = sum((c - mean) ** 2 for c in counts) / len(counts)
            std = math.sqrt(variance)
            if ip_count >= 8 and std > 0 and (ip_count - mean) / std >= 2.2:
                if not _append_log_to_existing_open_alert(conn, "ANOM-VEL-SPIKE", src_ip, log_id):
                    z_score = round((ip_count - mean) / std, 2)
                    alert_id = insert_alert(
                        conn,
                        {
                            "rule_id": "ANOM-VEL-SPIKE",
                            "rule_name": "Statistical Event Velocity Spike",
                            "alert_type": "ANOMALY",
                            "severity": "MEDIUM",
                            "status": "OPEN",
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "username": event.get("username") or "",
                            "hostname": event.get("hostname") or "",
                            "mitre_tactic": "Discovery",
                            "mitre_technique": "T1046",
                            "description": f"Source {src_ip} generated {ip_count} events (baseline mean {mean:.1f}, Z-score {z_score}).",
                            "matched_log_ids": [log_id],
                            "confidence": 0.78,
                        },
                        commit=False,
                    )
                    created_ids.append(alert_id)

    if commit and created_ids:
        conn.commit()
    return created_ids


def run_correlation_engine(conn: sqlite3.Connection, commit: bool = True) -> list[int]:
    """Detect multi-event attack chains across logs (Brute Force -> Success, Kill Chain Progression)."""
    created_ids: list[int] = []

    # 1. CORR-001: Multiple AUTH_FAIL followed by AUTH_SUCCESS from same source_ip or username
    success_rows = conn.execute(
        "SELECT * FROM logs WHERE event_type = 'AUTH_SUCCESS' ORDER BY id DESC LIMIT 100"
    ).fetchall()
    for succ in success_rows:
        src = succ["source_ip"] or ""
        user = succ["username"] or ""
        if not src and not user:
            continue
        existing = conn.execute(
            "SELECT 1 FROM alerts WHERE rule_id = 'CORR-001' AND matched_log_ids LIKE ? LIMIT 1",
            (f"%{succ['id']}%",),
        ).fetchone()
        if existing:
            continue

        fails = conn.execute(
            """
            SELECT id FROM logs
            WHERE event_type = 'AUTH_FAIL'
              AND id < ?
              AND ((? != '' AND source_ip = ?) OR (? != '' AND username = ?))
            ORDER BY id ASC
            """,
            (succ["id"], src, src, user, user),
        ).fetchall()
        if len(fails) >= 3:
            matched = [int(f["id"]) for f in fails] + [int(succ["id"])]
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": "CORR-001",
                    "rule_name": "Correlated Compromise: Brute Force Followed by Login Success",
                    "alert_type": "CORRELATION",
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "source_ip": src,
                    "dest_ip": succ["dest_ip"] or "",
                    "username": user,
                    "hostname": succ["hostname"] or "",
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "T1110 -> T1078",
                    "description": (
                        f"Detected {len(fails)} failed authentication attempts followed by a successful login "
                        f"for user '{user or 'unknown'}' from {src} on {succ['hostname'] or 'host'}."
                    ),
                    "matched_log_ids": matched,
                    "confidence": 0.96,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    # 2. CORR-002: Multi-stage Kill Chain per host/user/source_ip (>=3 distinct MITRE tactics on HIGH/CRITICAL logs)
    risky_rows = conn.execute(
        """
        SELECT id, source_ip, username, hostname, event_type, severity, mitre_tactic
        FROM logs
        WHERE severity IN ('MEDIUM', 'HIGH', 'CRITICAL')
          AND mitre_tactic != ''
        ORDER BY id DESC LIMIT 300
        """
    ).fetchall()

    by_actor: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in risky_rows:
        actor = row["username"] or row["source_ip"] or row["hostname"]
        if actor and actor not in ("anonymous", "-"):
            by_actor[actor].append(row)

    for actor, rows in by_actor.items():
        tactics = sorted({r["mitre_tactic"] for r in rows if r["mitre_tactic"]})
        if len(tactics) >= 3:
            existing = conn.execute(
                "SELECT id, matched_log_ids FROM alerts WHERE rule_id = 'CORR-002' AND (username = ? OR source_ip = ? OR hostname = ?) ORDER BY id DESC LIMIT 1",
                (actor, actor, actor),
            ).fetchone()
            matched_ids = sorted({int(r["id"]) for r in rows})
            if existing:
                try:
                    prev_ids = json.loads(existing["matched_log_ids"] or "[]")
                except json.JSONDecodeError:
                    prev_ids = []
                if set(matched_ids) != set(prev_ids):
                    conn.execute(
                        "UPDATE alerts SET matched_log_ids = ?, description = ? WHERE id = ?",
                        (
                            json.dumps(matched_ids),
                            f"Multi-stage kill chain across {len(tactics)} MITRE tactics ({' -> '.join(tactics)}) linked to actor '{actor}'.",
                            existing["id"],
                        ),
                    )
                continue

            sample = rows[0]
            alert_id = insert_alert(
                conn,
                {
                    "rule_id": "CORR-002",
                    "rule_name": "Correlated Multi-Stage Kill Chain Progression",
                    "alert_type": "CORRELATION",
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "source_ip": sample["source_ip"] or "",
                    "dest_ip": "",
                    "username": sample["username"] or "",
                    "hostname": sample["hostname"] or "",
                    "mitre_tactic": " -> ".join(tactics[:4]),
                    "mitre_technique": "Multi-Stage APT",
                    "description": f"Actor '{actor}' exhibited activity spanning {len(tactics)} distinct MITRE tactics: {', '.join(tactics)}.",
                    "matched_log_ids": matched_ids,
                    "confidence": 0.94,
                },
                commit=False,
            )
            created_ids.append(alert_id)

    if commit:
        conn.commit()
    return created_ids


def process_and_ingest_events(conn: sqlite3.Connection, raw_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Enrich, store, and evaluate a batch of log events through all detection engines."""
    ingested_ids: list[int] = []
    rule_alerts = 0
    honeypot_alerts = 0
    anomaly_alerts = 0

    for raw_ev in raw_events:
        enriched = enrich_event(raw_ev)
        log_id = insert_log(conn, enriched, commit=False)
        ingested_ids.append(log_id)

        hp_ids = check_honeypots(conn, enriched, log_id, commit=False)
        rule_ids = evaluate_rules(conn, enriched, log_id, commit=False)
        anom_ids = detect_anomalies(conn, enriched, log_id, commit=False)

        honeypot_alerts += len(hp_ids)
        rule_alerts += len(rule_ids)
        anomaly_alerts += len(anom_ids)

    corr_ids = run_correlation_engine(conn, commit=False)
    conn.commit()

    return {
        "ingested_count": len(ingested_ids),
        "ingested_log_ids": ingested_ids,
        "rule_alerts": rule_alerts,
        "honeypot_alerts": honeypot_alerts,
        "anomaly_alerts": anomaly_alerts,
        "correlation_alerts": len(corr_ids),
        "total_alerts_created": rule_alerts + honeypot_alerts + anomaly_alerts + len(corr_ids),
    }


def measure_detection_coverage(conn: sqlite3.Connection, log_ids: list[int]) -> dict[str, Any]:
    """Compute which log IDs match at least one enabled rule or honeypot (used by Purple Team loop)."""
    logs = get_logs_by_ids(conn, log_ids)
    rules = get_rules(conn, enabled_only=True)
    traps = get_honeypots(conn, enabled_only=True)

    detected_ids: list[int] = []
    missed_logs: list[dict[str, Any]] = []
    matched_rules_map: dict[int, list[str]] = {}

    for ev in logs:
        lid = int(ev["id"])
        hits: list[str] = []
        raw_lower = str(ev.get("raw_log") or "").lower()
        src_ip = str(ev.get("source_ip") or "").strip()
        dst_ip = str(ev.get("dest_ip") or "").strip()
        dst_port = str(ev.get("dest_port") or 0)
        username = str(ev.get("username") or "").strip().lower()

        for hp in traps:
            ttype = hp["trap_type"].upper()
            ind = str(hp["indicator"]).strip()
            ind_lower = ind.lower()
            if (
                (ttype == "IP_DECOY" and (src_ip == ind or dst_ip == ind))
                or (ttype == "PORT_TRAP" and dst_port == ind)
                or (ttype == "CANARY_USER" and (username == ind_lower or ind_lower in raw_lower))
                or (ttype in ("CANARY_FILE", "HONEY_URL") and ind_lower in raw_lower)
            ):
                hits.append(f"Honeypot:{hp['name']}")

        for rule in rules:
            if rule["event_type"] and str(ev.get("event_type") or "").upper() != str(rule["event_type"]).upper():
                continue
            field_name = rule.get("field") or "raw_log"
            val = str(ev.get(field_name) or "")
            try:
                if re.search(rule["pattern"], val):
                    hits.append(rule["rule_code"])
            except re.error:
                continue

        if hits:
            detected_ids.append(lid)
            matched_rules_map[lid] = hits
        else:
            missed_logs.append(ev)

    total = len(logs)
    pct = round((len(detected_ids) / total) * 100.0, 1) if total else 0.0
    return {
        "total_events": total,
        "detected_count": len(detected_ids),
        "missed_count": len(missed_logs),
        "coverage_pct": pct,
        "detected_ids": detected_ids,
        "missed_logs": missed_logs,
        "matched_rules_map": matched_rules_map,
    }


def build_attack_graph(
    conn: sqlite3.Connection,
    focus_ip: str | None = None,
    limit_events: int = 80,
) -> dict[str, Any]:
    """Construct nodes and directed edges from suspicious logs and alerts for Plotly visualization."""
    clauses = ["severity IN ('MEDIUM', 'HIGH', 'CRITICAL')"]
    params: list[Any] = []
    if focus_ip and focus_ip.strip():
        clauses.append("(source_ip = ? OR dest_ip = ?)")
        params.extend([focus_ip.strip(), focus_ip.strip()])

    params.append(max(10, min(limit_events, 300)))
    rows = conn.execute(
        f"SELECT * FROM logs WHERE {' AND '.join(clauses)} ORDER BY timestamp ASC, id ASC LIMIT ?",
        params,
    ).fetchall()

    if not rows:
        return {"nodes": [], "edges": []}

    honeypot_indicators = {hp["indicator"].lower(): hp for hp in get_honeypots(conn, enabled_only=False)}
    nodes: dict[str, dict[str, Any]] = {}
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    edge_sev: dict[tuple[str, str, str], str] = {}
    sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    def _add_node(nid: str, label: str, ntype: str, sev: str) -> None:
        if not nid:
            return
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "type": ntype, "risk": sev, "count": 1}
        else:
            nodes[nid]["count"] += 1
            if sev_rank.get(sev, 1) > sev_rank.get(nodes[nid]["risk"], 1):
                nodes[nid]["risk"] = sev

    for r in rows:
        sev = r["severity"]
        src = (r["source_ip"] or "").strip()
        dst = (r["dest_ip"] or "").strip()
        host = (r["hostname"] or "").strip()
        user = (r["username"] or "").strip()
        tech = (r["mitre_technique"] or r["event_type"] or "EVENT").strip()
        dst_port = int(r["dest_port"] or 0)

        src_node = None
        if src:
            src_type = "attacker" if _classify_ip(src) == "EXTERNAL_PUBLIC" else "host"
            _add_node(src, src, src_type, sev)
            src_node = src

        mid_node = None
        if host:
            htype = "honeypot" if dst in honeypot_indicators else ("asset" if host.lower() in _CRITICAL_ASSETS else "host")
            _add_node(host, host, htype, sev)
            mid_node = host

        if user and user not in ("-", "anonymous"):
            utype = "honeypot" if user.lower() in honeypot_indicators else "user"
            _add_node(f"user:{user}", f"user:{user}", utype, sev)
            if src_node and src_node != f"user:{user}":
                k = (src_node, f"user:{user}", tech)
                edge_counts[k] += 1
                edge_sev[k] = sev
            if mid_node:
                k = (f"user:{user}", mid_node, r["event_type"])
                edge_counts[k] += 1
                edge_sev[k] = sev
        elif src_node and mid_node and src_node != mid_node:
            k = (src_node, mid_node, tech)
            edge_counts[k] += 1
            edge_sev[k] = sev

        if dst:
            is_hp = dst.lower() in honeypot_indicators or str(dst_port) in honeypot_indicators
            if is_hp:
                dtype = "honeypot"
                dlabel = f"Decoy {dst}"
            elif _classify_ip(dst) == "EXTERNAL_PUBLIC":
                dtype = "c2"
                dlabel = f"{dst}:{dst_port}" if dst_port else dst
            elif _classify_ip(dst) == "CLOUD_METADATA_LINK_LOCAL":
                dtype = "asset"
                dlabel = f"IMDS {dst}"
            else:
                dtype = "asset"
                dlabel = f"{dst}:{dst_port}" if dst_port else dst

            did = f"dst:{dst}:{dst_port}" if dst_port and dtype == "c2" else dst
            _add_node(did, dlabel, dtype, sev)
            anchor = mid_node or src_node
            if anchor and anchor != did:
                k = (anchor, did, tech)
                edge_counts[k] += 1
                edge_sev[k] = sev

    edges = [
        {"source": s, "target": t, "label": f"{lbl} ({cnt}x)" if cnt > 1 else lbl, "severity": edge_sev[(s, t, lbl)]}
        for (s, t, lbl), cnt in edge_counts.items()
    ]
    return {"nodes": list(nodes.values()), "edges": edges}
