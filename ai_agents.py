"""Gemini AI Security Agents (Red, Blue, Purple Loop, Rule Gen, NL2SQL, De-obfuscator) with offline fallback."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sqlite3
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Type, TypeVar

from dotenv import load_dotenv
from google import genai
from pydantic import BaseModel, Field

from database import (
    ALLOWED_RULE_FIELDS,
    ALLOWED_SEVERITIES,
    get_rules,
    get_schema_summary,
    save_purple_report,
    upsert_rule,
    validate_readonly_sql,
)
from log_processor import evaluate_rules, measure_detection_coverage, process_and_ingest_events

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")

# Note: gemini-2.5-flash is deprecated as of Dec 2026; gemini-4-hydrogen is the current drop-in.
DEFAULT_GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen")
FALLBACK_PATH = PROJECT_ROOT / "fallback_scenarios.json"

T = TypeVar("T", bound=BaseModel)


# ---------------------------------------------------------------------------
# Structured Output Schemas (Pydantic -> JSON Schema for Gemini Interactions)
# ---------------------------------------------------------------------------


class AttackLogItem(BaseModel):
    source_ip: str = Field(description="Source IPv4 address")
    dest_ip: str = Field(description="Destination IPv4 address")
    dest_port: int = Field(description="Destination port integer, 0 if local")
    protocol: str = Field(description="TCP, UDP, HTTPS, or LOCAL")
    event_type: Literal[
        "AUTH_FAIL",
        "AUTH_SUCCESS",
        "HTTP_REQUEST",
        "PROCESS_EXEC",
        "DNS_QUERY",
        "FILE_ACCESS",
        "NETWORK_CONN",
        "SYSLOG",
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    username: str = Field(description="Involved username or empty string")
    hostname: str = Field(description="Target or sensor hostname")
    action: Literal["ALLOW", "DENY", "ALERT", "EXEC"]
    mitre_tactic: str = Field(description="MITRE ATT&CK Tactic")
    mitre_technique: str = Field(description="MITRE ATT&CK Technique ID e.g. T1059.001")
    raw_log: str = Field(description="Realistic raw log line")


class GraphNodeSchema(BaseModel):
    id: str
    label: str
    type: Literal["attacker", "host", "user", "honeypot", "asset", "c2"]
    risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class GraphEdgeSchema(BaseModel):
    source: str
    target: str
    label: str


class AttackPathSchema(BaseModel):
    nodes: list[GraphNodeSchema]
    edges: list[GraphEdgeSchema]


class RedTeamSimulationSchema(BaseModel):
    scenario_title: str
    kill_chain_summary: str
    evasion_techniques: list[str]
    attack_logs: list[AttackLogItem]
    attack_path: AttackPathSchema


class IOCBundleSchema(BaseModel):
    ips: list[str]
    users: list[str]
    hosts: list[str]
    artifacts: list[str]


class BlueTeamTriageSchema(BaseModel):
    severity_assessment: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(ge=0.0, le=1.0)
    executive_summary: str
    root_cause: str
    mitre_mapping: list[str]
    iocs: IOCBundleSchema
    recommended_containment: list[str]
    suggested_action: Literal["BLOCK_IP", "DISABLE_USER", "ISOLATE_HOST", "MONITOR"]
    attack_path_steps: list[str]


class GeneratedRuleSchema(BaseModel):
    rule_code: str = Field(description="Unique code e.g. AI-RULE-401")
    name: str
    description: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    event_type: str = Field(description="One of AUTH_FAIL, AUTH_SUCCESS, HTTP_REQUEST, PROCESS_EXEC, DNS_QUERY, FILE_ACCESS, NETWORK_CONN, or empty string for all")
    field: Literal["raw_log", "event_type", "source_ip", "dest_ip", "username", "hostname", "dest_port"]
    pattern: str = Field(description="Valid Python regex pattern")
    threshold_count: int = Field(ge=1, le=50)
    window_seconds: int = Field(ge=10, le=3600)
    mitre_tactic: str
    mitre_technique: str
    rationale: str


class PurpleLoopSchema(BaseModel):
    detection_gaps: list[str]
    generated_rules: list[GeneratedRuleSchema]
    lessons_learned: str


class NL2SQLSchema(BaseModel):
    sql: str = Field(description="Valid single SQLite SELECT or WITH query")
    explanation: str


class DeobfuscationSchema(BaseModel):
    verdict: Literal["BENIGN", "SUSPICIOUS", "MALICIOUS"]
    mitre_technique: str
    summary: str
    decoded_intent: str
    obfuscation_layers: list[str]
    extracted_iocs: list[str]
    recommended_action: str


# ---------------------------------------------------------------------------
# Fallback Data & Gemini Client Helpers
# ---------------------------------------------------------------------------


def load_fallback_data() -> dict[str, Any]:
    """Load fallback_scenarios.json from project directory."""
    with open(FALLBACK_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def get_api_key(override_key: str | None = None) -> str:
    """Resolve Gemini API key from session override or environment variables."""
    candidate = (override_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
    if not candidate or candidate == "your_gemini_api_key_here":
        return ""
    return candidate


def check_ai_status(override_key: str | None = None, force_offline: bool = False) -> dict[str, Any]:
    """Return current AI engine availability and active mode."""
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    if force_offline:
        return {
            "available": False,
            "mode": "OFFLINE_FALLBACK",
            "model": model,
            "reason": "Offline Demo Mode toggled on by analyst.",
        }
    key = get_api_key(override_key)
    if not key:
        return {
            "available": False,
            "mode": "OFFLINE_FALLBACK",
            "model": model,
            "reason": "GEMINI_API_KEY not configured (using fallback_scenarios.json).",
        }
    return {
        "available": True,
        "mode": "LIVE_GEMINI",
        "model": model,
        "reason": f"Connected via google-genai SDK ({model}).",
    }


def _call_gemini_structured(
    prompt: str,
    system_instruction: str,
    schema_cls: Type[T],
    api_key: str | None = None,
    force_offline: bool = False,
    thinking_level: str = "medium",
) -> tuple[T | None, str]:
    """Call Gemini Interactions API with structured JSON schema output and safe error handling."""
    status = check_ai_status(override_key=api_key, force_offline=force_offline)
    if not status["available"]:
        return None, status["reason"]

    key = get_api_key(api_key)
    model = status["model"]
    try:
        client = genai.Client(api_key=key)
        interaction = client.interactions.create(
            model=model,
            system_instruction=system_instruction,
            input=prompt,
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": schema_cls.model_json_schema(),
            },
            generation_config={"thinking_level": thinking_level},
            timeout=45.0,
        )
        raw_text = interaction.output_text or ""
        if not raw_text.strip():
            return None, "Gemini returned an empty response."
        parsed = schema_cls.model_validate_json(raw_text)
        return parsed, ""
    except Exception as exc:
        return None, f"Gemini API error ({type(exc).__name__}): {exc}"


# ---------------------------------------------------------------------------
# 1. Red Team Simulator Agent
# ---------------------------------------------------------------------------


def _anchor_scenario_logs(raw_logs: list[dict[str, Any]], source_feed: str = "red_team_sim") -> list[dict[str, Any]]:
    """Anchor scenario log timestamps relative to current UTC time."""
    now = datetime.now(timezone.utc)
    anchored: list[dict[str, Any]] = []
    total = len(raw_logs)
    for idx, item in enumerate(raw_logs):
        offset = int(item.get("offset_sec", -(total - idx) * 60))
        ts = (now + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ev = dict(item)
        ev.pop("offset_sec", None)
        ev["timestamp"] = ts
        ev["source_feed"] = source_feed
        anchored.append(ev)
    return anchored


def run_red_team_simulation(
    scenario_id_or_prompt: str,
    target_profile: str = "Enterprise Linux Bastion + Production Web/DB Tier",
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Generate a multi-stage Red Team attack scenario & telemetry logs (Gemini or offline fallback)."""
    fb = load_fallback_data()
    scenarios = fb.get("scenarios", [])
    matched_scenario = next((s for s in scenarios if s["id"] == scenario_id_or_prompt or s["name"] == scenario_id_or_prompt), None)

    prompt_desc = (
        f"Simulate scenario: {matched_scenario['name']} — {matched_scenario['description']}"
        if matched_scenario
        else f"Simulate custom adversary attack scenario: {scenario_id_or_prompt}"
    )

    system_prompt = (
        "You are an ethical Senior Red Team Operator simulating realistic cyber attack telemetry for a SIEM lab. "
        "Generate 6 to 8 chronological security log entries spanning Initial Access/Recon, Execution (include a realistic "
        "Base64 or PowerShell encoded command), Credential Access or Lateral Movement, and Exfiltration/Impact. "
        "Use RFC 5737 / TEST-NET or obvious lab IPs (e.g. 185.220.101.47, 198.51.100.77, 10.0.1.10, 10.0.2.50) and realistic hostnames. "
        "Also output a connected attack_path graph of nodes and edges."
    )
    user_prompt = f"{prompt_desc}\nTarget Environment Profile: {target_profile}\nReturn structured JSON matching the schema."

    ai_res, err = _call_gemini_structured(
        user_prompt,
        system_prompt,
        RedTeamSimulationSchema,
        api_key=api_key,
        force_offline=force_offline,
        thinking_level="medium",
    )

    if ai_res is not None:
        raw_list = [log.model_dump() for log in ai_res.attack_logs]
        for idx, item in enumerate(raw_list):
            item["offset_sec"] = -(len(raw_list) - idx) * 65
        anchored_logs = _anchor_scenario_logs(raw_list, source_feed="red_team_sim")
        return {
            "source_mode": "GEMINI_API",
            "fallback_reason": "",
            "scenario_name": ai_res.scenario_title,
            "kill_chain_summary": ai_res.kill_chain_summary,
            "evasion_techniques": ai_res.evasion_techniques,
            "attack_logs": anchored_logs,
            "attack_path": ai_res.attack_path.model_dump(),
        }

    # Offline fallback
    chosen = matched_scenario or scenarios[0]
    report = chosen["red_team_report"]
    anchored_logs = _anchor_scenario_logs(chosen["attack_logs"], source_feed="fallback_scenario")
    return {
        "source_mode": "OFFLINE_FALLBACK",
        "fallback_reason": err or "Loaded pre-built scenario.",
        "scenario_name": report["scenario_title"],
        "kill_chain_summary": report["kill_chain_summary"],
        "evasion_techniques": report["evasion_techniques"],
        "attack_logs": anchored_logs,
        "attack_path": report["attack_path"],
        "scenario_id": chosen["id"],
    }


# ---------------------------------------------------------------------------
# 2. Blue Team Triage Agent
# ---------------------------------------------------------------------------


def _find_matching_scenario(alert: dict[str, Any], related_logs: list[dict[str, Any]], fb: dict[str, Any]) -> dict[str, Any] | None:
    blob = " ".join(
        [
            str(alert.get("rule_name") or ""),
            str(alert.get("description") or ""),
            str(alert.get("source_ip") or ""),
            str(alert.get("username") or ""),
            " ".join(str(l.get("raw_log") or "") for l in related_logs),
        ]
    ).lower()
    for sc in fb.get("scenarios", []):
        if (
            sc["attacker_ip"].lower() in blob
            or sc["compromised_user"].lower() in blob
            or sc["target_host"].lower() in blob
        ):
            return sc
    return None


def run_blue_team_triage(
    alert: dict[str, Any],
    related_logs: list[dict[str, Any]],
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Analyze a SIEM alert and correlated logs to generate SOC triage & containment playbooks."""
    system_prompt = (
        "You are a Principal SOC Analyst / Incident Commander. Triage the provided SIEM alert and correlated raw logs. "
        "Provide an accurate severity assessment, root cause, MITRE ATT&CK mappings, extracted IOCs, actionable containment steps, "
        "and the highest-priority immediate containment action."
    )
    logs_excerpt = [
        {
            "id": l.get("id"),
            "timestamp": l.get("timestamp"),
            "source_ip": l.get("source_ip"),
            "dest_ip": l.get("dest_ip"),
            "dest_port": l.get("dest_port"),
            "event_type": l.get("event_type"),
            "severity": l.get("severity"),
            "username": l.get("username"),
            "hostname": l.get("hostname"),
            "raw_log": l.get("raw_log"),
            "enrichment": l.get("enrichment_json"),
        }
        for l in related_logs[:15]
    ]
    user_prompt = (
        f"Alert Details:\n{json.dumps(alert, indent=2, default=str)}\n\n"
        f"Correlated Logs:\n{json.dumps(logs_excerpt, indent=2, default=str)}"
    )

    ai_res, err = _call_gemini_structured(
        user_prompt,
        system_prompt,
        BlueTeamTriageSchema,
        api_key=api_key,
        force_offline=force_offline,
        thinking_level="medium",
    )
    if ai_res is not None:
        result = ai_res.model_dump()
        result["source_mode"] = "GEMINI_API"
        result["fallback_reason"] = ""
        return result

    # Offline fallback
    fb = load_fallback_data()
    matched = _find_matching_scenario(alert, related_logs, fb)
    if matched and "blue_team_triage" in matched:
        result = dict(matched["blue_team_triage"])
        result["source_mode"] = "OFFLINE_FALLBACK"
        result["fallback_reason"] = err
        return result

    ips = sorted({str(x) for x in [alert.get("source_ip"), alert.get("dest_ip")] + [l.get("source_ip") for l in related_logs] if x})
    users = sorted({str(x) for x in [alert.get("username")] + [l.get("username") for l in related_logs] if x and x != "-"})
    hosts = sorted({str(x) for x in [alert.get("hostname")] + [l.get("hostname") for l in related_logs] if x})
    sev = str(alert.get("severity") or "HIGH").upper()
    action = "BLOCK_IP" if alert.get("source_ip") else ("DISABLE_USER" if users else "MONITOR")
    return {
        "severity_assessment": sev if sev in ALLOWED_SEVERITIES else "HIGH",
        "confidence": float(alert.get("confidence") or 0.85),
        "executive_summary": f"Offline SOC Triage for '{alert.get('rule_name')}': {alert.get('description')}",
        "root_cause": f"Triggered detection {alert.get('rule_id') or alert.get('alert_type')} involving source {alert.get('source_ip') or 'internal host'} and user {alert.get('username') or 'unknown'}.",
        "mitre_mapping": [f"{alert.get('mitre_technique') or 'T1078'} - {alert.get('mitre_tactic') or 'Defense Investigation'}"],
        "iocs": {"ips": ips, "users": users, "hosts": hosts, "artifacts": [str(l.get("raw_log") or "")[:90] for l in related_logs[:3]]},
        "recommended_containment": [
            f"1. Inspect and block suspicious IP(s): {', '.join(ips) if ips else 'N/A'}.",
            f"2. Audit recent sessions for account(s): {', '.join(users) if users else 'N/A'}.",
            f"3. Collect process tree and auth logs on host(s): {', '.join(hosts) if hosts else 'N/A'}.",
        ],
        "suggested_action": action,
        "attack_path_steps": [f"{l.get('timestamp')} | {l.get('event_type')} | {str(l.get('raw_log') or '')[:80]}" for l in related_logs[:5]] or [alert.get("description", "")],
        "source_mode": "OFFLINE_FALLBACK",
        "fallback_reason": err,
    }


# ---------------------------------------------------------------------------
# 3. AI Detection Rule Generator
# ---------------------------------------------------------------------------


def _safe_validate_rule_dict(rule: dict[str, Any]) -> dict[str, Any]:
    """Ensure generated rule has valid Python regex, field name, severity, and defaults."""
    pattern = str(rule.get("pattern") or "").strip()
    try:
        re.compile(pattern)
    except re.error:
        pattern = re.escape(pattern or "ALERT")

    field = str(rule.get("field") or "raw_log")
    if field not in ALLOWED_RULE_FIELDS:
        field = "raw_log"

    sev = str(rule.get("severity") or "HIGH").upper()
    if sev not in ALLOWED_SEVERITIES:
        sev = "HIGH"

    etype = str(rule.get("event_type") or "").strip().upper()
    if etype in ("", "ALL", "ANY", "NONE"):
        etype = ""

    return {
        "rule_code": str(rule.get("rule_code") or f"AI-{abs(hash(pattern)) % 900 + 100}").strip(),
        "name": str(rule.get("name") or "AI Generated Detection Rule").strip(),
        "description": str(rule.get("description") or "").strip(),
        "severity": sev,
        "event_type": etype or None,
        "field": field,
        "pattern": pattern,
        "threshold_count": max(1, int(rule.get("threshold_count") or 1)),
        "window_seconds": max(10, int(rule.get("window_seconds") or 300)),
        "mitre_tactic": str(rule.get("mitre_tactic") or "Execution"),
        "mitre_technique": str(rule.get("mitre_technique") or "T1059"),
        "rationale": str(rule.get("rationale") or "Synthesized from threat intelligence / missed telemetry."),
    }


def generate_detection_rule(
    threat_description: str,
    sample_log: str = "",
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Convert natural-language threat intent or sample log into a validated SIEM detection rule."""
    system_prompt = (
        "You are a Detection Engineering Lead writing Python regex SIEM detection rules. "
        "Generate a high-signal, low-false-positive rule with a valid Python regular expression in `pattern`."
    )
    user_prompt = (
        f"Threat / Hunting Objective: {threat_description}\n"
        f"Sample Log (optional): {sample_log or 'None provided'}\n"
        "Return structured JSON matching the schema."
    )

    ai_res, err = _call_gemini_structured(
        user_prompt,
        system_prompt,
        GeneratedRuleSchema,
        api_key=api_key,
        force_offline=force_offline,
        thinking_level="low",
    )
    if ai_res is not None:
        rule_dict = _safe_validate_rule_dict(ai_res.model_dump())
        rule_dict["source_mode"] = "GEMINI_API"
        rule_dict["fallback_reason"] = ""
        return rule_dict

    # Offline fallback
    fb = load_fallback_data()
    combined = f"{threat_description} {sample_log}".lower()
    for entry in fb.get("ai_rules", []):
        if any(kw in combined for kw in entry.get("keywords", [])):
            rule_dict = _safe_validate_rule_dict(entry["rule"])
            rule_dict["source_mode"] = "OFFLINE_FALLBACK"
            rule_dict["fallback_reason"] = err
            return rule_dict

    # Dynamic deterministic fallback from sample_log tokens or keywords
    tokens = [t for t in re.findall(r"[A-Za-z0-9_./:-]{4,}", sample_log or threat_description) if not t.isdigit()][:3]
    pat = "|".join(re.escape(t) for t in tokens) if tokens else re.escape("suspicious")
    rule_dict = _safe_validate_rule_dict(
        {
            "rule_code": f"AI-CUST-{abs(hash(combined)) % 900 + 100}",
            "name": f"Custom Hunt: {threat_description[:48]}",
            "description": f"Offline-synthesized detection rule for: {threat_description}",
            "severity": "HIGH",
            "event_type": "",
            "field": "raw_log",
            "pattern": f"(?i)({pat})",
            "threshold_count": 1,
            "window_seconds": 300,
            "mitre_tactic": "Execution",
            "mitre_technique": "T1059",
            "rationale": "Synthesized fallback regex from key threat indicators.",
        }
    )
    rule_dict["source_mode"] = "OFFLINE_FALLBACK"
    rule_dict["fallback_reason"] = err
    return rule_dict


# ---------------------------------------------------------------------------
# 4. Purple Team Closed-Loop Agent
# ---------------------------------------------------------------------------


def run_purple_team_loop(
    conn: sqlite3.Connection,
    scenario_id_or_prompt: str,
    auto_deploy_rules: bool = True,
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Execute full Purple Team closed loop: Red Attack -> Blue Audit -> Rule Synthesis -> Re-Verification."""
    # Step 1: Red Team Simulation + Ingestion
    red_result = run_red_team_simulation(
        scenario_id_or_prompt,
        api_key=api_key,
        force_offline=force_offline,
    )
    ingest_stats = process_and_ingest_events(conn, red_result["attack_logs"])
    log_ids = ingest_stats["ingested_log_ids"]

    # Step 2: Baseline Blue Team Coverage Measurement
    before_cov = measure_detection_coverage(conn, log_ids)
    missed_logs = before_cov["missed_logs"]
    existing_codes = [r["rule_code"] for r in get_rules(conn)]

    # Step 3: Gap Analysis & New Rule Synthesis
    ai_purple: PurpleLoopSchema | None = None
    err = ""
    if not force_offline and get_api_key(api_key):
        sys_prompt = (
            "You are a Purple Team Lead optimizing SIEM detections. Review the simulated Red Team attack logs, "
            "specifically the missed_logs that bypassed existing rules, and synthesize 1 to 3 targeted Python regex rules "
            "to close every detection gap without colliding with existing rule_codes."
        )
        usr_prompt = (
            f"Scenario: {red_result['scenario_name']}\n"
            f"Existing rule_codes: {existing_codes}\n"
            f"All attack logs:\n{json.dumps(red_result['attack_logs'], indent=2)}\n\n"
            f"Missed logs requiring new rules:\n{json.dumps(missed_logs, indent=2, default=str)}"
        )
        ai_purple, err = _call_gemini_structured(
            usr_prompt,
            sys_prompt,
            PurpleLoopSchema,
            api_key=api_key,
            force_offline=force_offline,
            thinking_level="medium",
        )

    if ai_purple is not None:
        source_mode = "GEMINI_API"
        fallback_reason = ""
        detection_gaps = ai_purple.detection_gaps
        lessons_learned = ai_purple.lessons_learned
        synthesized_rules = [_safe_validate_rule_dict(r.model_dump()) for r in ai_purple.generated_rules]
    else:
        source_mode = "OFFLINE_FALLBACK"
        fallback_reason = err or red_result.get("fallback_reason", "")
        fb = load_fallback_data()
        matched = next(
            (s for s in fb.get("scenarios", []) if s["id"] == red_result.get("scenario_id") or s["id"] == scenario_id_or_prompt),
            fb["scenarios"][0],
        )
        pl = matched["purple_loop"]
        detection_gaps = list(pl["detection_gaps"])
        lessons_learned = pl["lessons_learned"]
        synthesized_rules = [_safe_validate_rule_dict(r) for r in pl["generated_rules"]]

        # Also synthesize rules for any remaining uncovered missed_logs dynamically
        if missed_logs and not synthesized_rules:
            for idx, ml in enumerate(missed_logs[:2]):
                synthesized_rules.append(
                    generate_detection_rule(
                        f"Catch missed {ml.get('event_type')} activity",
                        sample_log=str(ml.get("raw_log") or ""),
                        force_offline=True,
                    )
                )

    # Step 4: Deploy synthesized rules & re-verify coverage
    deployed_codes: list[str] = []
    if auto_deploy_rules:
        for rule_dict in synthesized_rules:
            rule_dict["author"] = "gemini-ai" if source_mode == "GEMINI_API" else "purple-loop"
            rule_dict["enabled"] = True
            upsert_rule(conn, rule_dict)
            deployed_codes.append(rule_dict["rule_code"])

        # Trigger live alerts on previously missed logs so the SOC queue reflects the new rules
        for ml in missed_logs:
            evaluate_rules(conn, ml, int(ml["id"]), commit=False)
        conn.commit()

    after_cov = measure_detection_coverage(conn, log_ids)

    report = {
        "scenario_name": red_result["scenario_name"],
        "source_mode": source_mode,
        "fallback_reason": fallback_reason,
        "red_team": red_result,
        "ingest_stats": ingest_stats,
        "before_coverage": before_cov,
        "after_coverage": after_cov,
        "detection_gaps": detection_gaps,
        "generated_rules": synthesized_rules,
        "deployed_rule_codes": deployed_codes,
        "lessons_learned": lessons_learned,
    }
    save_purple_report(
        conn,
        scenario_name=red_result["scenario_name"],
        mode="PURPLE_LOOP",
        source_mode=source_mode,
        summary=f"Coverage {before_cov['coverage_pct']}% -> {after_cov['coverage_pct']}% ({len(deployed_codes)} rules deployed)",
        payload=report,
    )
    return report


# ---------------------------------------------------------------------------
# 5. NL2SQL Threat Hunter
# ---------------------------------------------------------------------------


def nl_to_sql_query(
    question: str,
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Translate a natural-language SOC question into a validated read-only SQLite SELECT query."""
    schema = get_schema_summary()
    system_prompt = (
        "You are a SIEM Data Engineer. Convert the user's threat-hunting question into a single, safe, "
        "read-only SQLite SELECT query using ONLY the provided schema. Always include a reasonable LIMIT (<= 100). "
        "Never use INSERT, UPDATE, DELETE, DROP, ALTER, PRAGMA, or multiple statements."
    )
    user_prompt = f"{schema}\n\nQuestion: {question}"

    ai_res, err = _call_gemini_structured(
        user_prompt,
        system_prompt,
        NL2SQLSchema,
        api_key=api_key,
        force_offline=force_offline,
        thinking_level="low",
    )
    if ai_res is not None:
        try:
            clean_sql = validate_readonly_sql(ai_res.sql)
            return {
                "sql": clean_sql,
                "explanation": ai_res.explanation,
                "source_mode": "GEMINI_API",
                "fallback_reason": "",
            }
        except ValueError as val_err:
            err = f"Generated SQL failed read-only check ({val_err}); using fallback."

    # Offline fallback NL2SQL matcher
    fb = load_fallback_data()
    q_lower = question.lower()

    # Check if user asked about a specific IP address
    if ip_match := re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", question):
        ip_val = ip_match.group(1)
        return {
            "sql": f"SELECT id, timestamp, source_ip, dest_ip, dest_port, event_type, severity, username, hostname, raw_log FROM logs WHERE source_ip = '{ip_val}' OR dest_ip = '{ip_val}' ORDER BY id DESC LIMIT 100",
            "explanation": f"Searches all ingested logs involving IP address {ip_val}.",
            "source_mode": "OFFLINE_FALLBACK",
            "fallback_reason": err,
        }

    best_match = None
    best_score = 0
    for ex in fb.get("nl2sql_examples", []):
        score = sum(1 for kw in ex["keywords"] if kw in q_lower)
        if score > best_score:
            best_score = score
            best_match = ex

    chosen = best_match or fb["nl2sql_examples"][0]
    return {
        "sql": chosen["sql"],
        "explanation": chosen["explanation"],
        "source_mode": "OFFLINE_FALLBACK",
        "fallback_reason": err,
    }


# ---------------------------------------------------------------------------
# 6. Payload De-obfuscator (Deterministic Multi-Layer + Gemini Behavioral)
# ---------------------------------------------------------------------------


def deterministic_deobfuscate(payload: str) -> dict[str, Any]:
    """Perform real local decoding (URL, PowerShell UTF-16LE Base64, Base64, Hex, backtick cleanup)."""
    layers: list[str] = []
    decoded_variants: list[str] = []
    working = payload.strip()

    # 1. URL decode
    if "%" in working and re.search(r"%[0-9A-Fa-f]{2}", working):
        unquoted = urllib.parse.unquote(working)
        if unquoted != working:
            layers.append("URL Percent-Encoding")
            decoded_variants.append(unquoted)
            working = unquoted

    # 2. PowerShell tick & string concat cleanup
    if "`" in working:
        deticked = working.replace("`", "")
        if deticked != working:
            layers.append("PowerShell Backtick Stripping")
            decoded_variants.append(deticked)

    # 3. PowerShell -EncodedCommand (UTF-16LE Base64)
    for m in re.finditer(r"(?:-EncodedCommand|-enc|-e)\s+([A-Za-z0-9+/=]{12,})", working, re.IGNORECASE):
        b64_blob = m.group(1)
        try:
            raw_bytes = base64.b64decode(b64_blob + "=" * (-len(b64_blob) % 4))
            decoded_text = raw_bytes.decode("utf-16-le", errors="ignore").strip("\x00 ")
            if not decoded_text or sum(ch.isprintable() for ch in decoded_text) < len(decoded_text) * 0.6:
                decoded_text = raw_bytes.decode("utf-8", errors="ignore").strip()
            if decoded_text:
                layers.append("PowerShell UTF-16LE Base64 (-EncodedCommand)")
                decoded_variants.append(decoded_text)
        except (binascii.Error, ValueError):
            pass

    # 4. Generic Base64 strings (>= 16 chars)
    for m in re.finditer(r"\b([A-Za-z0-9+/]{16,}={0,2})\b", working):
        blob = m.group(1)
        # Skip if already handled via -EncodedCommand
        if any(blob in v for v in decoded_variants):
            continue
        try:
            raw_bytes = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            # Check UTF-8 readability
            utf8_txt = raw_bytes.decode("utf-8", errors="ignore")
            utf16_txt = raw_bytes.decode("utf-16-le", errors="ignore").strip("\x00 ")
            candidate = utf8_txt if len(utf8_txt) >= 6 and sum(32 <= ord(c) <= 126 or c in "\r\n\t" for c in utf8_txt) > len(utf8_txt) * 0.8 else (
                utf16_txt if len(utf16_txt) >= 6 and sum(32 <= ord(c) <= 126 for c in utf16_txt) > len(utf16_txt) * 0.8 else ""
            )
            if candidate and candidate not in decoded_variants:
                layers.append("Base64 Payload Encoding")
                decoded_variants.append(candidate)
        except (binascii.Error, ValueError):
            pass

    # 5. Hex escapes (\xHH) or long hex tokens
    hex_escapes = re.findall(r"(?:\\x|0x)([0-9A-Fa-f]{2})", working)
    if len(hex_escapes) >= 4:
        try:
            hex_txt = bytes.fromhex("".join(hex_escapes)).decode("utf-8", errors="ignore")
            if hex_txt and sum(c.isprintable() for c in hex_txt) > len(hex_txt) * 0.7:
                layers.append("Hex Escape Encoding (\\xHH)")
                decoded_variants.append(hex_txt)
        except ValueError:
            pass

    combined_text = "\n".join([working, *decoded_variants])
    iocs: list[str] = []
    iocs.extend(re.findall(r"https?://[^\s'\"<>]+", combined_text))
    iocs.extend(re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", combined_text))
    iocs = list(dict.fromkeys(iocs))

    return {
        "layers": layers or ["Plaintext / Command Inspection"],
        "decoded_text": "\n---\n".join(decoded_variants) if decoded_variants else working,
        "extracted_iocs": iocs,
    }


def deobfuscate_payload(
    payload_text: str,
    api_key: str | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Decode obfuscated commands/payloads locally and enrich with Gemini behavioral analysis."""
    local = deterministic_deobfuscate(payload_text)

    system_prompt = (
        "You are a Malware Reverse Engineer and Threat Analyst. Analyze the raw payload and the deterministic "
        "decoded layers provided. Determine whether it is BENIGN, SUSPICIOUS, or MALICIOUS, identify MITRE techniques, "
        "reconstruct the exact attacker intent, and list IOCs and mitigation steps."
    )
    user_prompt = (
        f"Raw Payload:\n{payload_text}\n\n"
        f"Locally Detected Obfuscation Layers: {local['layers']}\n"
        f"Locally Decoded Text:\n{local['decoded_text']}\n"
        f"Locally Extracted IOCs: {local['extracted_iocs']}"
    )

    ai_res, err = _call_gemini_structured(
        user_prompt,
        system_prompt,
        DeobfuscationSchema,
        api_key=api_key,
        force_offline=force_offline,
        thinking_level="low",
    )
    if ai_res is not None:
        res = ai_res.model_dump()
        res["local_decoded"] = local["decoded_text"]
        res["extracted_iocs"] = list(dict.fromkeys(local["extracted_iocs"] + res["extracted_iocs"]))
        res["source_mode"] = "GEMINI_API"
        res["fallback_reason"] = ""
        return res

    # Offline fallback combining real local decode + heuristic / fallback matching
    fb = load_fallback_data()
    sample_match = next(
        (s for s in fb.get("deobfuscation_samples", []) if s["payload"].strip() == payload_text.strip()),
        None,
    )
    decoded_lower = (payload_text + " " + local["decoded_text"]).lower()

    if sample_match:
        verdict = sample_match["verdict"]
        tech = sample_match["mitre_technique"]
        summary = sample_match["summary"]
    elif any(k in decoded_lower for k in ("iex", "downloadstring", "| sh", "| bash", "/dev/tcp", "vssadmin", "minidump", "169.254.169.254", "union select")):
        verdict = "MALICIOUS"
        tech = "T1059 / T1027 (Deobfuscation)"
        summary = "Decoded payload contains high-risk execution cradles, credential theft, or exploit patterns."
    elif len(local["layers"]) > 1 or local["extracted_iocs"]:
        verdict = "SUSPICIOUS"
        tech = "T1027 (Obfuscated Files or Information)"
        summary = "Payload uses encoding layers and/or network indicators that warrant SOC verification."
    else:
        verdict = "BENIGN"
        tech = "None"
        summary = "No overt obfuscation layers or malicious execution primitives detected."

    return {
        "verdict": verdict,
        "mitre_technique": tech,
        "summary": summary,
        "decoded_intent": local["decoded_text"],
        "local_decoded": local["decoded_text"],
        "obfuscation_layers": local["layers"],
        "extracted_iocs": local["extracted_iocs"],
        "recommended_action": (
            "Block extracted C2 URLs/IPs, quarantine originating host, and deploy YARA/regex rule."
            if verdict == "MALICIOUS"
            else "Review context in SIEM log timeline."
        ),
        "source_mode": "OFFLINE_FALLBACK",
        "fallback_reason": err,
    }
