"""Log parsing (.log/.txt/.csv/.json), baseline traffic synthesis, and UDP Syslog receiver."""

from __future__ import annotations

import csv
import io
import json
import queue
import random
import re
import socket
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from database import ALLOWED_SEVERITIES, utc_now_iso

_SYSLOG_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$")
_RFC5424_RE = re.compile(
    r"^(?:\d+\s+)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?(?:\s+\S+){0,2}\s*[:-]?\s*(.*)$"
)
_RFC3164_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_APACHE_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)\s+[^"]+"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
_SSH_FAIL_RE = re.compile(
    r"Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(\d+)",
    re.IGNORECASE,
)
_SSH_OK_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(\d+)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_KV_PAIR_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\S+)')


def _normalize_timestamp(raw_ts: str | None) -> str:
    """Convert common log timestamp formats to ISO-8601 UTC."""
    if not raw_ts or not str(raw_ts).strip():
        return utc_now_iso()
    ts = str(raw_ts).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", ts):
        try:
            cleaned = ts.replace(" ", "T")
            if cleaned.endswith("Z"):
                return cleaned
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass

    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%b %d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            if fmt == "%b %d %H:%M:%S":
                current_year = datetime.now(timezone.utc).year
                dt = datetime.strptime(f"{current_year} {ts}", "%Y %b %d %H:%M:%S")
            else:
                dt = datetime.strptime(ts, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return utc_now_iso()


def _severity_from_pri(pri: int) -> str:
    """Map syslog severity nibble (0..7) to SIEM severity levels."""
    sev_num = pri & 0x07
    if sev_num <= 2:
        return "CRITICAL"
    if sev_num == 3:
        return "HIGH"
    if sev_num == 4:
        return "MEDIUM"
    return "LOW"


def _classify_message(
    msg: str,
    default_severity: str = "LOW",
    default_event_type: str = "SYSLOG",
) -> dict[str, Any]:
    """Extract IPs, ports, user, event_type, action, and severity from a log body."""
    lower = msg.lower()
    kv: dict[str, str] = {}
    for k, v in _KV_PAIR_RE.findall(msg):
        kv[k.lower()] = v.strip('"')

    ips = _IPV4_RE.findall(msg)
    source_ip = kv.get("src") or kv.get("src_ip") or kv.get("source_ip") or kv.get("client") or (ips[0] if ips else "")
    dest_ip = kv.get("dst") or kv.get("dst_ip") or kv.get("dest_ip") or (ips[1] if len(ips) > 1 else "")
    port_raw = kv.get("dpt") or kv.get("dest_port") or kv.get("port") or kv.get("dport") or "0"
    dest_port = int(port_raw) if str(port_raw).isdigit() else 0
    protocol = (kv.get("proto") or kv.get("protocol") or "TCP").upper()
    username = kv.get("user") or kv.get("username") or ""
    hostname = kv.get("host") or kv.get("hostname") or ""
    action = (kv.get("action") or "ALLOW").upper()
    event_type = default_event_type
    severity = default_severity

    if m_fail := _SSH_FAIL_RE.search(msg):
        username = m_fail.group(1)
        source_ip = m_fail.group(2)
        dest_port = 22
        event_type = "AUTH_FAIL"
        action = "DENY"
        severity = "MEDIUM"
    elif m_ok := _SSH_OK_RE.search(msg):
        username = m_ok.group(1)
        source_ip = m_ok.group(2)
        dest_port = 22
        event_type = "AUTH_SUCCESS"
        action = "ALLOW"
        severity = "LOW"
    elif "eventid=4625" in lower or "authentication failure" in lower or "failed login" in lower:
        event_type = "AUTH_FAIL"
        action = "DENY"
        severity = "MEDIUM"
    elif "eventid=4624" in lower:
        event_type = "AUTH_SUCCESS"
        action = "ALLOW"
    elif any(tok in lower for tok in ("cmd=", "powershell", "vssadmin", "rundll32", "auditd:", "sysmon:", "base64 -d")):
        event_type = "PROCESS_EXEC"
        action = "EXEC"
    elif any(tok in lower for tok in ("coredns", "dns_query", "query=")) and "type=" in lower:
        event_type = "DNS_QUERY"
        protocol = "UDP"
        if dest_port == 0:
            dest_port = 53
    elif any(tok in lower for tok in ("fim:", "file=", "/etc/shadow", ".locked")):
        event_type = "FILE_ACCESS"
    elif any(tok in lower for tok in ("netflow:", "fw-", "iptables", "ufw", "outbound_transfer", "lateral_probe", "dpt=")):
        event_type = "NETWORK_CONN"
        if any(w in lower for w in ("deny", "drop", "block")):
            action = "DENY"

    if any(tok in lower for tok in ("critical", "ransom", "mimikatz", "sekurlsa", "vssadmin", "comsvcs.dll", "169.254.169.254", ".locked", "tar.gz.enc")):
        severity = "CRITICAL"
    elif any(tok in lower for tok in ("union select", "sqlmap", "nuclei", "-encodedcommand", "base64 -d", "not in sudoers", "lateral_probe", "alert")):
        if severity in ("LOW", "MEDIUM"):
            severity = "HIGH"
    elif any(tok in lower for tok in ("warn", "error", "deny", "failed", "404 ", "500 ")) and severity == "LOW":
        severity = "MEDIUM"

    return {
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "protocol": protocol,
        "event_type": event_type,
        "severity": severity if severity in ALLOWED_SEVERITIES else "LOW",
        "username": username,
        "hostname": hostname,
        "action": action,
    }


def parse_log_line(line: str, source_feed: str = "uploaded") -> dict[str, Any] | None:
    """Parse a single raw log line (JSON, Syslog, Apache/Nginx, or generic) into a normalized event."""
    text = (line or "").strip()
    if not text:
        return None

    # 1. JSON log line
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                raw_msg = str(obj.get("raw_log") or obj.get("message") or obj.get("msg") or text)
                classified = _classify_message(raw_msg)
                sev = str(obj.get("severity") or obj.get("level") or classified["severity"]).upper()
                if sev not in ALLOWED_SEVERITIES:
                    sev = classified["severity"]
                return {
                    "timestamp": _normalize_timestamp(obj.get("timestamp") or obj.get("ts") or obj.get("time")),
                    "source_ip": str(obj.get("source_ip") or obj.get("src_ip") or obj.get("src") or obj.get("client_ip") or classified["source_ip"]),
                    "dest_ip": str(obj.get("dest_ip") or obj.get("dst_ip") or obj.get("dst") or classified["dest_ip"]),
                    "dest_port": int(obj.get("dest_port") or obj.get("port") or obj.get("dpt") or classified["dest_port"] or 0),
                    "protocol": str(obj.get("protocol") or obj.get("proto") or classified["protocol"]).upper(),
                    "event_type": str(obj.get("event_type") or obj.get("type") or classified["event_type"]).upper(),
                    "severity": sev,
                    "username": str(obj.get("username") or obj.get("user") or classified["username"]),
                    "hostname": str(obj.get("hostname") or obj.get("host") or classified["hostname"]),
                    "action": str(obj.get("action") or classified["action"]).upper(),
                    "source_feed": source_feed,
                    "raw_log": raw_msg,
                    "mitre_tactic": str(obj.get("mitre_tactic") or ""),
                    "mitre_technique": str(obj.get("mitre_technique") or ""),
                }
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    # 2. Strip optional Syslog PRI header
    pri_severity = "LOW"
    body = text
    if m_pri := _SYSLOG_PRI_RE.match(body):
        pri_severity = _severity_from_pri(int(m_pri.group(1)))
        body = m_pri.group(2).strip()

    # 3. Apache / Nginx combined access log
    if m_http := _APACHE_RE.match(body):
        src_ip, user, raw_ts, method, path, status_str, _bytes, _ref, ua = m_http.groups()
        status_code = int(status_str)
        classified = _classify_message(body, default_severity=pri_severity, default_event_type="HTTP_REQUEST")
        sev = "HIGH" if status_code >= 500 or any(s in body.lower() for s in ("union", "169.254.169.254", "sqlmap", "nuclei", ".env")) else (
            "MEDIUM" if status_code >= 400 else "LOW"
        )
        return {
            "timestamp": _normalize_timestamp(raw_ts),
            "source_ip": src_ip,
            "dest_ip": classified["dest_ip"] or "10.0.5.20",
            "dest_port": 443,
            "protocol": "HTTPS",
            "event_type": "HTTP_REQUEST",
            "severity": sev,
            "username": "" if user == "-" else user,
            "hostname": classified["hostname"] or "web-prod-01",
            "action": "DENY" if status_code in (401, 403) else ("ALERT" if status_code >= 400 else "ALLOW"),
            "source_feed": source_feed,
            "raw_log": text,
        }

    # 4. RFC 5424 or RFC 3164 Syslog
    ts_str = None
    hostname = ""
    msg_part = body
    if m_5424 := _RFC5424_RE.match(body):
        ts_str, hostname, app, _pid, rest = m_5424.groups()
        msg_part = f"{app}: {rest}".strip()
    elif m_3164 := _RFC3164_RE.match(body):
        ts_str, hostname, app, _pid, rest = m_3164.groups()
        msg_part = f"{app}: {rest}".strip()

    classified = _classify_message(msg_part, default_severity=pri_severity)
    if hostname and not classified["hostname"]:
        classified["hostname"] = hostname

    return {
        "timestamp": _normalize_timestamp(ts_str),
        "source_ip": classified["source_ip"],
        "dest_ip": classified["dest_ip"],
        "dest_port": classified["dest_port"],
        "protocol": classified["protocol"],
        "event_type": classified["event_type"],
        "severity": classified["severity"],
        "username": classified["username"],
        "hostname": classified["hostname"] or "sensor-01",
        "action": classified["action"],
        "source_feed": source_feed,
        "raw_log": text,
    }


def _decode_bytes(raw_bytes: bytes) -> str:
    """Decode uploaded bytes using UTF-8 with Latin-1 fallback."""
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace")


def parse_uploaded_file(filename: str, raw_bytes: bytes, source_feed: str = "uploaded") -> dict[str, Any]:
    """Parse uploaded .csv, .json/.jsonl, or .log/.txt files into normalized SIEM events."""
    text = _decode_bytes(raw_bytes)
    lower_name = filename.lower()
    events: list[dict[str, Any]] = []
    skipped = 0

    if lower_name.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        total = 0
        for row in reader:
            total += 1
            norm_row = {str(k).strip().lower(): (str(v).strip() if v is not None else "") for k, v in row.items() if k}
            raw_log = (
                norm_row.get("raw_log")
                or norm_row.get("message")
                or norm_row.get("msg")
                or norm_row.get("log")
                or " ".join(f"{k}={v}" for k, v in norm_row.items() if v)
            )
            if not raw_log:
                skipped += 1
                continue
            classified = _classify_message(raw_log)
            sev = (norm_row.get("severity") or norm_row.get("level") or classified["severity"]).upper()
            if sev not in ALLOWED_SEVERITIES:
                sev = classified["severity"]
            port_val = norm_row.get("dest_port") or norm_row.get("port") or norm_row.get("dpt") or str(classified["dest_port"])
            events.append(
                {
                    "timestamp": _normalize_timestamp(norm_row.get("timestamp") or norm_row.get("time") or norm_row.get("date")),
                    "source_ip": norm_row.get("source_ip") or norm_row.get("src_ip") or norm_row.get("src") or norm_row.get("ip") or classified["source_ip"],
                    "dest_ip": norm_row.get("dest_ip") or norm_row.get("dst_ip") or norm_row.get("dst") or classified["dest_ip"],
                    "dest_port": int(port_val) if str(port_val).isdigit() else 0,
                    "protocol": (norm_row.get("protocol") or norm_row.get("proto") or classified["protocol"]).upper(),
                    "event_type": (norm_row.get("event_type") or norm_row.get("type") or classified["event_type"]).upper(),
                    "severity": sev,
                    "username": norm_row.get("username") or norm_row.get("user") or classified["username"],
                    "hostname": norm_row.get("hostname") or norm_row.get("host") or classified["hostname"] or "csv-import",
                    "action": (norm_row.get("action") or classified["action"]).upper(),
                    "source_feed": source_feed,
                    "raw_log": raw_log,
                }
            )
        return {
            "events": events,
            "format": "CSV",
            "total_lines": total,
            "parsed_count": len(events),
            "skipped_count": skipped,
        }

    if lower_name.endswith(".json"):
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                items = json.loads(stripped)
                if isinstance(items, list):
                    for item in items:
                        parsed = parse_log_line(json.dumps(item), source_feed=source_feed)
                        if parsed:
                            events.append(parsed)
                        else:
                            skipped += 1
                    return {
                        "events": events,
                        "format": "JSON Array",
                        "total_lines": len(items),
                        "parsed_count": len(events),
                        "skipped_count": skipped,
                    }
            except json.JSONDecodeError:
                pass

    lines = [ln for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        parsed = parse_log_line(ln, source_feed=source_feed)
        if parsed:
            events.append(parsed)
        else:
            skipped += 1
    fmt = "JSONL/NDJSON" if lower_name.endswith((".jsonl", ".ndjson", ".json")) else "Text/Syslog"
    return {
        "events": events,
        "format": fmt,
        "total_lines": len(lines),
        "parsed_count": len(events),
        "skipped_count": skipped,
    }


def generate_baseline_traffic(count: int = 32, seed: int | None = None) -> list[dict[str, Any]]:
    """Generate realistic benign enterprise telemetry to populate SOC baseline views."""
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    corp_users = ["a.patel", "m.chen", "e.rodriguez", "k.okafor", "ops_ci"]
    workstations = ["10.0.10.12", "10.0.10.18", "10.0.10.25", "10.0.10.31", "192.168.50.14"]
    hosts = ["web-prod-01", "api-gw-01", "bastion-01", "app-srv-02", "db-replica-01"]
    domains = ["api.internal.corp", "github.com", "pypi.org", "ntp.ubuntu.com", "sso.corp.local"]
    paths = ["/api/v1/health", "/api/v1/orders", "/dashboard", "/static/app.js", "/auth/session"]

    events: list[dict[str, Any]] = []
    for idx in range(max(1, count)):
        ts = (now - timedelta(seconds=(count - idx) * rng.randint(45, 160))).strftime("%Y-%m-%dT%H:%M:%SZ")
        user = rng.choice(corp_users)
        src_ip = rng.choice(workstations)
        host = rng.choice(hosts)
        roll = rng.random()

        if roll < 0.35:
            path = rng.choice(paths)
            events.append(
                {
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "dest_ip": "10.0.5.20",
                    "dest_port": 443,
                    "protocol": "HTTPS",
                    "event_type": "HTTP_REQUEST",
                    "severity": "LOW",
                    "username": user,
                    "hostname": "web-prod-01",
                    "action": "ALLOW",
                    "source_feed": "baseline",
                    "raw_log": f'{src_ip} - {user} [{ts}] "GET {path} HTTP/1.1" 200 {rng.randint(240, 4200)} "-" "Mozilla/5.0"',
                }
            )
        elif roll < 0.60:
            dom = rng.choice(domains)
            events.append(
                {
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "dest_ip": "10.0.0.2",
                    "dest_port": 53,
                    "protocol": "UDP",
                    "event_type": "DNS_QUERY",
                    "severity": "LOW",
                    "username": user,
                    "hostname": host,
                    "action": "ALLOW",
                    "source_feed": "baseline",
                    "raw_log": f"coredns: client={src_ip} query={dom} type=A status=NOERROR",
                }
            )
        elif roll < 0.82:
            events.append(
                {
                    "timestamp": ts,
                    "source_ip": "192.168.50.14",
                    "dest_ip": "10.0.1.10",
                    "dest_port": 22,
                    "protocol": "TCP",
                    "event_type": "AUTH_SUCCESS",
                    "severity": "LOW",
                    "username": user,
                    "hostname": "bastion-01",
                    "action": "ALLOW",
                    "source_feed": "baseline",
                    "raw_log": f"sshd[2104]: Accepted publickey for {user} from 192.168.50.14 port {rng.randint(40000, 62000)} ssh2",
                }
            )
        elif roll < 0.94:
            events.append(
                {
                    "timestamp": ts,
                    "source_ip": "10.0.2.15",
                    "dest_ip": "10.0.2.50",
                    "dest_port": 5432,
                    "protocol": "TCP",
                    "event_type": "NETWORK_CONN",
                    "severity": "LOW",
                    "username": "ops_ci",
                    "hostname": "api-gw-01",
                    "action": "ALLOW",
                    "source_feed": "baseline",
                    "raw_log": "netflow: src=10.0.2.15 dst=10.0.2.50 dpt=5432 proto=TCP bytes=4096 action=ALLOW app=orders-api",
                }
            )
        else:
            # Occasional harmless typo login
            events.append(
                {
                    "timestamp": ts,
                    "source_ip": src_ip,
                    "dest_ip": "10.0.1.10",
                    "dest_port": 22,
                    "protocol": "TCP",
                    "event_type": "AUTH_FAIL",
                    "severity": "LOW",
                    "username": user,
                    "hostname": "bastion-01",
                    "action": "DENY",
                    "source_feed": "baseline",
                    "raw_log": f"sshd[2199]: Failed password for {user} from {src_ip} port {rng.randint(40000, 62000)} ssh2",
                }
            )
    return events


class SyslogUDPServer:
    """Thread-safe background UDP Syslog receiver queuing incoming datagrams for SIEM ingestion."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5514) -> None:
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._queue: queue.Queue[tuple[str, str, str]] = queue.Queue(maxsize=2000)
        self.packets_received: int = 0
        self.last_error: str = ""
        self.running: bool = False

    def start(self, host: str | None = None, port: int | None = None) -> tuple[bool, str]:
        """Start listening on UDP host:port in a background daemon thread."""
        with self._lock:
            if self.running:
                return True, f"Already listening on {self.host}:{self.port}"
            if host:
                self.host = host
            if port:
                self.port = int(port)

            self._stop_event.clear()
            self.last_error = ""
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(0.4)
                sock.bind((self.host, self.port))
                self._sock = sock
            except OSError as exc:
                self.last_error = str(exc)
                self.running = False
                return False, f"Failed to bind UDP {self.host}:{self.port}: {exc}"

            self.running = True
            self._thread = threading.Thread(target=self._serve_loop, name="MiniSIEM-SyslogUDP", daemon=True)
            self._thread.start()
            return True, f"UDP Syslog listener active on {self.host}:{self.port}"

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break

            msg = data.decode("utf-8", errors="replace").strip()
            if not msg:
                continue
            self.packets_received += 1
            try:
                self._queue.put_nowait((utc_now_iso(), addr[0], msg))
            except queue.Full:
                try:
                    self._queue.get_nowait()
                    self._queue.put_nowait((utc_now_iso(), addr[0], msg))
                except queue.Empty:
                    pass

        self.running = False

    def stop(self) -> None:
        """Stop the UDP Syslog listener and release the socket cleanly."""
        with self._lock:
            self._stop_event.set()
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            if self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=1.5)
            self._thread = None
            self.running = False

    def drain_events(self, max_items: int = 200) -> list[dict[str, Any]]:
        """Drain queued UDP datagrams and parse them into normalized SIEM events."""
        events: list[dict[str, Any]] = []
        for _ in range(max_items):
            try:
                recv_ts, peer_ip, raw_msg = self._queue.get_nowait()
            except queue.Empty:
                break
            parsed = parse_log_line(raw_msg, source_feed="syslog_udp")
            if parsed:
                if not parsed.get("source_ip"):
                    parsed["source_ip"] = peer_ip
                if not parsed.get("timestamp"):
                    parsed["timestamp"] = recv_ts
                events.append(parsed)
        return events

    def status(self) -> dict[str, Any]:
        """Return listener runtime status."""
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "queued_packets": self._queue.qsize(),
            "packets_received": self.packets_received,
            "last_error": self.last_error,
        }


def send_test_syslog_packet(host: str, port: int, message: str) -> None:
    """Send a single UDP syslog packet to a running SyslogUDPServer for testing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(message.encode("utf-8"), (host, int(port)))
