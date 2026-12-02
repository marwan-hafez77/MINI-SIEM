# 🛡️ SentinelAI Mini SIEM

**AI-Powered Security Information and Event Management (SIEM) System** featuring multi-engine deterministic threat detection, cross-event kill-chain correlation, deception honeypots, a hardened read-only SQLite analytics engine, and autonomous **Gemini Red / Blue / Purple Team** security agents.

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Project Structure](#-project-structure)
- [Tech Stack](#-tech-stack)
- [Quick Start & Installation](#-quick-start--installation)
- [Configuration (.env)](#-configuration-env)
- [SOC Dashboard Walkthrough](#-soc-dashboard-walkthrough)
- [Running Automated Tests](#-running-automated-tests)
- [Security Hardening](#-security-hardening)

---

## 🔍 Overview

**SentinelAI Mini SIEM** is a modular, end-to-end Security Operations Center (SOC) platform built entirely in Python. It bridges traditional deterministic telemetry processing—such as multi-format log parsing, live UDP Syslog ingestion, windowed threshold rules, Shannon entropy anomaly scoring, and canary honeypots—with six structured **Gemini AI (`gemini-4-hydrogen`)** security agents.

To ensure uninterrupted demonstrations and testing without external dependencies or API rate limits, the platform includes an **Automatic Offline Fallback Engine** (`fallback_scenarios.json`) that seamlessly supplies realistic multi-stage attack telemetry, AI triage playbooks, generated detection rules, and NL2SQL presets whenever offline mode is enabled or an API key is absent.

---

## ✨ Key Features

### 1. Multi-Format Log Ingestion & Live Syslog
- **File & Paste Ingestion:** Supports `.log`, `.txt`, `.csv`, `.json`, and `.jsonl` (NDJSON) formats.
- **Protocol Parsers:** Normalizes RFC 3164 & RFC 5424 Syslog, Apache/Nginx combined access logs, SSH auth logs, Firewall key-value pairs, Auditd/Sysmon process cradles, and CoreDNS queries into ISO-8601 UTC telemetry.
- **Live UDP Syslog Listener:** Thread-safe daemon socket receiver (`127.0.0.1:5514`) backed by a bounded queue and built-in test packet sender.
- **Baseline Traffic Generator:** Synthesizes realistic corporate HTTP, DNS, SSH, and database activity for noise-floor simulation.

### 2. Multi-Engine Detection & Correlation
- **Threat Enrichment:** Classifies IP scope (`EXTERNAL_PUBLIC`, `INTERNAL_PRIVATE`, `CLOUD_METADATA_LINK_LOCAL`), assigns asset criticality tiers (`TIER-0` to `TIER-2`), and calculates payload Shannon entropy.
- **Signature & Threshold Rules (`RULE-001` – `RULE-008`):** Evaluates regex patterns and windowed actor thresholds (SSH brute force, SQLi probes, path traversal, Base64/PowerShell execution, sudo escalation, port scans) with alert deduplication.
- **Deception Honeypots (`HP-1` – `HP-5`):** Monitors canary decoys (`10.0.99.250`, port `4444`, `svc_backup_admin`, `/etc/shadow.bak`, `/.env.production`) to trigger immediate `CRITICAL` alerts with `0.99` confidence.
- **Statistical Anomaly Detection:** Flags high-entropy DNS tunneling subdomains, obfuscated command lines, rare outbound ports, and Z-score velocity spikes.
- **Kill-Chain Correlation & Attack Graph:** Links multi-stage compromises (`CORR-001` brute-force-to-compromise, `CORR-002` multi-tactic actor chains) and renders a layered Plotly attack path network graph.

### 3. Six Gemini AI Security Agents (`google-genai` + Pydantic)
- **Red Team Simulator:** Generates chronological multi-stage attack campaigns, evasion notes, and attack path graphs.
- **Blue Team Triage:** Produces structured root-cause analysis, IOC extraction, MITRE ATT&CK mappings, remediation playbooks, and containment recommendations.
- **Purple Team Closed-Loop Optimizer:** Executes an automated **Attack → Coverage Audit → Gap Analysis → AI Rule Synthesis → Re-Verification** pipeline to achieve 100% detection coverage.
- **AI Rule Generator:** Converts natural-language threat-hunting intent or raw log samples into validated regex detection rules.
- **NL2SQL Threat Hunter:** Translates plain-English SOC questions into read-only SQLite `SELECT` queries.
- **Payload De-obfuscator:** Combines local deterministic decoders (URL encoding, PowerShell backticks, UTF-16LE `-EncodedCommand`, Base64, `\xHH` hex) with AI behavioral verdicts.

---

## 🏗️ System Architecture

```text
+-----------------------------------+       +----------------------------------------+
| 1. Log Ingestion                  |       | 2. Detection & Enrichment              |
|    (log_ingestion.py)             | ----> |    (log_processor.py)                  |
|  - File Uploads (.log/.csv/.json) |       |  - IP Scope, Asset Tier & Entropy      |
|  - RFC 3164/5424 & Apache/Nginx   |       |  - Regex & Windowed Rules (RULE-001..8)|
|  - Live UDP Syslog (5514)         |       |  - Deception Honeypots (HP-1..5)       |
|  - Baseline Traffic Generator     |       |  - Anomaly & Kill-Chain Correlation    |
+-----------------------------------+       +----------------------------------------+
                                                                 |
                                                                 v
+-----------------------------------+       +----------------------------------------+
| 4. Gemini 4 Hydrogen AI + Fallback| <---- | 3. Hardened SQLite Persistence         |
|    (ai_agents.py)                 |       |    (database.py -> siem.db)            |
|  - Red / Blue / Purple Agents     |       |  - WAL Mode & Foreign Keys             |
|  - AI Rule Gen & NL2SQL Hunter    |       |  - 6 Normalized Relational Tables      |
|  - Deterministic + AI Deobfuscator|       |  - C-Level Read-Only SQL Authorizer    |
+-----------------------------------+       +----------------------------------------+
                  |                                              |
                  +---------------------->+----------------------+
                                          v
                        +-----------------------------------+
                        | 5. Dark-Themed SOC Dashboard      |
                        |    (app.py - Streamlit + Plotly)  |
                        |  - 6 Interactive Analyst Tabs     |
                        +-----------------------------------+
```

---

## 📁 Project Structure

```text
mini_siem/
├── app.py                        # Main 6-tab Streamlit SOC Dashboard & Plotly visualizations
├── database.py                   # SQLite WAL schema, default rules/honeypots, read-only SQL runner
├── ai_agents.py                  # Gemini AI agents, deterministic decoders, and offline fallback logic
├── log_processor.py              # Enrichment, honeypots, rule engine, anomaly detector, correlation
├── log_ingestion.py              # Multi-format log parsers, baseline generator, UDP Syslog server
├── fallback_scenarios.json       # 3 pre-built multi-stage attack scenarios & offline AI responses
├── requirements.txt              # Python package dependencies
├── .env.example                  # Environment configuration template
├── .gitignore                    # Excludes .env, SQLite databases (*.db*), .venv, and __pycache__
├── .streamlit/
│   └── config.toml               # Custom Dark SOC theme (#0B1120 canvas, Inter & JetBrains Mono)
└── tests/
    └── test_mini_siem.py         # Automated pytest & Streamlit AppTest verification suite
```

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Runtime** | Python 3.10+ (tested on 3.13) | Core application runtime |
| **SOC Dashboard** | Streamlit (`>= 1.57.0`) & Plotly | Dark-themed multi-tab interface, KPI sparklines, and attack graphs |
| **Data & Analytics** | Pandas & SQLite (`WAL` mode) | Telemetry processing and relational storage (`siem.db`) |
| **AI Orchestration** | `google-genai` & Pydantic | Structured `gemini-4-hydrogen` Interactions API with JSON Schema validation |
| **Testing** | `pytest` & Streamlit `AppTest` | Unit, security sandbox, UDP loopback, AI mock, and UI smoke tests |

---

## 🚀 Quick Start & Installation

### 1. Clone the Repository
```bash
git clone https://github.com/marwan-hafez77/MINI-SIEM.git
cd MINI-SIEM
```

### 2. Create and Activate a Virtual Environment
**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Copy `.env.example` to `.env` and add your Gemini API key (optional—the app automatically runs in Offline Demo Mode if no key is provided):

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

**Linux / macOS:**
```bash
cp .env.example .env
```

### 5. Launch the SOC Dashboard
```bash
streamlit run app.py --server.port 8501
```
Open your browser and navigate to **`http://localhost:8501`**.

---

## ⚙️ Configuration (`.env`)

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | *(empty)* | Your Google AI Studio API key (leave empty to use Offline Fallback Mode) |
| `GEMINI_MODEL` | `gemini-4-hydrogen` | Gemini model ID used by `google-genai` Interactions API |
| `SIEM_DB_PATH` | `siem.db` | File path for the local SQLite database |
| `SYSLOG_HOST` | `127.0.0.1` | Bind address for the live UDP Syslog listener |
| `SYSLOG_PORT` | `5514` | UDP port for incoming Syslog packets |

> **Security Note:** Never commit your `.env` file or API keys to GitHub. `.env` and `*.db*` are excluded via `.gitignore`.

---

## 🖥️ SOC Dashboard Walkthrough

1. **SOC Overview:** Live KPI cards with sparklines, severity timeline, MITRE ATT&CK tactic breakdown, interactive Plotly Attack Path Graph, and alert queue with quick containment actions.
2. **Logs & Ingestion:** Upload log files, paste raw telemetry, control the live UDP Syslog listener, and inspect enriched JSON payloads.
3. **Blue Team Triage:** Generate or view cached AI triage reports, IOC tables, MITRE steps, remediation playbooks, and execute one-click containment (`BLOCK_IP`, `DISABLE_USER`, `ISOLATE_HOST`).
4. **Red / Purple Lab:** Launch Red Team attack simulations or run the automated Purple Team Closed-Loop exercise with before/after detection coverage metrics.
5. **Rules, Honeypots & De-obfuscator:** Create AI-generated or custom regex detection rules, manage deception honeypot traps, and decode obfuscated PowerShell/Base64/Hex payloads.
6. **NL2SQL Threat Hunter:** Query the SIEM database using natural language or run validated read-only `SELECT`/`WITH` queries with CSV export.

---

## 🧪 Running Automated Tests

The test suite verifies database schema integrity, read-only SQL sandbox protections, log parsers, live UDP Syslog loopback, anomaly/correlation engines, AI fallback/mock behavior, and headless Streamlit UI rendering:

```bash
pytest -v
```

---

## 🔒 Security Hardening

To safely execute AI-generated and analyst-written SQL queries in the **NL2SQL Threat Hunter**, `database.py` enforces four layers of defense:
1. **Comment & Literal Stripping:** Removes `--`, `/* ... */`, and quoted string literals prior to validation.
2. **Strict Keyword Allowlisting:** Accepts only single-statement `SELECT` or `WITH` queries and blocks all DDL/DML/PRAGMA commands.
3. **C-Level Read-Only Authorizer:** Opens SQLite in `?mode=ro` URI mode and attaches `conn.set_authorizer()` permitting only `SQLITE_SELECT`, `SQLITE_READ`, and `SQLITE_FUNCTION`.
4. **Execution & Row Caps:** Aborts queries exceeding `2,000,000` VM steps via `set_progress_handler()` and caps output at `200` rows.
