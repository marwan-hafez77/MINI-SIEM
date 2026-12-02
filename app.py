"""SentinelAI Mini SIEM — Production Dark-Themed SOC Dashboard (Streamlit)."""

from __future__ import annotations

import json
import os
import re
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

from ai_agents import (
    check_ai_status,
    deobfuscate_payload,
    generate_detection_rule,
    load_fallback_data,
    nl_to_sql_query,
    run_blue_team_triage,
    run_purple_team_loop,
    run_red_team_simulation,
)
from database import (
    ALLOWED_ALERT_STATUSES,
    ALLOWED_RULE_FIELDS,
    ALLOWED_SEVERITIES,
    add_honeypot,
    add_response_action,
    delete_rule,
    get_alert_by_id,
    get_alerts,
    get_connection,
    get_dashboard_metrics,
    get_honeypots,
    get_logs,
    get_logs_by_ids,
    get_purple_reports,
    get_response_actions,
    get_rules,
    init_db,
    is_ip_blocked,
    reset_siem_data,
    run_readonly_query,
    toggle_honeypot,
    toggle_rule,
    update_alert,
    upsert_rule,
)
from log_ingestion import (
    SyslogUDPServer,
    generate_baseline_traffic,
    parse_log_line,
    parse_uploaded_file,
    send_test_syslog_packet,
)
from log_processor import build_attack_graph, process_and_ingest_events

load_dotenv()

st.set_page_config(
    page_title="SentinelAI Mini SIEM",
    page_icon=":material/security:",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Cached Resources & Initial Bootstrap
# ---------------------------------------------------------------------------


@st.cache_resource
def get_db_path() -> str:
    """Initialize SQLite schema once and return resolved database path."""
    return init_db()


@st.cache_resource
def get_syslog_receiver() -> SyslogUDPServer:
    """Singleton thread-safe UDP Syslog server across Streamlit reruns."""
    host = os.getenv("SYSLOG_HOST", "127.0.0.1")
    port = int(os.getenv("SYSLOG_PORT", "5514"))
    return SyslogUDPServer(host=host, port=port)


def init_session_state() -> None:
    """Initialize Streamlit session state defaults cleanly in one place."""
    defaults: dict[str, Any] = {
        "api_key_override": "",
        "force_offline": False,
        "red_team_result": None,
        "purple_loop_result": None,
        "ai_generated_rule": None,
        "nl2sql_result": None,
        "deobf_result": None,
        "deobf_textarea": "",
        "nl2sql_question_input": "",
        "selected_alert_id": None,
        "auto_seeded": False,
    }
    for k, v in defaults.items():
        st.session_state.setdefault(k, v)


def bootstrap_demo_data_if_empty(db_path: str) -> None:
    """Seed realistic baseline traffic and one attack chain if the SIEM DB is brand new."""
    if st.session_state.get("auto_seeded") or os.getenv("SIEM_DISABLE_AUTOSEED"):
        return
    with get_connection(db_path) as conn:
        metrics = get_dashboard_metrics(conn)
        if metrics["total_logs"] == 0:
            baseline = generate_baseline_traffic(count=24, seed=42)
            process_and_ingest_events(conn, baseline)
            sim = run_red_team_simulation("apt_ssh_lateral_exfil", force_offline=True)
            process_and_ingest_events(conn, sim["attack_logs"])
    st.session_state["auto_seeded"] = True


# ---------------------------------------------------------------------------
# Visualization Helpers
# ---------------------------------------------------------------------------


_SEVERITY_COLORS = {
    "CRITICAL": "#F87171",
    "HIGH": "#FB923C",
    "MEDIUM": "#FBBF24",
    "LOW": "#38BDF8",
}

_NODE_TYPE_STYLE = {
    "attacker": {"color": "#EF4444", "symbol": "diamond", "x": 0.0, "title": "External Attacker"},
    "host": {"color": "#38BDF8", "symbol": "square", "x": 1.6, "title": "Host / Server"},
    "user": {"color": "#FBBF24", "symbol": "circle", "x": 3.0, "title": "Account / Identity"},
    "honeypot": {"color": "#A78BFA", "symbol": "hexagon", "x": 4.2, "title": "Honeypot Decoy"},
    "asset": {"color": "#FB923C", "symbol": "square", "x": 4.4, "title": "Target Asset"},
    "c2": {"color": "#F43F5E", "symbol": "x", "x": 5.8, "title": "C2 / Exfiltration"},
}


def render_attack_path_figure(graph_data: dict[str, Any], title: str = "Correlated attack path graph") -> go.Figure:
    """Render an interactive layered Plotly directed attack path network graph."""
    nodes = graph_data.get("nodes") or []
    edges = graph_data.get("edges") or []

    fig = go.Figure()
    if not nodes:
        fig.update_layout(
            title=title,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.45)",
            font=dict(color="#94A3B8"),
            height=360,
            annotations=[
                dict(
                    text="No suspicious attack paths detected yet. Load a scenario or ingest attack logs.",
                    xref="paper",
                    yref="paper",
                    x=0.5,
                    y=0.5,
                    showarrow=False,
                    font=dict(size=14, color="#94A3B8"),
                )
            ],
            xaxis=dict(visible=False),
            yaxis=dict(visible=False),
        )
        return fig

    # Group nodes by lane x-coordinate for clean deterministic non-overlapping layout
    lanes: dict[float, list[dict[str, Any]]] = {}
    for node in nodes:
        ntype = node.get("type", "host")
        x_val = _NODE_TYPE_STYLE.get(ntype, _NODE_TYPE_STYLE["host"])["x"]
        lanes.setdefault(x_val, []).append(node)

    pos: dict[str, tuple[float, float]] = {}
    for x_val, lane_nodes in lanes.items():
        n = len(lane_nodes)
        for idx, node in enumerate(lane_nodes):
            y_val = (n - 1) / 2.0 - idx if n > 1 else 0.0
            pos[node["id"]] = (x_val, y_val * 1.4)

    # Edges as lines + midpoint annotations for direction/technique
    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    annotations: list[dict[str, Any]] = []
    for edge in edges:
        src = edge.get("source")
        dst = edge.get("target")
        if src not in pos or dst not in pos:
            continue
        x0, y0 = pos[src]
        x1, y1 = pos[dst]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

        annotations.append(
            dict(
                ax=x0,
                ay=y0,
                x=x1,
                y=y1,
                xref="x",
                yref="y",
                axref="x",
                ayref="y",
                showarrow=True,
                arrowhead=2,
                arrowsize=1.2,
                arrowwidth=1.6,
                arrowcolor="#64748B",
                standoff=14,
                startstandoff=14,
            )
        )
        lbl = str(edge.get("label") or "")
        if lbl:
            annotations.append(
                dict(
                    x=(x0 + x1) / 2.0,
                    y=(y0 + y1) / 2.0 + 0.14,
                    text=lbl[:26],
                    showarrow=False,
                    font=dict(size=10, color="#CBD5E1"),
                    bgcolor="rgba(15, 23, 42, 0.78)",
                    borderpad=2,
                )
            )

    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.6, color="#475569"),
            hoverinfo="none",
            showlegend=False,
        )
    )

    # Plot nodes grouped by node type for a clean interactive legend
    by_type: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        by_type.setdefault(node.get("type", "host"), []).append(node)

    for ntype, group in by_type.items():
        style = _NODE_TYPE_STYLE.get(ntype, _NODE_TYPE_STYLE["host"])
        fig.add_trace(
            go.Scatter(
                x=[pos[n["id"]][0] for n in group],
                y=[pos[n["id"]][1] for n in group],
                mode="markers+text",
                name=style["title"],
                text=[n["label"] for n in group],
                textposition="bottom center",
                textfont=dict(size=11, color="#E2E8F0"),
                marker=dict(
                    size=[min(34, 18 + int(n.get("count", 1)) * 2) for n in group],
                    color=style["color"],
                    symbol=style["symbol"],
                    line=dict(width=2, color="#0B1120"),
                ),
                hovertext=[
                    f"<b>{n['label']}</b><br>Role: {style['title']}<br>Risk: {n.get('risk', 'MEDIUM')}<br>Events: {n.get('count', 1)}"
                    for n in group
                ],
                hoverinfo="text",
            )
        )

    fig.update_layout(
        title=dict(text=title, font=dict(size=15, color="#E2E8F0")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.5)",
        font=dict(color="#E2E8F0"),
        height=400,
        margin=dict(l=20, r=20, t=48, b=28),
        annotations=annotations,
        legend=dict(orientation="h", yanchor="bottom", y=-0.16, xanchor="center", x=0.5),
        xaxis=dict(visible=False, range=[-0.8, 6.6]),
        yaxis=dict(visible=False),
    )
    return fig


def severity_badge_text(severity: str) -> str:
    """Format severity with Streamlit color badge markdown."""
    sev = (severity or "LOW").upper()
    color_map = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue"}
    return f":{color_map.get(sev, 'gray')}-badge[{sev}]"


def source_mode_badge(source_mode: str) -> str:
    """Format AI source mode badge."""
    if source_mode == "GEMINI_API":
        return ":green-badge[Gemini 4 Hydrogen Live]"
    return ":orange-badge[Offline Fallback Mode]"


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------


def render_sidebar(db_path: str, syslog_srv: SyslogUDPServer) -> tuple[list[str], list[str], str]:
    """Render SOC sidebar navigation status, AI settings, global filters, and lab controls."""
    with st.sidebar:
        st.title("SentinelAI SIEM", text_alignment="left")
        st.caption("Autonomous AI Security Operations Center")

        # AI Engine Status & Settings
        with st.container(border=True):
            st.markdown("**AI Engine Configuration**")
            st.session_state["force_offline"] = st.toggle(
                "Offline demo mode",
                value=st.session_state["force_offline"],
                help="Force pre-built offline scenarios even if a Gemini API key is configured.",
                key="sidebar_offline_toggle",
            )
            key_input = st.text_input(
                "Gemini API key override",
                value=st.session_state["api_key_override"],
                type="password",
                placeholder="Uses .env GEMINI_API_KEY if blank",
                key="sidebar_api_key",
            )
            st.session_state["api_key_override"] = key_input

            ai_stat = check_ai_status(
                override_key=st.session_state["api_key_override"],
                force_offline=st.session_state["force_offline"],
            )
            if ai_stat["available"]:
                st.badge(f"Live: {ai_stat['model']}", icon=":material/bolt:", color="green")
            else:
                st.badge("Offline fallback active", icon=":material/cloud_off:", color="orange")
            st.caption(ai_stat["reason"])

        # Global Telemetry Filters
        with st.container(border=True):
            st.markdown("**Global telemetry filters**")
            sev_filter = st.pills(
                "Severity",
                options=list(ALLOWED_SEVERITIES),
                default=list(ALLOWED_SEVERITIES),
                selection_mode="multi",
                key="global_sev_filter",
            )
            feed_filter = st.selectbox(
                "Source feed",
                options=["ALL", "baseline", "uploaded", "syslog_udp", "red_team_sim", "fallback_scenario"],
                key="global_feed_filter",
            )
            ip_filter = st.text_input(
                "Filter IP address",
                placeholder="e.g. 185.220.101.47",
                key="global_ip_filter",
            )

        # Quick Lab Telemetry Controls
        with st.container(border=True):
            st.markdown("**Telemetry & lab controls**")
            if st.button("Seed baseline traffic (+25)", icon=":material/add_chart:", width="stretch"):
                with get_connection(db_path) as conn:
                    res = process_and_ingest_events(conn, generate_baseline_traffic(count=25))
                st.toast(f"Ingested {res['ingested_count']} baseline events.", icon=":material/check_circle:")
                st.rerun()

            fb_data = load_fallback_data()
            scenario_names = {s["name"]: s["id"] for s in fb_data["scenarios"]}
            chosen_name = st.selectbox("Quick attack scenario", options=list(scenario_names.keys()), key="sidebar_quick_scenario")
            if st.button("Inject attack scenario", icon=":material/bug_report:", type="primary", width="stretch"):
                sim = run_red_team_simulation(scenario_names[chosen_name], force_offline=True)
                with get_connection(db_path) as conn:
                    res = process_and_ingest_events(conn, sim["attack_logs"])
                st.toast(
                    f"Injected {res['ingested_count']} attack events -> {res['total_alerts_created']} alerts!",
                    icon=":material/warning:",
                )
                st.rerun()

            syslog_stat = syslog_srv.status()
            if syslog_stat["running"]:
                st.caption(
                    f":green-badge[Syslog UDP ON] `{syslog_stat['host']}:{syslog_stat['port']}` · Queued: {syslog_stat['queued_packets']}"
                )
            else:
                st.caption(f":gray-badge[Syslog UDP OFF] `{syslog_stat['host']}:{syslog_stat['port']}`")

            with st.popover("Reset SIEM database", icon=":material/delete_sweep:", width="stretch"):
                st.warning("Clears all logs, alerts, response actions, and purple reports.")
                keep_rules = st.checkbox("Keep AI & custom rules", value=True, key="reset_keep_rules")
                if st.button("Confirm reset", type="primary", width="stretch"):
                    with get_connection(db_path) as conn:
                        reset_siem_data(conn, keep_custom_rules=keep_rules)
                    st.session_state["red_team_result"] = None
                    st.session_state["purple_loop_result"] = None
                    st.toast("SIEM database cleared.", icon=":material/check:")
                    st.rerun()

    return sev_filter or list(ALLOWED_SEVERITIES), ([feed_filter] if feed_filter != "ALL" else []), ip_filter


# ---------------------------------------------------------------------------
# Tab 1: SOC Overview
# ---------------------------------------------------------------------------


def render_overview_tab(
    db_path: str,
    sev_filter: list[str],
    feed_filter: list[str],
    ip_filter: str,
) -> None:
    """Render top KPIs, telemetry charts, interactive attack path graph, and alert queue."""
    with get_connection(db_path) as conn:
        metrics = get_dashboard_metrics(conn)
        logs = get_logs(
            conn,
            limit=500,
            severities=sev_filter,
            source_ip=ip_filter,
            source_feed=feed_filter[0] if feed_filter else "ALL",
        )
        alerts = get_alerts(conn, severities=sev_filter, limit=200)
        graph_data = build_attack_graph(conn, focus_ip=ip_filter or None)

    logs_df = pd.DataFrame(logs)
    alerts_df = pd.DataFrame(alerts)

    # Sparkline trends derived from real event buckets
    if not logs_df.empty:
        sev_series = logs_df.groupby("severity").size().to_dict()
        hourly_counts = (
            pd.to_datetime(logs_df["timestamp"], errors="coerce")
            .dropna()
            .dt.floor("5min")
            .value_counts()
            .sort_index()
            .tail(12)
            .tolist()
        )
    else:
        sev_series = {}
        hourly_counts = [0, 0, 0]

    # KPI Row
    with st.container(horizontal=True):
        st.metric(
            "Total events",
            f"{metrics['total_logs']:,}",
            delta=f"{len(logs)} matching filter",
            icon=":material/monitoring:",
            border=True,
            chart_data=hourly_counts if len(hourly_counts) >= 2 else [0, metrics["total_logs"]],
            chart_type="area",
        )
        st.metric(
            "Open alerts",
            str(metrics["open_alerts"]),
            delta=f"{metrics['total_alerts']} total alerts",
            delta_color="inverse" if metrics["open_alerts"] > 0 else "normal",
            icon=":material/notifications_active:",
            border=True,
        )
        st.metric(
            "Critical / High open",
            str(metrics["critical_high"]),
            delta=f"{sev_series.get('CRITICAL', 0)} crit logs",
            delta_color="inverse" if metrics["critical_high"] > 0 else "normal",
            icon=":material/emergency:",
            border=True,
        )
        st.metric(
            "Honeypot hits",
            str(metrics["honeypot_hits"]),
            delta="100% high-fidelity" if metrics["honeypot_hits"] > 0 else "Armed",
            icon=":material/pest_control:",
            border=True,
        )
        st.metric(
            "Active containments",
            str(metrics["active_blocks"]),
            delta=f"{metrics['enabled_rules']} rules active",
            icon=":material/block:",
            border=True,
        )

    # Charts Row
    col_chart1, col_chart2 = st.columns(2)
    with col_chart1:
        with st.container(border=True):
            st.subheader("Telemetry volume by severity", icon=":material/bar_chart:")
            if logs_df.empty:
                st.caption("No events match the current filter criteria.")
            else:
                tl_df = logs_df.copy()
                tl_df["bucket"] = pd.to_datetime(tl_df["timestamp"], errors="coerce").dt.floor("5min")
                tl_agg = tl_df.groupby(["bucket", "severity"]).size().reset_index(name="events")
                fig_tl = px.bar(
                    tl_agg,
                    x="bucket",
                    y="events",
                    color="severity",
                    color_discrete_map=_SEVERITY_COLORS,
                    barmode="stack",
                    height=290,
                )
                fig_tl.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(15,23,42,0.45)",
                    font=dict(color="#E2E8F0"),
                    margin=dict(l=10, r=10, t=12, b=10),
                    xaxis_title="Time (UTC)",
                    yaxis_title="Events",
                    legend_title="",
                )
                st.plotly_chart(fig_tl, width="stretch")

    with col_chart2:
        with st.container(border=True):
            st.subheader("MITRE ATT&CK tactic breakdown", icon=":material/radar:")
            if alerts_df.empty:
                st.caption("No triggered alerts yet.")
            else:
                mitre_df = alerts_df.copy()
                mitre_df["tactic"] = mitre_df["mitre_tactic"].replace("", "Unmapped").fillna("Unmapped")
                m_agg = mitre_df.groupby(["tactic", "severity"]).size().reset_index(name="alerts")
                fig_mitre = px.bar(
                    m_agg,
                    x="alerts",
                    y="tactic",
                    color="severity",
                    color_discrete_map=_SEVERITY_COLORS,
                    orientation="h",
                    height=290,
                )
                fig_mitre.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(15,23,42,0.45)",
                    font=dict(color="#E2E8F0"),
                    margin=dict(l=10, r=10, t=12, b=10),
                    xaxis_title="Alert count",
                    yaxis_title="",
                    legend_title="",
                )
                st.plotly_chart(fig_mitre, width="stretch")

    # Interactive Attack Path Graph
    with st.container(border=True):
        header_col, focus_col = st.columns([3, 1], vertical_alignment="center")
        with header_col:
            st.subheader("Interactive attack path graph", icon=":material/hub:")
            st.caption("Tracks adversary lateral movement from external origin through hosts, users, honeypots, and C2 endpoints.")
        with focus_col:
            candidate_ips = sorted({str(r.get("source_ip")) for r in logs if r.get("source_ip") and r.get("severity") in ("MEDIUM", "HIGH", "CRITICAL")})
            focus_choice = st.selectbox(
                "Focus actor IP",
                options=["All suspicious actors"] + candidate_ips,
                key="overview_graph_focus",
            )
        if focus_choice != "All suspicious actors":
            with get_connection(db_path) as conn:
                graph_data = build_attack_graph(conn, focus_ip=focus_choice)
        st.plotly_chart(render_attack_path_figure(graph_data, title=""), width="stretch")

    # Active Alert Queue + Quick Actions
    with st.container(border=True):
        st.subheader("Security alert queue", icon=":material/crisis_alert:")
        if alerts_df.empty:
            st.info("No alerts matching your filter. Try injecting an attack scenario from the sidebar.")
        else:
            display_cols = [
                "id",
                "created_at",
                "severity",
                "status",
                "alert_type",
                "rule_name",
                "source_ip",
                "username",
                "hostname",
                "mitre_technique",
                "confidence",
            ]
            st.dataframe(
                alerts_df[display_cols],
                hide_index=True,
                width="stretch",
                column_config={
                    "id": st.column_config.NumberColumn("ID", format="#%d", width="small"),
                    "created_at": st.column_config.TextColumn("Created (UTC)"),
                    "severity": st.column_config.TextColumn("Severity"),
                    "status": st.column_config.TextColumn("Status"),
                    "alert_type": st.column_config.TextColumn("Engine"),
                    "rule_name": st.column_config.TextColumn("Alert / Rule"),
                    "source_ip": st.column_config.TextColumn("Source IP"),
                    "username": st.column_config.TextColumn("User"),
                    "hostname": st.column_config.TextColumn("Host"),
                    "mitre_technique": st.column_config.TextColumn("MITRE"),
                    "confidence": st.column_config.ProgressColumn("Confidence", min_value=0.0, max_value=1.0, format="%.0f%%"),
                },
            )

            with st.container(horizontal=True, vertical_alignment="bottom"):
                alert_opts = {
                    f"#{a['id']} [{a['severity']}] {a['rule_name']} ({a['source_ip'] or a['hostname']})": a["id"]
                    for a in alerts
                }
                picked_label = st.selectbox("Select alert for quick action", options=list(alert_opts.keys()), key="ov_quick_alert")
                picked_id = alert_opts[picked_label]
                new_status = st.selectbox("Update status", options=list(ALLOWED_ALERT_STATUSES), key="ov_new_status")
                if st.button("Apply status", icon=":material/check:"):
                    with get_connection(db_path) as conn:
                        update_alert(conn, picked_id, status=new_status)
                    st.toast(f"Alert #{picked_id} marked {new_status}.", icon=":material/check_circle:")
                    st.rerun()

                picked_alert = next(a for a in alerts if a["id"] == picked_id)
                if picked_alert.get("source_ip") and st.button("Block source IP", icon=":material/block:", type="primary"):
                    with get_connection(db_path) as conn:
                        add_response_action(
                            conn,
                            target_type="IP",
                            target_value=picked_alert["source_ip"],
                            action="BLOCK_IP",
                            reason=f"Containment from Alert #{picked_id}: {picked_alert['rule_name']}",
                            alert_id=picked_id,
                        )
                    st.toast(f"Blocked IP {picked_alert['source_ip']}.", icon=":material/shield:")
                    st.rerun()


# ---------------------------------------------------------------------------
# Tab 2: Live Logs & Ingestion
# ---------------------------------------------------------------------------


def render_logs_ingestion_tab(
    db_path: str,
    syslog_srv: SyslogUDPServer,
    sev_filter: list[str],
    feed_filter: list[str],
    ip_filter: str,
) -> None:
    """Render file uploader, UDP Syslog receiver controls, and live enriched log explorer."""
    col_up, col_udp = st.columns(2)

    with col_up:
        with st.container(border=True, height="stretch"):
            st.subheader("Upload log file (.log, .txt, .csv, .json)", icon=":material/upload_file:")
            uploaded = st.file_uploader(
                "Select log archive or CSV export",
                type=["log", "txt", "csv", "json", "jsonl", "ndjson"],
                key="log_file_uploader",
            )
            if uploaded is not None:
                if st.button("Parse, enrich & ingest uploaded file", icon=":material/play_arrow:", type="primary"):
                    parsed = parse_uploaded_file(uploaded.name, uploaded.getvalue())
                    if parsed["events"]:
                        with get_connection(db_path) as conn:
                            stats = process_and_ingest_events(conn, parsed["events"])
                        st.success(
                            f"Parsed {parsed['parsed_count']} {parsed['format']} events -> "
                            f"Triggered {stats['total_alerts_created']} alerts "
                            f"({stats['rule_alerts']} rule, {stats['honeypot_alerts']} honeypot, "
                            f"{stats['anomaly_alerts']} anomaly, {stats['correlation_alerts']} correlation).",
                            icon=":material/check_circle:",
                        )
                    else:
                        st.warning("No parseable log records found in uploaded file.")

            with st.expander("Paste raw log lines directly"):
                raw_paste = st.text_area(
                    "Raw log lines (Syslog, Apache, JSON, SSH, Auditd)",
                    height=110,
                    placeholder='2026-12-01T15:00:00Z sshd[9001]: Failed password for admin from 185.220.101.47 port 55211 ssh2',
                    key="paste_raw_logs",
                )
                if st.button("Ingest pasted lines", icon=":material/post_add:") and raw_paste.strip():
                    events = [ev for ln in raw_paste.splitlines() if (ev := parse_log_line(ln, source_feed="uploaded"))]
                    with get_connection(db_path) as conn:
                        stats = process_and_ingest_events(conn, events)
                    st.success(f"Ingested {stats['ingested_count']} lines -> {stats['total_alerts_created']} alerts triggered.")
                    st.rerun()

    with col_udp:
        with st.container(border=True, height="stretch"):
            st.subheader("Live UDP Syslog receiver", icon=":material/settings_input_antenna:")
            stat = syslog_srv.status()
            c1, c2 = st.columns(2)
            udp_host = c1.text_input("Bind host", value=stat["host"], key="udp_host_in")
            udp_port = c2.number_input("UDP port", min_value=1024, max_value=65535, value=int(stat["port"]), key="udp_port_in")

            with st.container(horizontal=True):
                if not stat["running"]:
                    if st.button("Start listener", icon=":material/play_circle:", type="primary"):
                        ok, msg = syslog_srv.start(host=udp_host, port=int(udp_port))
                        if ok:
                            st.toast(msg, icon=":material/check_circle:")
                        else:
                            st.error(msg)
                        st.rerun()
                else:
                    if st.button("Stop listener", icon=":material/stop_circle:"):
                        syslog_srv.stop()
                        st.toast("UDP Syslog listener stopped.")
                        st.rerun()

                if st.button("Send test attack syslog", icon=":material/send:", disabled=not stat["running"]):
                    pkt = (
                        "<34>Dec  1 16:05:11 bastion-01 sshd[7781]: Failed password for svc_backup_admin "
                        "from 185.220.101.47 port 44123 ssh2"
                    )
                    send_test_syslog_packet(stat["host"], stat["port"], pkt)
                    st.toast("Sent RFC 3164 canary SSH attack UDP packet!", icon=":material/send:")

                if st.button("Drain & ingest queue", icon=":material/download:"):
                    queued_events = syslog_srv.drain_events()
                    if queued_events:
                        with get_connection(db_path) as conn:
                            stats = process_and_ingest_events(conn, queued_events)
                        st.success(f"Drained {stats['ingested_count']} syslog packets -> {stats['total_alerts_created']} alerts!")
                        st.rerun()
                    else:
                        st.info("No buffered UDP packets waiting in queue.")

            stat = syslog_srv.status()
            st.markdown(
                f"Status: {':green-badge[LISTENING]' if stat['running'] else ':gray-badge[STOPPED]'} · "
                f"Packets received: **{stat['packets_received']}** · Buffered queue: **{stat['queued_packets']}**"
            )
            if stat["last_error"]:
                st.error(stat["last_error"])

    # Live Log Explorer
    with st.container(border=True):
        st.subheader("Enriched security event log explorer", icon=":material/manage_search:")
        search_txt = st.text_input(
            "Search raw log, username, or hostname",
            placeholder="Filter by cmd, SQLi, user, host, or keyword...",
            key="log_search_text",
        )
        with get_connection(db_path) as conn:
            logs = get_logs(
                conn,
                limit=400,
                severities=sev_filter,
                source_ip=ip_filter,
                search_text=search_txt,
                source_feed=feed_filter[0] if feed_filter else "ALL",
            )

        if not logs:
            st.info("No logs found matching filters.")
        else:
            df_logs = pd.DataFrame(logs)
            show_cols = [
                "id",
                "timestamp",
                "severity",
                "event_type",
                "source_ip",
                "dest_ip",
                "dest_port",
                "username",
                "hostname",
                "action",
                "mitre_technique",
                "source_feed",
                "raw_log",
            ]
            st.dataframe(
                df_logs[show_cols],
                hide_index=True,
                width="stretch",
                column_config={
                    "id": st.column_config.NumberColumn("ID", format="#%d", width="small"),
                    "dest_port": st.column_config.NumberColumn("Port", format="%d", width="small"),
                    "raw_log": st.column_config.TextColumn("Raw log message", width="large"),
                },
            )

            with st.expander("Inspect log enrichment & threat intel metadata"):
                sel_log_id = st.selectbox(
                    "Select log event ID",
                    options=[r["id"] for r in logs[:50]],
                    format_func=lambda lid: next(
                        (f"#{r['id']} [{r['severity']}] {r['event_type']} — {r['raw_log'][:75]}" for r in logs if r["id"] == lid),
                        str(lid),
                    ),
                    key="log_inspector_id",
                )
                chosen_log = next(r for r in logs if r["id"] == sel_log_id)
                c_left, c_right = st.columns(2)
                with c_left:
                    st.markdown("**Raw telemetry payload**")
                    st.code(chosen_log["raw_log"], language="text")
                with c_right:
                    st.markdown("**Enrichment (GeoIP / ASN / Threat Intel / Entropy)**")
                    try:
                        st.json(json.loads(chosen_log["enrichment_json"] or "{}"))
                    except json.JSONDecodeError:
                        st.text(chosen_log["enrichment_json"])


# ---------------------------------------------------------------------------
# Tab 3: Blue Team & AI Triage
# ---------------------------------------------------------------------------


def render_blue_team_tab(db_path: str) -> None:
    """Render alert triage workbench, Gemini Blue Team analysis, and containment actions."""
    with get_connection(db_path) as conn:
        alerts = get_alerts(conn, limit=200)
        actions = get_response_actions(conn)

    if not alerts:
        st.info("No alerts in queue yet. Trigger a scenario or upload attack logs to begin triage.")
        return

    alert_map = {a["id"]: a for a in alerts}
    sel_id = st.selectbox(
        "Select alert to investigate",
        options=list(alert_map.keys()),
        format_func=lambda aid: (
            f"#{aid} [{alert_map[aid]['severity']}] ({alert_map[aid]['status']}) "
            f"{alert_map[aid]['rule_name']} — {alert_map[aid]['source_ip'] or alert_map[aid]['hostname']}"
        ),
        key="blue_team_alert_select",
    )
    alert = alert_map[sel_id]

    try:
        matched_ids = json.loads(alert.get("matched_log_ids") or "[]")
    except json.JSONDecodeError:
        matched_ids = []

    with get_connection(db_path) as conn:
        related_logs = get_logs_by_ids(conn, matched_ids)
        ip_blocked = is_ip_blocked(conn, alert.get("source_ip") or "")

    with st.container(border=True):
        c1, c2 = st.columns([3, 1], vertical_alignment="center")
        with c1:
            st.subheader(f"Alert #{alert['id']}: {alert['rule_name']}", icon=":material/shield:")
            st.markdown(
                f"{severity_badge_text(alert['severity'])} · Status: **{alert['status']}** · "
                f"Engine: `{alert['alert_type']}` · MITRE: `{alert.get('mitre_technique') or 'N/A'}`"
            )
            st.write(alert["description"])
        with c2:
            if st.button("Run Blue Team AI Triage", icon=":material/psychology:", type="primary", width="stretch"):
                with st.spinner("Analyzing correlated telemetry..."):
                    triage = run_blue_team_triage(
                        alert,
                        related_logs,
                        api_key=st.session_state["api_key_override"],
                        force_offline=st.session_state["force_offline"],
                    )
                with get_connection(db_path) as conn:
                    update_alert(conn, alert["id"], status="INVESTIGATING", ai_triage=triage)
                st.toast("AI triage complete.", icon=":material/check_circle:")
                st.rerun()

            if alert.get("source_ip") and not ip_blocked:
                if st.button(f"Block {alert['source_ip']}", icon=":material/block:", width="stretch"):
                    with get_connection(db_path) as conn:
                        add_response_action(
                            conn,
                            target_type="IP",
                            target_value=alert["source_ip"],
                            action="BLOCK_IP",
                            reason=f"Analyst containment on Alert #{alert['id']}",
                            alert_id=alert["id"],
                        )
                    st.toast(f"Blocked {alert['source_ip']}.", icon=":material/shield:")
                    st.rerun()
            elif ip_blocked:
                st.badge(f"Blocked: {alert['source_ip']}", icon=":material/lock:", color="green")

    # Show Cached AI Triage Report if present
    if alert.get("ai_triage_json"):
        try:
            triage = json.loads(alert["ai_triage_json"])
        except json.JSONDecodeError:
            triage = None

        if triage:
            with st.container(border=True):
                st.markdown(f"**AI Triage Report** {source_mode_badge(triage.get('source_mode', 'OFFLINE_FALLBACK'))}")
                if triage.get("fallback_reason"):
                    st.caption(f"Fallback reason: {triage['fallback_reason']}")

                m1, m2, m3 = st.columns(3)
                m1.metric("AI Severity", triage.get("severity_assessment", alert["severity"]), border=True)
                m2.metric("Confidence", f"{float(triage.get('confidence', 0.85)) * 100:.0f}%", border=True)
                m3.metric("Recommended Action", triage.get("suggested_action", "MONITOR"), border=True)

                st.markdown("**Executive summary**")
                st.write(triage.get("executive_summary", ""))
                st.markdown("**Root cause**")
                st.write(triage.get("root_cause", ""))

                col_ioc, col_mitre = st.columns(2)
                with col_ioc:
                    st.markdown("**Extracted IOCs**")
                    iocs = triage.get("iocs", {})
                    st.table(
                        {
                            "IPs": ", ".join(iocs.get("ips", [])) or "None",
                            "Users": ", ".join(iocs.get("users", [])) or "None",
                            "Hosts": ", ".join(iocs.get("hosts", [])) or "None",
                            "Artifacts": ", ".join(iocs.get("artifacts", [])) or "None",
                        },
                        border="horizontal",
                    )
                with col_mitre:
                    st.markdown("**MITRE ATT&CK & Attack Steps**")
                    for m in triage.get("mitre_mapping", []):
                        st.markdown(f"- `{m}`")
                    for idx, step in enumerate(triage.get("attack_path_steps", []), 1):
                        st.caption(f"Step {idx}: {step}")

                st.markdown("**Containment playbook**")
                for step in triage.get("recommended_containment", []):
                    st.markdown(f"- {step}")

                # Execute AI Suggested Containment
                sug = triage.get("suggested_action", "MONITOR")
                if sug != "MONITOR":
                    target_type = "IP" if sug == "BLOCK_IP" else ("USER" if sug == "DISABLE_USER" else "HOST")
                    target_val = (
                        alert.get("source_ip")
                        if target_type == "IP"
                        else (alert.get("username") if target_type == "USER" else alert.get("hostname"))
                    )
                    if target_val and st.button(
                        f"Execute AI recommended containment: {sug} ({target_val})",
                        icon=":material/bolt:",
                        type="primary",
                    ):
                        with get_connection(db_path) as conn:
                            add_response_action(
                                conn,
                                target_type=target_type,
                                target_value=target_val,
                                action=sug,
                                reason=f"AI Triage containment for Alert #{alert['id']}",
                                alert_id=alert["id"],
                            )
                        st.toast(f"Executed {sug} on {target_val}!", icon=":material/check_circle:")
                        st.rerun()

    # Correlated Evidence & Analyst Notes
    col_ev, col_notes = st.columns([2, 1])
    with col_ev:
        with st.container(border=True):
            st.subheader(f"Correlated evidence logs ({len(related_logs)})", icon=":material/link:")
            if related_logs:
                st.dataframe(
                    pd.DataFrame(related_logs)[["id", "timestamp", "event_type", "source_ip", "dest_ip", "username", "raw_log"]],
                    hide_index=True,
                    width="stretch",
                )
            else:
                st.caption("No linked raw logs stored for this alert.")

    with col_notes:
        with st.container(border=True):
            st.subheader("Analyst notes & disposition", icon=":material/edit_note:")
            with st.form(f"notes_form_{alert['id']}", border=False):
                status_sel = st.selectbox(
                    "Status",
                    options=list(ALLOWED_ALERT_STATUSES),
                    index=list(ALLOWED_ALERT_STATUSES).index(alert["status"]) if alert["status"] in ALLOWED_ALERT_STATUSES else 0,
                )
                notes_val = st.text_area("Investigation notes", value=alert.get("analyst_notes") or "", height=120)
                if st.form_submit_button("Save disposition", icon=":material/save:", type="primary"):
                    with get_connection(db_path) as conn:
                        update_alert(conn, alert["id"], status=status_sel, analyst_notes=notes_val)
                    st.toast("Disposition saved.", icon=":material/check:")
                    st.rerun()

    with st.container(border=True):
        st.subheader("Active containment & response audit log", icon=":material/gavel:")
        if actions:
            st.dataframe(pd.DataFrame(actions), hide_index=True, width="stretch")
        else:
            st.caption("No containment actions recorded yet.")


# ---------------------------------------------------------------------------
# Tab 4: Red / Purple Team Lab
# ---------------------------------------------------------------------------


def render_red_purple_tab(db_path: str) -> None:
    """Render Red Team Simulator and Closed-Loop Purple Team Optimization Lab."""
    fb = load_fallback_data()
    scenarios = fb.get("scenarios", [])
    scenario_choices = {s["name"]: s["id"] for s in scenarios}

    mode = st.segmented_control(
        "Lab mode",
        options=["Red Team Simulator", "Purple Team Closed Loop"],
        default="Purple Team Closed Loop",
        key="red_purple_mode",
    )

    if mode == "Red Team Simulator":
        with st.container(border=True):
            st.subheader("Adversary attack simulation (Gemini Red Team)", icon=":material/swords:")
            sel_sc = st.selectbox(
                "Preset attack scenario",
                options=list(scenario_choices.keys()) + ["Custom adversary prompt..."],
                key="rt_preset_select",
            )
            custom_prompt = ""
            if sel_sc == "Custom adversary prompt...":
                custom_prompt = st.text_area(
                    "Describe custom adversary behavior",
                    value="Simulate Kubernetes container escape followed by Redis credential theft and outbound C2 beacon",
                    key="rt_custom_prompt",
                )
            target_prof = st.text_input(
                "Target environment profile",
                value="Corporate Bastion + Production Linux/Windows Hybrid Tier",
                key="rt_target_profile",
            )

            if st.button("Generate Red Team Attack Chain", icon=":material/rocket_launch:", type="primary"):
                with st.spinner("Red Team AI generating multi-stage attack telemetry..."):
                    arg = custom_prompt.strip() if sel_sc == "Custom adversary prompt..." else scenario_choices[sel_sc]
                    st.session_state["red_team_result"] = run_red_team_simulation(
                        arg,
                        target_profile=target_prof,
                        api_key=st.session_state["api_key_override"],
                        force_offline=st.session_state["force_offline"],
                    )

        rt = st.session_state.get("red_team_result")
        if rt:
            with st.container(border=True):
                c_head, c_btn = st.columns([3, 1], vertical_alignment="center")
                with c_head:
                    st.markdown(f"### {rt['scenario_name']} {source_mode_badge(rt['source_mode'])}")
                    st.write(rt["kill_chain_summary"])
                with c_btn:
                    if st.button("Inject into SIEM Engine", icon=":material/bolt:", type="primary", width="stretch"):
                        with get_connection(db_path) as conn:
                            stats = process_and_ingest_events(conn, rt["attack_logs"])
                        st.success(f"Ingested {stats['ingested_count']} logs -> Triggered {stats['total_alerts_created']} alerts!")

                if rt.get("evasion_techniques"):
                    st.markdown("**Simulated evasion techniques:** " + " · ".join(f"`{t}`" for t in rt["evasion_techniques"]))

                st.plotly_chart(
                    render_attack_path_figure(rt["attack_path"], title="Simulated adversary attack graph"),
                    width="stretch",
                )
                st.dataframe(
                    pd.DataFrame(rt["attack_logs"])[
                        ["timestamp", "severity", "event_type", "source_ip", "dest_ip", "dest_port", "username", "mitre_technique", "raw_log"]
                    ],
                    hide_index=True,
                    width="stretch",
                )

    else:
        with st.container(border=True):
            st.subheader("Purple Team Closed-Loop Optimization", icon=":material/sync:")
            st.caption(
                "Launches a Red Team attack into the SIEM, audits baseline detection coverage, "
                "synthesizes new Blue Team rules for missed stages, deploys them, and verifies 100% coverage."
            )
            c1, c2 = st.columns([2, 1], vertical_alignment="center")
            with c1:
                pl_sc = st.selectbox(
                    "Choose scenario for closed-loop test",
                    options=list(scenario_choices.keys()),
                    key="pl_scenario_select",
                )
            with c2:
                auto_deploy = st.toggle("Auto-deploy synthesized rules", value=True, key="pl_auto_deploy")

            if st.button("Run Purple Team Closed Loop", icon=":material/autorenew:", type="primary"):
                with st.spinner("Running Red Attack -> Blue Audit -> Rule Synthesis -> Re-Verification..."):
                    with get_connection(db_path) as conn:
                        st.session_state["purple_loop_result"] = run_purple_team_loop(
                            conn,
                            scenario_choices[pl_sc],
                            auto_deploy_rules=auto_deploy,
                            api_key=st.session_state["api_key_override"],
                            force_offline=st.session_state["force_offline"],
                        )
                st.toast("Purple Team Loop complete!", icon=":material/verified:")

        pl_res = st.session_state.get("purple_loop_result")
        if pl_res:
            before_pct = pl_res["before_coverage"]["coverage_pct"]
            after_pct = pl_res["after_coverage"]["coverage_pct"]
            delta_pct = round(after_pct - before_pct, 1)

            with st.container(border=True):
                st.markdown(f"### {pl_res['scenario_name']} {source_mode_badge(pl_res['source_mode'])}")
                with st.container(horizontal=True):
                    st.metric("Before rule coverage", f"{before_pct:.1f}%", border=True)
                    st.metric(
                        "After Purple Loop",
                        f"{after_pct:.1f}%",
                        delta=f"+{delta_pct:.1f}%",
                        icon=":material/trending_up:",
                        border=True,
                    )
                    st.metric("Attack events", str(pl_res["ingest_stats"]["ingested_count"]), border=True)
                    st.metric("Rules deployed", str(len(pl_res["deployed_rule_codes"])), border=True)

                col_gaps, col_rules = st.columns(2)
                with col_gaps:
                    st.markdown("**Detection gaps identified**")
                    for gap in pl_res["detection_gaps"]:
                        st.markdown(f"- :orange[:material/warning:] {gap}")
                    st.markdown("**Lessons learned**")
                    st.info(pl_res["lessons_learned"], icon=":material/school:")

                with col_rules:
                    st.markdown("**Synthesized Blue Team rules**")
                    for rule in pl_res["generated_rules"]:
                        with st.container(border=True):
                            st.markdown(f"**`{rule['rule_code']}` — {rule['name']}** {severity_badge_text(rule['severity'])}")
                            st.code(rule["pattern"], language="regex")
                            st.caption(f"MITRE: `{rule['mitre_technique']}` · {rule['rationale']}")

        with get_connection(db_path) as conn:
            history = get_purple_reports(conn)
        if history:
            with st.container(border=True):
                st.subheader("Purple Team exercise history", icon=":material/history:")
                st.dataframe(
                    pd.DataFrame(history)[["id", "created_at", "scenario_name", "mode", "source_mode", "summary"]],
                    hide_index=True,
                    width="stretch",
                )


# ---------------------------------------------------------------------------
# Tab 5: Rules, Honeypots & De-obfuscator
# ---------------------------------------------------------------------------


def render_rules_honeypots_deobf_tab(db_path: str) -> None:
    """Render Detection Rules + AI Rule Gen, Honeypot Traps, and Payload De-obfuscator."""
    sub_view = st.segmented_control(
        "Workbench",
        options=["Detection Rules & AI Rule Gen", "Honeypots & Canary Traps", "Payload De-obfuscator"],
        default="Detection Rules & AI Rule Gen",
        key="rules_sub_view",
    )

    if sub_view == "Detection Rules & AI Rule Gen":
        col_gen, col_test = st.columns(2)
        with col_gen:
            with st.container(border=True, height="stretch"):
                st.subheader("AI detection rule generator", icon=":material/auto_fix_high:")
                intent = st.text_input(
                    "Describe the threat or hunting behavior",
                    placeholder="e.g. Detect ransomware deleting Windows Shadow Copies or Cloud IMDS SSRF",
                    key="ai_rule_intent",
                )
                sample = st.text_input(
                    "Optional sample malicious log",
                    placeholder="e.g. vssadmin.exe delete shadows /all /quiet",
                    key="ai_rule_sample",
                )
                if st.button("Generate rule with AI", icon=":material/psychology:", type="primary") and intent.strip():
                    with st.spinner("Synthesizing validated SIEM rule..."):
                        st.session_state["ai_generated_rule"] = generate_detection_rule(
                            intent,
                            sample_log=sample,
                            api_key=st.session_state["api_key_override"],
                            force_offline=st.session_state["force_offline"],
                        )

                gen = st.session_state.get("ai_generated_rule")
                if gen:
                    st.markdown(f"**Preview `{gen['rule_code']}`** {source_mode_badge(gen['source_mode'])}")
                    st.write(f"**{gen['name']}** ({gen['severity']}) — {gen['description']}")
                    st.code(gen["pattern"], language="regex")
                    st.caption(gen.get("rationale", ""))
                    if st.button("Deploy rule to SIEM", icon=":material/add_task:"):
                        gen["author"] = "gemini-ai" if gen["source_mode"] == "GEMINI_API" else "ai-fallback"
                        with get_connection(db_path) as conn:
                            upsert_rule(conn, gen)
                        st.toast(f"Rule {gen['rule_code']} deployed!", icon=":material/check_circle:")
                        st.rerun()

        with col_test:
            with st.container(border=True, height="stretch"):
                st.subheader("Create custom rule / regex tester", icon=":material/rule:")
                with st.form("custom_rule_form", border=False):
                    r_c1, r_c2 = st.columns(2)
                    r_code = r_c1.text_input("Rule code", value="CUSTOM-501")
                    r_sev = r_c2.selectbox("Severity", options=list(ALLOWED_SEVERITIES), index=2)
                    r_name = st.text_input("Rule name", placeholder="Suspicious curl pipe bash")
                    r_pat = st.text_input("Regex pattern", placeholder=r"(?i)curl.*\|\s*bash")
                    r_c3, r_c4 = st.columns(2)
                    r_field = r_c3.selectbox("Target field", options=list(ALLOWED_RULE_FIELDS))
                    r_thresh = r_c4.number_input("Threshold count", min_value=1, max_value=50, value=1)
                    r_sample_test = st.text_input("Test regex against sample string (optional)")
                    submitted = st.form_submit_button("Save / test rule", icon=":material/save:")

                if submitted:
                    try:
                        compiled = re.compile(r_pat)
                        if r_sample_test:
                            matched = bool(compiled.search(r_sample_test))
                            st.info(f"Regex test result: {'MATCHED' if matched else 'No match'}")
                        if r_name.strip() and r_pat.strip():
                            with get_connection(db_path) as conn:
                                upsert_rule(
                                    conn,
                                    {
                                        "rule_code": r_code,
                                        "name": r_name,
                                        "description": "Analyst custom detection rule",
                                        "severity": r_sev,
                                        "field": r_field,
                                        "pattern": r_pat,
                                        "threshold_count": int(r_thresh),
                                        "author": "analyst",
                                    },
                                )
                            st.toast(f"Saved rule {r_code}.", icon=":material/check:")
                            st.rerun()
                    except re.error as regex_err:
                        st.error(f"Invalid regex pattern: {regex_err}")

        with get_connection(db_path) as conn:
            rules = get_rules(conn)

        with st.container(border=True):
            st.subheader(f"Active & configured rules ({len(rules)})", icon=":material/list_alt:")
            df_rules = pd.DataFrame(rules)
            st.dataframe(
                df_rules[["id", "rule_code", "name", "severity", "event_type", "pattern", "threshold_count", "mitre_technique", "enabled", "author"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "enabled": st.column_config.CheckboxColumn("Enabled"),
                    "threshold_count": st.column_config.NumberColumn("Threshold", width="small"),
                },
            )
            with st.container(horizontal=True, vertical_alignment="bottom"):
                rule_opts = {f"{r['rule_code']} — {r['name']}": r for r in rules}
                picked_r_lbl = st.selectbox("Manage rule", options=list(rule_opts.keys()), key="manage_rule_sel")
                picked_r = rule_opts[picked_r_lbl]
                if st.button("Toggle enable/disable", icon=":material/toggle_on:"):
                    with get_connection(db_path) as conn:
                        toggle_rule(conn, picked_r["id"], not bool(picked_r["enabled"]))
                    st.rerun()
                if picked_r["author"] != "system" and st.button("Delete custom rule", icon=":material/delete:"):
                    with get_connection(db_path) as conn:
                        delete_rule(conn, picked_r["id"])
                    st.toast(f"Deleted {picked_r['rule_code']}.")
                    st.rerun()

    elif sub_view == "Honeypots & Canary Traps":
        with get_connection(db_path) as conn:
            traps = get_honeypots(conn)

        col_hp1, col_hp2 = st.columns([2, 1])
        with col_hp1:
            with st.container(border=True):
                st.subheader("Deception honeypots & canary traps", icon=":material/pest_control:")
                st.dataframe(
                    pd.DataFrame(traps)[["id", "name", "trap_type", "indicator", "enabled", "hit_count", "last_hit_at", "description"]],
                    hide_index=True,
                    width="stretch",
                    column_config={"enabled": st.column_config.CheckboxColumn("Armed")},
                )
                with st.container(horizontal=True, vertical_alignment="bottom"):
                    hp_opts = {f"{h['name']} ({h['indicator']})": h for h in traps}
                    picked_hp = hp_opts[st.selectbox("Select trap", options=list(hp_opts.keys()), key="hp_manage_sel")]
                    if st.button("Arm / Disarm trap", icon=":material/toggle_on:"):
                        with get_connection(db_path) as conn:
                            toggle_honeypot(conn, picked_hp["id"], not bool(picked_hp["enabled"]))
                        st.rerun()
                    if st.button("Simulate canary hit", icon=":material/notification_important:", type="primary"):
                        ttype = picked_hp["trap_type"]
                        ind = picked_hp["indicator"]
                        sim_ev = {
                            "source_ip": ind if ttype == "IP_DECOY" else "10.0.10.99",
                            "dest_ip": ind if ttype == "IP_DECOY" else "10.0.99.250",
                            "dest_port": int(ind) if ttype == "PORT_TRAP" and ind.isdigit() else 443,
                            "protocol": "TCP",
                            "event_type": "AUTH_FAIL" if ttype == "CANARY_USER" else "NETWORK_CONN",
                            "severity": "CRITICAL",
                            "username": ind if ttype == "CANARY_USER" else "unknown",
                            "hostname": "canary-sensor",
                            "action": "ALERT",
                            "source_feed": "red_team_sim",
                            "raw_log": f"canary-probe: triggered trap indicator={ind} type={ttype}",
                        }
                        with get_connection(db_path) as conn:
                            process_and_ingest_events(conn, [sim_ev])
                        st.toast(f"Triggered canary trap {picked_hp['name']}!", icon=":material/warning:")
                        st.rerun()

        with col_hp2:
            with st.container(border=True):
                st.subheader("Add canary trap", icon=":material/add_moderator:")
                with st.form("add_hp_form", border=False):
                    hp_name = st.text_input("Trap name", placeholder="Decoy Admin Portal")
                    hp_type = st.selectbox("Trap type", options=["IP_DECOY", "PORT_TRAP", "CANARY_USER", "CANARY_FILE", "HONEY_URL"])
                    hp_ind = st.text_input("Indicator value", placeholder="e.g. /admin/backup.sql or 31337")
                    hp_desc = st.text_area("Description", height=80)
                    if st.form_submit_button("Deploy canary trap", type="primary") and hp_name.strip() and hp_ind.strip():
                        with get_connection(db_path) as conn:
                            add_honeypot(conn, hp_name, hp_type, hp_ind, hp_desc)
                        st.toast(f"Canary trap '{hp_name}' armed!", icon=":material/check:")
                        st.rerun()

    else:
        samples = load_fallback_data().get("deobfuscation_samples", [])
        sample_pills = {s["name"]: s["payload"] for s in samples}

        def _apply_deobf_sample() -> None:
            picked = st.session_state.get("deobf_sample_pills")
            if picked and picked in sample_pills:
                st.session_state["deobf_textarea"] = sample_pills[picked]

        with st.container(border=True):
            st.subheader("AI Payload De-obfuscator & IOC Extractor", icon=":material/code_off:")
            st.caption("Decodes Base64, PowerShell UTF-16LE -EncodedCommand, Hex escapes, and URL-encoded exploits with Gemini behavioral analysis.")
            st.pills(
                "Load example payload",
                options=list(sample_pills.keys()),
                key="deobf_sample_pills",
                on_change=_apply_deobf_sample,
            )

            payload_text = st.text_area(
                "Paste obfuscated command, script, or URL payload",
                height=120,
                key="deobf_textarea",
            )

            if st.button("De-obfuscate & analyze payload", icon=":material/troubleshoot:", type="primary") and payload_text.strip():
                with st.spinner("Decoding layers and analyzing payload intent..."):
                    st.session_state["deobf_result"] = deobfuscate_payload(
                        payload_text,
                        api_key=st.session_state["api_key_override"],
                        force_offline=st.session_state["force_offline"],
                    )

        dres = st.session_state.get("deobf_result")
        if dres:
            with st.container(border=True):
                verdict = dres["verdict"]
                v_color = "red" if verdict == "MALICIOUS" else ("orange" if verdict == "SUSPICIOUS" else "green")
                st.markdown(f"### Verdict: :{v_color}-badge[{verdict}] {source_mode_badge(dres['source_mode'])}")
                st.write(dres["summary"])
                c1, c2 = st.columns(2)
                with c1:
                    st.markdown("**Decoded command / intent**")
                    st.code(dres.get("local_decoded") or dres.get("decoded_intent"), language="text")
                with c2:
                    st.markdown("**Obfuscation layers & extracted IOCs**")
                    st.write("Layers: " + ", ".join(f"`{x}`" for x in dres.get("obfuscation_layers", [])))
                    st.write("MITRE Technique: `" + dres.get("mitre_technique", "None") + "`")
                    if dres.get("extracted_iocs"):
                        for ioc in dres["extracted_iocs"]:
                            st.markdown(f"- `{ioc}`")
                    else:
                        st.caption("No network IOCs extracted.")
                st.info(f"**Recommended action:** {dres.get('recommended_action', '')}", icon=":material/shield:")


# ---------------------------------------------------------------------------
# Tab 6: NL2SQL Threat Hunter
# ---------------------------------------------------------------------------


def render_nl2sql_tab(db_path: str) -> None:
    """Render natural-language to read-only SQLite threat hunter and safe SQL sandbox."""
    presets = {
        "Unresolved CRITICAL/HIGH alerts": "Show all open CRITICAL and HIGH alerts ordered newest first",
        "Top attacker source IPs": "Show top 15 source IPs by high and critical event counts",
        "SSH brute-force & logins": "Find all failed and successful SSH/authentication logins",
        "Honeypot & canary triggers": "Show all alerts triggered by honeypots and canary traps",
        "MITRE ATT&CK breakdown": "Summarize alert counts grouped by MITRE ATT&CK tactic and technique",
    }

    def _apply_nl2sql_preset() -> None:
        picked = st.session_state.get("nl2sql_preset_pills")
        if picked and picked in presets:
            st.session_state["nl2sql_question_input"] = presets[picked]

    with st.container(border=True):
        st.subheader("Natural-language threat hunter (NL2SQL)", icon=":material/database_search:")
        st.caption("Ask questions in plain English. Queries are strictly validated and executed in SQLite read-only mode.")

        st.pills(
            "Example hunts",
            options=list(presets.keys()),
            key="nl2sql_preset_pills",
            on_change=_apply_nl2sql_preset,
        )

        question = st.text_input(
            "Ask a security hunting question",
            placeholder="e.g. Which source IPs triggered the most critical alerts?",
            key="nl2sql_question_input",
        )

        if st.button("Translate & execute hunt", icon=":material/search:", type="primary") and question.strip():
            with st.spinner("Translating question to read-only SQL..."):
                translated = nl_to_sql_query(
                    question,
                    api_key=st.session_state["api_key_override"],
                    force_offline=st.session_state["force_offline"],
                )
            try:
                query_res = run_readonly_query(db_path, translated["sql"])
                st.session_state["nl2sql_result"] = {"meta": translated, "data": query_res, "error": ""}
            except Exception as exc:
                st.session_state["nl2sql_result"] = {"meta": translated, "data": None, "error": str(exc)}

    nres = st.session_state.get("nl2sql_result")
    if nres:
        with st.container(border=True):
            meta = nres["meta"]
            st.markdown(f"**Generated read-only SQL** {source_mode_badge(meta['source_mode'])}")
            st.write(meta["explanation"])
            st.code(meta["sql"], language="sql")

            if nres["error"]:
                st.error(f"Query execution blocked/failed: {nres['error']}")
            else:
                qdata = nres["data"]
                st.caption(f"Returned **{qdata['row_count']}** rows" + (" (truncated at 200)" if qdata["truncated"] else ""))
                if qdata["rows"]:
                    df_res = pd.DataFrame(qdata["rows"])
                    st.dataframe(df_res, hide_index=True, width="stretch")
                    st.download_button(
                        "Export hunt results (CSV)",
                        data=df_res.to_csv(index=False).encode("utf-8"),
                        file_name="siem_hunt_results.csv",
                        mime="text/csv",
                        icon=":material/download:",
                    )
                else:
                    st.info("Query succeeded and returned 0 matching rows.")

    with st.expander("Direct read-only SQL sandbox (SELECT / WITH only)"):
        manual_sql = st.text_area(
            "Custom read-only SQLite query",
            value="SELECT severity, event_type, COUNT(*) AS total FROM logs GROUP BY severity, event_type ORDER BY total DESC",
            height=90,
            key="manual_sql_box",
        )
        if st.button("Run read-only SQL", icon=":material/play_arrow:"):
            try:
                out = run_readonly_query(db_path, manual_sql)
                st.dataframe(pd.DataFrame(out["rows"]), hide_index=True, width="stretch")
            except Exception as exc:
                st.error(f"Blocked by read-only SQL guard: {exc}")


# ---------------------------------------------------------------------------
# Main App Entrypoint
# ---------------------------------------------------------------------------


def main() -> None:
    init_session_state()
    db_path = get_db_path()
    syslog_srv = get_syslog_receiver()
    bootstrap_demo_data_if_empty(db_path)

    sev_filter, feed_filter, ip_filter = render_sidebar(db_path, syslog_srv)

    # Drain any buffered UDP syslog packets opportunistically on rerun
    if syslog_srv.status()["queued_packets"] > 0:
        queued = syslog_srv.drain_events()
        if queued:
            with get_connection(db_path) as conn:
                process_and_ingest_events(conn, queued)

    st.title("SentinelAI Mini SIEM", anchor=False)
    st.caption("AI-Powered Security Information & Event Management · Detection, Correlation, Deception & Purple Teaming")

    t_overview, t_logs, t_blue, t_purple, t_rules, t_hunt = st.tabs(
        [
            ":material/monitoring: SOC overview",
            ":material/receipt_long: Logs & ingestion",
            ":material/shield: Blue Team triage",
            ":material/swords: Red / Purple Lab",
            ":material/policy: Rules, honeypots & de-obfuscator",
            ":material/database_search: NL2SQL threat hunter",
        ],
        on_change="rerun",
        key="main_soc_tabs",
    )

    if t_overview.open:
        with t_overview:
            render_overview_tab(db_path, sev_filter, feed_filter, ip_filter)
    if t_logs.open:
        with t_logs:
            render_logs_ingestion_tab(db_path, syslog_srv, sev_filter, feed_filter, ip_filter)
    if t_blue.open:
        with t_blue:
            render_blue_team_tab(db_path)
    if t_purple.open:
        with t_purple:
            render_red_purple_tab(db_path)
    if t_rules.open:
        with t_rules:
            render_rules_honeypots_deobf_tab(db_path)
    if t_hunt.open:
        with t_hunt:
            render_nl2sql_tab(db_path)


if __name__ == "__main__":
    main()
