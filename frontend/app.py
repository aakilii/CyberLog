"""CyberLog Console — Minimal white UI with numbered dropdown menu and plain-English tooltips."""

from __future__ import annotations

import html
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import altair as alt
import httpx
import pandas as pd
import streamlit as st


API_BASE = os.environ.get("CYBERLOG_API_URL", "http://127.0.0.1:8000")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
GENERATOR_SCRIPT = PROJECT_ROOT / "backend" / "scripts" / "generator.py"


def apply_enterprise_styles() -> None:
    """Apply clean enterprise white theme and hide Streamlit chrome clutter."""
    st.markdown(
        """
        <style>
        #MainMenu {visibility: hidden;}
        footer {visibility: hidden;}
        [data-testid="stToolbar"] {visibility: hidden;}
        .stApp {
            background-color: #FFFFFF;
            color: #0F172A;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
        }
        [data-testid="stSidebar"] {
            background-color: #F8FAFC;
            border-right: 1px solid #E2E8F0;
        }
        .block-container {
            max-width: 1040px;
            padding-top: 1.75rem;
            padding-bottom: 2.5rem;
        }
        .cl-kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 14px;
            margin: 12px 0 18px 0;
        }
        .cl-kpi-card {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 8px;
            padding: 14px 16px;
        }
        .cl-kpi-label {
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: #64748B;
            margin-bottom: 6px;
        }
        .cl-kpi-value {
            font-size: 26px;
            font-weight: 700;
            color: #0F172A;
            line-height: 1.1;
        }
        .cl-kpi-sub {
            font-size: 12px;
            color: #64748B;
            margin-top: 5px;
        }
        .cl-status-banner {
            border-radius: 8px;
            padding: 12px 16px;
            border: 1px solid #E2E8F0;
            margin-bottom: 14px;
            font-size: 14px;
        }
        .cl-status-ok {
            background: #F0FDF4;
            border-color: #BBF7D0;
            border-left: 4px solid #16A34A;
            color: #14532D;
        }
        .cl-status-tampered {
            background: #FEF2F2;
            border-color: #FECACA;
            border-left: 4px solid #DC2626;
            color: #7F1D1D;
        }
        .cl-status-neutral {
            background: #F8FAFC;
            border-color: #E2E8F0;
            border-left: 4px solid #64748B;
            color: #334155;
        }
        .cl-incident {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 8px;
            padding: 14px 16px;
            margin-bottom: 12px;
        }
        .cl-incident-critical { border-left: 4px solid #DC2626; }
        .cl-incident-high { border-left: 4px solid #EA580C; }
        .cl-incident-medium { border-left: 4px solid #D97706; }
        .cl-incident-low { border-left: 4px solid #64748B; }
        .cl-incident-head {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 8px;
        }
        .cl-ip {
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 15px;
            font-weight: 700;
            color: #0F172A;
        }
        .cl-badge {
            display: inline-block;
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 4px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .cl-badge-critical { background: #FEE2E2; color: #991B1B; }
        .cl-badge-high { background: #FFEDD5; color: #9A3412; }
        .cl-badge-medium { background: #FEF3C7; color: #92400E; }
        .cl-badge-low { background: #F1F5F9; color: #334155; }
        .cl-badge-mitre { background: #EFF6FF; color: #1E40AF; margin-left: 6px; }
        .cl-action-box {
            margin-top: 8px;
            background: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-radius: 6px;
            padding: 8px 10px;
            font-size: 13px;
            color: #1E293B;
        }
        .cl-chain-row {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
            margin: 10px 0 14px 0;
        }
        .cl-batch-node {
            background: #FFFFFF;
            border: 1px solid #CBD5E1;
            border-radius: 6px;
            padding: 8px 12px;
            font-size: 12px;
            min-width: 150px;
        }
        .cl-batch-ok { border-left: 4px solid #16A34A; background: #F0FDF4; }
        .cl-batch-bad { border-left: 4px solid #DC2626; background: #FEF2F2; }
        .cl-batch-witness { border-left: 4px solid #1D4ED8; background: #EFF6FF; }
        .cl-arrow { color: #94A3B8; font-weight: 700; font-size: 16px; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def api_get(path: str) -> Optional[Dict[str, Any]]:
    """Send a GET request to the FastAPI backend safely."""
    try:
        resp = httpx.get(f"{API_BASE}{path}", timeout=6.0)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        st.error(f"Backend unreachable: {exc}")
        return None


def api_post(path: str, payload: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Send a POST request to the FastAPI backend safely."""
    try:
        resp = httpx.post(f"{API_BASE}{path}", json=payload, timeout=15.0)
        if resp.status_code >= 400:
            detail = resp.json().get("detail", resp.text)
            st.warning(f"Action failed: {detail}")
            return None
        return resp.json()
    except Exception as exc:
        st.error(f"Request failed: {exc}")
        return None


def render_sidebar() -> str:
    """Render numbered dropdown navigation and a single Reset button."""
    with st.sidebar:
        st.markdown("### CyberLog")
        st.caption("Signal from the Noise")
        page = st.selectbox(
            "Menu",
            options=[
                "1. Dashboard",
                "2. Live Logs",
                "3. Threats & MITRE",
                "4. AI & Templates",
                "5. Chain of Custody (COP)",
            ],
            help=(
                "1. Dashboard: overview of urgent risks. "
                "2. Live Logs: incoming raw log stream. "
                "3. Threats & MITRE: which bad IPs and attacks hit your logs. "
                "4. AI & Templates: Drain3 patterns and Isolation Forest chart. "
                "5. COP: trace any IP back to raw logs, hashes, and custody."
            ),
        )
        st.divider()
        if st.button(
            "Reset Data",
            width="stretch",
            help="Clears all logs, alerts, and integrity batches so you can run a fresh demo.",
        ):
            api_post("/simulate/reset")
            st.session_state.pop("cached_report", None)
            st.toast("All records cleared.")
    return page


def render_integrity_banner(last_ver: Optional[Dict[str, Any]]) -> None:
    """Render plain-English evidence integrity status."""
    if last_ver is None:
        st.markdown(
            '<div class="cl-status-banner cl-status-neutral">'
            "<strong>Evidence Status:</strong> Not checked yet. Open <strong>5. Chain of Custody (COP)</strong> to verify."
            "</div>",
            unsafe_allow_html=True,
        )
        return

    status = last_ver.get("status", "UNKNOWN")
    batches = int(last_ver.get("sealed_batches_checked", 0))
    lines = int(last_ver.get("sealed_lines_checked", 0))
    if status == "OK":
        st.markdown(
            f'<div class="cl-status-banner cl-status-ok">'
            f"<strong>Evidence Status: VERIFIED INTACT</strong> — {batches} sealed batch(es) ({lines} lines) match all hashes and backup roots."
            f"</div>",
            unsafe_allow_html=True,
        )
    else:
        summary = html.escape(str(last_ver.get("summary", "")))
        st.markdown(
            f'<div class="cl-status-banner cl-status-tampered">'
            f"<strong>Evidence Status: TAMPER DETECTED</strong> — {summary}"
            f"</div>",
            unsafe_allow_html=True,
        )


def render_incident_card(alert: Dict[str, Any]) -> None:
    """Render one calm white card showing what happened and what to do next."""
    lvl = str(alert.get("level", "low"))
    score = int(alert.get("score", 0))
    ip = html.escape(str(alert.get("ip", "")))
    summary = html.escape(str(alert.get("summary_sentence", "")))
    action = html.escape(str(alert.get("recommended_action", "")))
    mitre_badges = "".join(
        f'<span class="cl-badge cl-badge-mitre">{html.escape(m["id"])}</span>'
        for m in alert.get("mitre_techniques", [])
    )

    st.markdown(
        f"""
        <div class="cl-incident cl-incident-{html.escape(lvl)}">
            <div class="cl-incident-head">
                <div><span class="cl-ip">{ip}</span>{mitre_badges}</div>
                <span class="cl-badge cl-badge-{html.escape(lvl)}">{html.escape(lvl.upper())} · {score} pts</span>
            </div>
            <div style="font-size: 13.5px; color: #334155;">{summary}</div>
            <div class="cl-action-box"><strong>What to Do Next:</strong> {action}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


@st.fragment(run_every=2.0)
def render_dashboard() -> None:
    """Page 1: High-level summary of noise filtered into urgent priority actions."""
    stats = api_get("/stats")
    alerts_data = api_get("/alerts")
    if not stats or not alerts_data:
        return

    render_integrity_banner(stats.get("last_verification"))

    integ = stats["integrity"]
    ev_stats = stats["events"]
    by_lvl = stats["alerts_by_level"]
    threats = stats["threats"]
    urgent = int(by_lvl["critical"]) + int(by_lvl["high"])

    st.markdown(
        f"""
        <div class="cl-kpi-grid">
            <div class="cl-kpi-card">
                <div class="cl-kpi-label">Logs Received</div>
                <div class="cl-kpi-value">{integ['total_lines']}</div>
                <div class="cl-kpi-sub">{integ['sealed_batches']} sealed batches</div>
            </div>
            <div class="cl-kpi-card">
                <div class="cl-kpi-label">Patterns Found</div>
                <div class="cl-kpi-value">{ev_stats['templates_discovered']}</div>
                <div class="cl-kpi-sub">Grouped by Drain3</div>
            </div>
            <div class="cl-kpi-card">
                <div class="cl-kpi-label">Urgent Threats</div>
                <div class="cl-kpi-value">{urgent}</div>
                <div class="cl-kpi-sub">{by_lvl['medium']} watch · {by_lvl['low']} safe</div>
            </div>
            <div class="cl-kpi-card">
                <div class="cl-kpi-label">Global Bad IPs</div>
                <div class="cl-kpi-value">{threats['total_indicators']}</div>
                <div class="cl-kpi-sub">Checked against logs</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    brief = html.escape(str(alerts_data.get("executive_brief", "")))
    st.markdown(f"**Summary:** {brief}")

    alerts: List[Dict[str, Any]] = alerts_data.get("alerts", [])
    st.subheader("What Needs Immediate Attention")
    if not alerts:
        st.info("No logs yet. Switch Menu to '2. Live Logs' and click Start Stream.")
        return

    top_items = [a for a in alerts if a["level"] in ("critical", "high", "medium")][:5]
    if not top_items:
        st.info("All traffic is currently benign.")
    else:
        for alert in top_items:
            render_incident_card(alert)


def render_live_logs() -> None:
    """Page 2: Pure live incoming log stream."""
    c_btn, c_note = st.columns([1.0, 3.0])
    with c_btn:
        if st.button(
            "Start Stream",
            type="primary",
            width="stretch",
            help="Starts sending simulated web and SSH logs into the system so you can watch them arrive live.",
        ):
            proc = st.session_state.get("gen_proc")
            if proc is not None and proc.poll() is None:
                st.toast("Stream is already running.")
            else:
                st.session_state["gen_proc"] = subprocess.Popen(
                    [sys.executable, str(GENERATOR_SCRIPT), "--once", "--interval", "1.0"],
                    cwd=str(PROJECT_ROOT),
                )
                st.toast("Live log stream started.")
    with c_note:
        st.caption("Raw incoming logs appear below live. Parsing, pattern discovery, and scoring run in the background.")

    @st.fragment(run_every=2.0)
    def _live_feed() -> None:
        stats = api_get("/stats")
        recent = api_get("/logs/recent?limit=60")
        if not stats or not recent:
            return

        integ = stats["integrity"]
        st.caption(
            f"Received: {integ['total_lines']} lines  |  "
            f"Sealed Batches: {integ['sealed_batches']}  |  "
            f"Open Buffer: {integ['open_lines']} lines"
        )

        logs = recent.get("logs", [])
        if not logs:
            st.info("Waiting for incoming logs. Click Start Stream.")
            return

        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Line": int(row["line_id"]),
                        "Time (UTC)": str(row["log_time_utc"])[:19],
                        "Source": str(row["source"]),
                        "Raw Log Line": str(row["raw_text"]),
                    }
                    for row in logs
                ]
            ),
            width="stretch",
            hide_index=True,
            height=540,
        )

    _live_feed()


def render_threats_and_mitre() -> None:
    """Page 3: Global IP table (In Our Logs? Yes/No) and MITRE Attacks (Happening? Yes/No)."""

    @st.fragment(run_every=2.0)
    def _matrix_view() -> None:
        matrix = api_get("/threat-matrix")
        if not matrix:
            return

        st.subheader("Global Bad IPs — Are They in Our Logs?")
        st.caption(
            f"Checked {matrix['total_threat_ips']} known malicious IPs against your logs. "
            f"Active matches: {matrix['matched_threat_count']}."
        )
        ip_rows = matrix.get("ip_matrix", [])
        if ip_rows:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Threat IP": str(r["ip"]),
                            "Threat Feed": str(r["source"]),
                            "In Our Logs?": str(r["in_our_logs"]),
                            "Events Seen": int(r["events_seen"]),
                            "Risk Status": str(r["status"]),
                        }
                        for r in ip_rows
                    ]
                ),
                width="stretch",
                hide_index=True,
                height=290,
            )

        unlisted = matrix.get("unlisted_flagged", [])
        if unlisted:
            st.subheader("Unknown IPs Flagged by Behavior")
            st.caption("These IPs were NOT on any threat list, but showed dangerous behavior in our logs.")
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "IP": str(u["ip"]),
                            "In Threat List?": "No",
                            "Risk Status": str(u["status"]),
                            "Score": int(u["score"]),
                            "Plain-English Reason": str(u["reason"]),
                        }
                        for u in unlisted
                    ]
                ),
                width="stretch",
                hide_index=True,
            )

        st.subheader("MITRE ATT&CK Techniques — Are They Happening?")
        mitre_rows = matrix.get("mitre_matrix", [])
        if mitre_rows:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "MITRE ID": str(m["mitre_id"]),
                            "Attack Name": str(m["attack_name"]),
                            "Happening Now?": str(m["happening_in_logs"]),
                            "Triggered By IP": str(m["triggered_by_ips"]),
                            "Plain Meaning": str(m["plain_meaning"]),
                        }
                        for m in mitre_rows
                    ]
                ),
                width="stretch",
                hide_index=True,
            )

    _matrix_view()

    with st.expander("Retro-Hunt: Check a New Bad IP Against Past Logs", expanded=False):
        c1, c2 = st.columns([2.5, 1.0])
        with c1:
            ip_val = st.text_input(
                "Bad IP to add",
                value="198.51.100.88",
                help="Adds this IP to the threat list and scans all older logs to see if it hit your system earlier.",
            )
        with c2:
            st.write("")
            st.write("")
            if st.button(
                "Scan Past Logs",
                type="primary",
                width="stretch",
                help="Searches every stored historical event for this IP immediately.",
            ):
                res = api_post(
                    "/threats/retro-hunt",
                    {"ip": ip_val.strip(), "source": "Retro-Hunt Advisory", "notes": "Added live"},
                )
                if res:
                    matched = res.get("matched_ip_alert")
                    if matched:
                        st.success(
                            f"Found {matched['ip']} in past logs — Score {matched['score']} ({matched['level'].upper()})."
                        )
                    else:
                        st.info(f"Added {ip_val.strip()}. No past logs matched.")


def render_ai_and_templates() -> None:
    """Page 4: Drain3 templates and Isolation Forest anomaly visualization."""

    @st.fragment(run_every=2.0)
    def _ai_view() -> None:
        stats = api_get("/stats")
        parse_data = api_get("/parse-failures")
        alerts_data = api_get("/alerts")
        if not stats or not parse_data or not alerts_data:
            return

        ev_stats = stats["events"]
        alerts: List[Dict[str, Any]] = alerts_data.get("alerts", [])
        outliers = sum(1 for a in alerts if a["anomaly_flagged"])

        st.caption(
            f"Drain3 compressed {ev_stats['total_events']} raw log lines into {ev_stats['templates_discovered']} reusable templates "
            f"(saving {ev_stats['parse_failures']} unparsed lines safely). "
            f"Isolation Forest found {outliers} behavioral outlier(s) across {len(alerts)} active IPs."
        )

        st.subheader("Isolation Forest Anomaly Visualization")
        if not alerts:
            st.info("No IP activity yet. Start the stream in '2. Live Logs'.")
        else:
            ml_df = pd.DataFrame(
                [
                    {
                        "IP": str(a["ip"]),
                        "Total Events": int(a["total_events"]),
                        "Failed Logins": int(a["failed_logins"]),
                        "Anomaly Score": float(a["anomaly_score"]),
                        "Status": "Outlier" if a["anomaly_flagged"] else "Normal Baseline",
                    }
                    for a in alerts
                ]
            )
            scatter = (
                alt.Chart(ml_df)
                .mark_circle(size=140, opacity=0.9)
                .encode(
                    x=alt.X("Total Events:Q", title="Total Events From IP"),
                    y=alt.Y("Failed Logins:Q", title="Failed Logins From IP"),
                    color=alt.Color(
                        "Status:N",
                        scale=alt.Scale(
                            domain=["Outlier", "Normal Baseline"],
                            range=["#DC2626", "#64748B"],
                        ),
                    ),
                    tooltip=["IP", "Status", "Total Events", "Failed Logins", "Anomaly Score"],
                )
                .properties(height=270)
                .configure_view(strokeWidth=0)
                .configure_axis(gridColor="#F1F5F9")
            )
            st.altair_chart(scatter, width="stretch")

        st.subheader("Drain3 Log Templates")
        templates = parse_data.get("templates", [])
        if templates:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "ID": int(t["template_id"]),
                            "Template Pattern": str(t["template_text"]),
                            "Matched Lines": int(t["usage_count"]),
                        }
                        for t in templates
                    ]
                ),
                width="stretch",
                hide_index=True,
            )

    _ai_view()


def render_cop() -> None:
    """Page 5: Chain of Custody per IP (trace everything with plain-English proof) + Verify + Report."""
    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button(
            "Verify Logs",
            type="primary",
            width="stretch",
            help="Recomputes every raw line SHA-256 hash, Merkle root, backup witness, and custody link.",
        ):
            api_post("/verify")
    with b2:
        if st.button(
            "Simulate Edit",
            width="stretch",
            help="Demo test: silently edits 1 raw log line on disk without changing hashes. Click Verify Logs to catch it.",
        ):
            res = api_post("/simulate/tamper-move-1")
            if res:
                st.toast(f"Edited Batch {res['batch_id']}, Line {res['line_id']}. Click Verify Logs.")
    with b3:
        if st.button(
            "Simulate Forgery",
            width="stretch",
            help="Demo test: edits a log line AND rewrites DB hashes and Merkle roots; still caught by the separate backup file.",
        ):
            res = api_post("/simulate/tamper-move-2")
            if res:
                st.toast(f"Forged Batch {res['batch_id']} in DB. Click Verify Logs.")

    stats = api_get("/stats")
    cust = api_get("/custody")
    last_ver = stats.get("last_verification") if stats else None
    render_integrity_banner(last_ver)

    if last_ver and last_ver.get("status") == "TAMPERED" and last_ver.get("issues"):
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Check": str(i.get("check") or "-"),
                        "Batch": str(i.get("batch_id")) if i.get("batch_id") is not None else "-",
                        "Line": str(i.get("line_id")) if i.get("line_id") is not None else "-",
                        "Finding": str(i.get("message") or ""),
                    }
                    for i in last_ver["issues"]
                ]
            ),
            width="stretch",
            hide_index=True,
        )

    batches = list(reversed(cust.get("batches", []))) if cust else []
    bad_batches = {
        int(i["batch_id"])
        for i in (last_ver.get("issues", []) if last_ver else [])
        if i.get("batch_id") is not None
    }
    if batches:
        nodes_html: List[str] = []
        for b in batches[-5:]:
            bid = int(b["batch_id"])
            is_bad = bid in bad_batches
            cls = "cl-batch-bad" if is_bad else ("cl-batch-ok" if last_ver else "")
            state_lbl = "TAMPERED" if is_bad else ("VERIFIED" if last_ver else "SEALED")
            nodes_html.append(
                f'<div class="cl-batch-node {cls}">'
                f"<strong>Batch #{bid}</strong> · {state_lbl}<br>"
                f"{int(b['line_count'])} lines (IDs {int(b['start_line_id'])}..{int(b['end_line_id'])})<br>"
                f"Root: <code>{html.escape(str(b['merkle_root'])[:10])}...</code>"
                f"</div>"
            )
            nodes_html.append('<div class="cl-arrow">&rarr;</div>')
        nodes_html.append(
            '<div class="cl-batch-node cl-batch-witness">'
            "<strong>Backup Witness</strong><br>Append-only copy"
            "</div>"
        )
        st.markdown(f'<div class="cl-chain-row">{"".join(nodes_html)}</div>', unsafe_allow_html=True)

    st.divider()
    st.subheader("Trace One IP Back to Everything")
    alerts_data = api_get("/alerts")
    alerts = alerts_data.get("alerts", []) if alerts_data else []
    if not alerts:
        st.info("No IPs recorded yet. Start the stream in '2. Live Logs'.")
    else:
        selected_ip = st.selectbox(
            "Choose an IP to inspect",
            options=[a["ip"] for a in alerts],
            key="cop_ip_select",
            help="Shows plain-English summary, raw logs, Drain3 templates, SHA-256 hashes, Merkle proof, and Chain of Custody for this IP.",
        )
        if selected_ip:
            ev = api_get(f"/alerts/{selected_ip}/evidence")
            if ev:
                render_incident_card(ev["alert"])

                ev_rows = ev.get("events", [])
                if ev_rows:
                    st.markdown("**Raw Logs & Drain3 Templates**")
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "Line": int(r["line_id"]),
                                    "UTC Time": str(r["log_time_utc"])[:19],
                                    "Action": str(r["action"]),
                                    "Drain3 Template": str(r.get("template_text", "")),
                                    "Original Raw Log": str(r["raw_text"]),
                                }
                                for r in ev_rows
                            ]
                        ),
                        width="stretch",
                        hide_index=True,
                    )

                cust_recs = ev.get("custody_records", [])
                if cust_recs:
                    st.markdown(f"**Chain of Custody for {selected_ip}**")
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "Custody ID": int(c["id"]),
                                    "Time (UTC)": str(c["timestamp"])[:19],
                                    "Handler": str(c["actor"]),
                                    "Step": str(c["action"]),
                                    "Batch": str(c["batch_id"]) if c["batch_id"] is not None else "-",
                                    "Plain Record": str(c["details"]),
                                }
                                for c in cust_recs
                            ]
                        ),
                        width="stretch",
                        hide_index=True,
                    )

                line_integ = ev.get("line_integrity", [])
                if line_integ:
                    st.markdown(f"**SHA-256 Fingerprints & Batch Roots for {selected_ip}**")
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "Line": int(li["line_id"]),
                                    "Batch": str(li["batch_id"]) if li["batch_id"] is not None else "Open",
                                    "Line SHA-256": str(li["sha256_hash"]),
                                    "Batch Merkle Root": str(li["merkle_root"]) if li["merkle_root"] else "Pending seal",
                                }
                                for li in line_integ
                            ]
                        ),
                        width="stretch",
                        hide_index=True,
                    )

    st.divider()
    if st.button(
        "Generate Report",
        type="primary",
        help="Builds a 1-page summary combining flagged threats, threat feeds, and verified custody records.",
    ):
        st.session_state["cached_report"] = api_get("/report")
    rep = st.session_state.get("cached_report")
    if rep:
        st.download_button(
            label="Download Report (.md)",
            data=rep["markdown"],
            file_name="cyberlog_report.md",
            mime="text/markdown",
        )
        st.markdown(rep["markdown"])


def main() -> None:
    st.set_page_config(page_title="CyberLog", layout="wide", initial_sidebar_state="expanded")
    apply_enterprise_styles()

    page = render_sidebar()
    st.header(page)

    if page == "1. Dashboard":
        render_dashboard()
    elif page == "2. Live Logs":
        render_live_logs()
    elif page == "3. Threats & MITRE":
        render_threats_and_mitre()
    elif page == "4. AI & Templates":
        render_ai_and_templates()
    elif page == "5. Chain of Custody (COP)":
        render_cop()


if __name__ == "__main__":
    main()
