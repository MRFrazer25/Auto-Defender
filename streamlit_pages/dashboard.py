"""Dashboard page with real-time monitoring and statistics."""

import logging
import time
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from autodefender.database import Database
from streamlit_pages.session_config import (
    DEMO_LOG,
    record,
    config_from_session,
    monitoring_status,
    public_demo,
    start_monitoring,
    stop_monitoring,
)
from autodefender.mitre import techniques_for
from autodefender.utils.display import md_escape
from autodefender.utils.path_utils import sanitize_path

logger = logging.getLogger(__name__)


def apply_threat_filters(threats, severity_filter, search_query, limit):
    """Filter by severity and search text, then cap the number of rows shown."""
    filtered = list(threats)
    if severity_filter:
        filtered = [threat for threat in filtered if threat.severity in severity_filter]
    if search_query:
        query = search_query.lower()
        filtered = [
            threat
            for threat in filtered
            if query in threat.description.lower()
            or (threat.source_ip and query in threat.source_ip.lower())
        ]
    return filtered[:limit]


def show() -> None:
    """Display the dashboard."""
    st.markdown(
        '<div class="main-header">Real-Time Security Dashboard</div>',
        unsafe_allow_html=True,
    )

    try:
        config = config_from_session()
    except ValueError as exc:
        st.error(f"Invalid path in current settings: {exc}")
        return
    db = Database(config.db_path)

    status = monitoring_status()
    demo = public_demo()
    col1, col2, col3 = st.columns([2, 1, 1])

    with col1:
        log_path = st.text_area(
            "Suricata log path(s), one per line",
            value=str(DEMO_LOG) if demo else st.session_state.get("log_path", config.DEFAULT_SURICATA_LOG_PATH),
            height=68,
            help="Path to the Suricata eve.json log file.",
            placeholder="Example: /var/log/suricata/eve.json",
            disabled=status is not None or demo,
        )
        if demo:
            log_path = str(DEMO_LOG)  # Visitors can't open other files on the server
        read_from_start = st.checkbox(
            "Process existing entries in the log, not just new ones",
            value=False,
            disabled=status is not None,
        )

    with col2:
        if status is None:
            if st.button("Start monitoring", type="primary", use_container_width=True):
                raw_paths = [p.strip() for p in log_path.splitlines() if p.strip()]
                sanitized_paths, problems = [], []
                for raw_path in raw_paths:
                    try:
                        sanitized = sanitize_path(raw_path, include_log_dirs=True)
                    except ValueError as exc:
                        problems.append(str(exc))
                        continue
                    sanitized_paths.append(sanitized)
                    if not Path(sanitized).is_file():
                        problems.append(f"Log file not found: {sanitized}")

                if not sanitized_paths and not problems:
                    problems.append("Enter at least one log path.")
                if problems:
                    for problem in problems:
                        st.error(problem)
                else:
                    try:
                        start_monitoring(sanitized_paths, config, read_from_start=read_from_start)
                        record("monitoring_started", {"sources": sanitized_paths, "db": config.db_path})
                    except Exception:
                        logger.exception("Could not start monitoring")
                        st.error("Could not start monitoring. Check the server log for details.")
                    else:
                        st.session_state.log_path = "\n".join(sanitized_paths)
                        st.rerun()
        else:
            if st.button("Stop monitoring", type="secondary", use_container_width=True):
                stop_monitoring()
                record("monitoring_stopped")
                st.rerun()

    with col3:
        auto_refresh = st.checkbox(
            "Auto-refresh",
            value=True,
            help="Refresh the dashboard automatically while monitoring.",
        )

    if status:
        st.success(
            f"Monitoring {len(status['sources'])} source(s): "
            f"{status['events_processed']} events processed, "
            f"{status['threats_detected']} threats detected."
        )
        if status["db_path"] != config.db_path:
            st.warning(f"The running monitor writes to a different database: {status['db_path']}")
    else:
        st.info("Monitoring is stopped. The dashboard shows threats already in the database.")

    st.markdown("---")

    st.subheader("Current metrics")
    threats = db.get_threats(limit=int(st.session_state.get("max_displayed_threats", 1000)))

    # Totals cover the whole database, not just the rows loaded for the timeline
    stats = db.get_stats()
    severity_counts = stats.by_severity

    metric_cols = st.columns(5)
    metric_cols[0].metric("Total threats", stats.total_threats)
    metric_cols[1].metric("Critical", severity_counts["CRITICAL"])
    metric_cols[2].metric("High", severity_counts["HIGH"])
    metric_cols[3].metric("Medium", severity_counts["MEDIUM"])
    metric_cols[4].metric("Low", severity_counts["LOW"])

    st.markdown("---")
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Severity distribution")
        if threats:
            severity_df = pd.DataFrame(
                {
                    "Severity": list(severity_counts.keys()),
                    "Count": list(severity_counts.values()),
                }
            )
            fig = px.pie(
                severity_df,
                values="Count",
                names="Severity",
                color="Severity",
                color_discrete_map={
                    "CRITICAL": "#d92e2e",
                    "HIGH": "#ff8c3a",
                    "MEDIUM": "#ffd84d",
                    "LOW": "#3a8c3f",
                },
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No threats detected yet.")

    with chart_col2:
        st.subheader("Threat timeline")
        if threats:
            threat_times = []
            for threat in threats:
                if threat.timestamp:
                    try:
                        if isinstance(threat.timestamp, str):
                            dt_value = datetime.fromisoformat(
                                threat.timestamp.replace("Z", "+00:00")
                            )
                        else:
                            dt_value = threat.timestamp
                        threat_times.append(dt_value)
                    except ValueError:
                        continue

            if threat_times:
                time_df = pd.DataFrame({"timestamp": threat_times})
                # Ensure timestamp column is datetime type
                if not pd.api.types.is_datetime64_any_dtype(time_df["timestamp"]):
                    time_df["timestamp"] = pd.to_datetime(time_df["timestamp"], errors='coerce')
                # Drop any rows where time conversion failed
                time_df = time_df.dropna(subset=["timestamp"])
                
                if not time_df.empty:
                    time_df["hour"] = time_df["timestamp"].dt.floor("h")
                    time_counts = (
                        time_df.groupby("hour")
                        .size()
                        .reset_index(name="count")
                        .sort_values("hour")
                    )
                    fig = px.line(
                        time_counts,
                        x="hour",
                        y="count",
                        labels={"hour": "Time", "count": "Threats"},
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No valid timestamp data available for timeline.")
            else:
                st.info("Timestamp data is not available.")
        else:
            st.info("No threats detected yet.")

    st.markdown("---")
    st.subheader("Recent threats")

    filter_col1, filter_col2, filter_col3 = st.columns(3)

    with filter_col1:
        severity_filter = st.multiselect(
            "Severity filter",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH"],
        )

    with filter_col2:
        limit = st.selectbox("Rows to display", [10, 25, 50, 100], index=1)

    with filter_col3:
        search_query = st.text_input(
            "Search text",
            placeholder="Example: 192.168.1.10 or SSH scan",
        )

    # Ask the database, so newer threats that don't match can't push these out
    candidates = db.search_threats(
        limit=limit, severities=severity_filter, text=search_query, include_analysis=False
    )
    filtered_threats = apply_threat_filters(candidates, severity_filter, search_query, limit)

    if filtered_threats:
        threat_rows = []
        for threat in filtered_threats:
            timestamp_str = ""
            if threat.timestamp:
                try:
                    if isinstance(threat.timestamp, str):
                        display_dt = datetime.fromisoformat(
                            threat.timestamp.replace("Z", "+00:00")
                        )
                    else:
                        display_dt = threat.timestamp
                    timestamp_str = display_dt.strftime("%Y-%m-%d %H:%M:%S")
                except ValueError:
                    timestamp_str = str(threat.timestamp)

            threat_rows.append(
                {
                    "ID": threat.id,
                    "Time": timestamp_str,
                    "Severity": threat.severity,
                    "Source IP": threat.source_ip or "N/A",
                    "Destination IP": threat.dest_ip or "N/A",
                    "Description": (
                        threat.description[:80] + "..."
                        if len(threat.description) > 80
                        else threat.description
                    ),
                    "AI Explanation": (
                        "Ready" if threat.ai_explanation else "Pending"
                    ),
                }
            )

        table_df = pd.DataFrame(threat_rows)
        st.dataframe(table_df, use_container_width=True, height=400)

        st.markdown("### Threat details")
        threat_ids = [row["ID"] for row in threat_rows]
        # New threats change the list, which would otherwise reset the choice while someone reads it
        chosen = st.session_state.get("dashboard_threat")
        selected_id = st.selectbox(
            "Threat identifier",
            threat_ids,
            index=threat_ids.index(chosen) if chosen in threat_ids else 0,
            format_func=lambda value: f"Threat {value}",
        )
        st.session_state.dashboard_threat = selected_id

        if selected_id:
            threat = db.get_threat(selected_id)
            if threat:
                with st.expander("Threat information", expanded=True):
                    detail_col1, detail_col2 = st.columns(2)

                    with detail_col1:
                        st.markdown(f"**Severity:** {md_escape(threat.severity)}")
                        st.markdown(f"**Event type:** {md_escape(threat.event_type)}")
                        st.markdown(f"**Source IP:** {md_escape(threat.source_ip or 'N/A')}")
                        st.markdown(f"**Destination IP:** {md_escape(threat.dest_ip or 'N/A')}")
                        if threat.dest_port:
                            st.markdown(f"**Destination port:** {md_escape(threat.dest_port)}")

                    with detail_col2:
                        st.markdown(f"**Timestamp:** {md_escape(threat.timestamp)}")
                        st.markdown("**Description:**")
                        st.info(md_escape(threat.description))
                        techniques = techniques_for(threat)
                        if techniques:
                            st.markdown("**MITRE ATT&CK:** " + ", ".join(
                                f"[{t['id']}]({t['url']}) {md_escape(t['name'])} ({md_escape(t['tactic'])})" for t in techniques
                            ))

                    if threat.ai_explanation:
                        st.markdown("**AI analysis:**")
                        st.success(md_escape(threat.ai_explanation))
                    else:
                        st.warning("AI explanation is not available yet.")

                    actions = db.get_actions(threat_id=threat.id)
                    if actions:
                        st.markdown("**Recommended actions:**")
                        for action in actions:
                            st.markdown(
                                f"- {md_escape(action.action_type)}: {md_escape(action.description)} "
                                f"(status: {md_escape(action.status)})"
                            )
    else:
        st.info("No threats match the current filters.")

    st.markdown("---")
    st.subheader("Top source IP addresses")

    if threats:
        ip_counts = {}
        for threat in threats:
            if threat.source_ip:
                ip_counts[threat.source_ip] = ip_counts.get(threat.source_ip, 0) + 1

        if ip_counts:
            top_ips = sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[
                :10
            ]
            ip_df = pd.DataFrame(top_ips, columns=["IP Address", "Threat Count"])
            fig = px.bar(
                ip_df,
                x="IP Address",
                y="Threat Count",
                color="Threat Count",
                color_continuous_scale="Reds",
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Source IP data is not available.")

    db.close()

    if auto_refresh and status:
        time.sleep(float(st.session_state.get("refresh_rate", 2.0)))
        st.rerun()

