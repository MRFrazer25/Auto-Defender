"""Threat analysis page with filtering and export."""

from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from autodefender.database import Database
from autodefender.exporter import threats_to_csv, threats_to_json
from autodefender.mitre import technique_labels
from autodefender.utils.path_utils import sanitize_filename
from streamlit_pages.session_config import config_from_session, record


def show() -> None:
    """Display the threat analysis view."""
    st.markdown('<div class="main-header">Threat Analysis</div>', unsafe_allow_html=True)

    try:
        db = Database(config_from_session().db_path)
    except ValueError as exc:
        st.error(f"Invalid path in current settings: {exc}")
        return

    st.subheader("Filter options")
    filter_col1, filter_col2, filter_col3 = st.columns(3)

    with filter_col1:
        severities = st.multiselect(
            "Severity levels",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )

    with filter_col2:
        ai_choice = st.selectbox(
            "AI explanation",
            ["All", "Only with explanation", "Only without explanation"],
        )

    with filter_col3:
        limit = st.number_input(
            "Maximum rows",
            min_value=10,
            max_value=10000,
            value=500,
            step=50,
        )

    date_col1, date_col2 = st.columns(2)
    use_date_filter = False
    start_datetime = None
    end_datetime = None

    with date_col1:
        use_date_filter = st.checkbox("Use date range filter", help="Times are in UTC, like the results.")
        if use_date_filter:
            start_date = st.date_input(
                "Start date",
                value=datetime.now(timezone.utc) - timedelta(days=7),
            )
            start_time = st.time_input("Start time", value=datetime.min.time())
            start_datetime = datetime.combine(start_date, start_time, tzinfo=timezone.utc)

    with date_col2:
        if use_date_filter:
            end_date = st.date_input("End date", value=datetime.now(timezone.utc))
            end_time = st.time_input("End time", value=datetime.max.time())
            end_datetime = datetime.combine(end_date, end_time, tzinfo=timezone.utc)

    ip_col1, ip_col2 = st.columns(2)

    with ip_col1:
        source_ip_filter = st.text_input(
            "Source IP contains",
            placeholder="Example: 192.168",
        )

    with ip_col2:
        dest_ip_filter = st.text_input(
            "Destination IP contains",
            placeholder="Example: 10.0.0.5",
        )

    search_query = st.text_input(
        "Search in description or explanation",
        placeholder="Example: brute force or 203.0.113",
    )

    st.markdown("---")

    # Every filter applies before the row limit, so older matches aren't left out
    threats = db.search_threats(
        limit=int(limit),
        severities=severities,
        text=search_query,
        source_ip=source_ip_filter,
        dest_ip=dest_ip_filter,
        has_ai_explanation={"All": None, "Only with explanation": True, "Only without explanation": False}[ai_choice],
        start_time=start_datetime,
        end_time=end_datetime,
    )

    st.subheader(f"Analysis results ({len(threats)} threats)")

    if threats:
        stat_col1, stat_col2, stat_col3, stat_col4 = st.columns(4)
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for threat in threats:
            if threat.severity in severity_counts:
                severity_counts[threat.severity] += 1

        stat_col1.metric("Critical", severity_counts["CRITICAL"])
        stat_col2.metric("High", severity_counts["HIGH"])
        stat_col3.metric("Medium", severity_counts["MEDIUM"])
        stat_col4.metric("Low", severity_counts["LOW"])

        tab1, tab2, tab3 = st.tabs(["Table view", "Charts", "IP analysis"])

        with tab1:
            table_rows = []
            for threat in threats:
                timestamp_str = ""
                if threat.timestamp:
                    try:
                        if isinstance(threat.timestamp, str):
                            dt_value = datetime.fromisoformat(
                                threat.timestamp.replace("Z", "+00:00")
                            )
                        else:
                            dt_value = threat.timestamp
                        timestamp_str = dt_value.strftime("%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        timestamp_str = str(threat.timestamp)

                table_rows.append(
                    {
                        "ID": threat.id,
                        "Timestamp (UTC)": timestamp_str,
                        "Severity": threat.severity,
                        "Event type": threat.event_type,
                        "Source IP": threat.source_ip or "N/A",
                        "Destination IP": threat.dest_ip or "N/A",
                        "Port": threat.dest_port if threat.dest_port else "N/A",
                        "Description": threat.description,
                        "ATT&CK": technique_labels(threat),
                        "AI explanation": "Available"
                        if threat.ai_explanation
                        else "Missing",
                    }
                )

            display_df = pd.DataFrame(table_rows)
            st.dataframe(display_df, use_container_width=True, height=500)

            st.markdown("### Export data")
            export_col1, export_col2 = st.columns(2)

            with export_col1:
                export_format = st.selectbox("Format", ["JSON", "CSV"])

            with export_col2:
                # Set the default once: a new one on every rerun would replace what was typed
                if "export_filename" not in st.session_state:
                    st.session_state.export_filename = f"threats_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                export_filename = st.text_input(
                    "File name",
                    key="export_filename",
                    placeholder="Example: threats_export",
                )

            safe_name = sanitize_filename(export_filename, default="threats_export")
            # Built in memory, so no copy of the threat data is left on the server
            if export_format == "CSV":
                export_data, mime = threats_to_csv(threats), "text/csv"
            else:
                export_data, mime = threats_to_json(threats), "application/json"
            st.download_button(
                label=f"Download {len(threats)} threats as {export_format}",
                data=export_data,
                file_name=f"{safe_name}.{export_format.lower()}",
                mime=mime,
                on_click=record,
                args=("threats_exported", {"format": export_format, "count": len(threats)}),
            )

        with tab2:
            chart_col1, chart_col2 = st.columns(2)

            with chart_col1:
                st.markdown("#### Threats by type")
                type_counts = {}
                for threat in threats:
                    type_counts[threat.event_type] = type_counts.get(threat.event_type, 0) + 1
                type_df = pd.DataFrame(
                    list(type_counts.items()),
                    columns=["Type", "Count"],
                )
                fig = px.bar(type_df, x="Type", y="Count", color="Count")
                st.plotly_chart(fig, use_container_width=True)

            with chart_col2:
                st.markdown("#### Threats by severity")
                severity_df = pd.DataFrame(
                    list(severity_counts.items()),
                    columns=["Severity", "Count"],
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

            st.markdown("#### Timeline")
            timeline_rows = []
            for threat in threats:
                if threat.timestamp:
                    try:
                        if isinstance(threat.timestamp, str):
                            dt_value = datetime.fromisoformat(
                                threat.timestamp.replace("Z", "+00:00")
                            )
                        else:
                            dt_value = threat.timestamp
                        timeline_rows.append(
                            {"time": dt_value, "severity": threat.severity}
                        )
                    except ValueError:
                        continue

            if timeline_rows:
                timeline_df = pd.DataFrame(timeline_rows)
                # Ensure time column is datetime type
                if not pd.api.types.is_datetime64_any_dtype(timeline_df["time"]):
                    timeline_df["time"] = pd.to_datetime(timeline_df["time"], errors='coerce')
                # Drop any rows where time conversion failed
                timeline_df = timeline_df.dropna(subset=["time"])
                
                if not timeline_df.empty:
                    timeline_df["hour"] = timeline_df["time"].dt.floor("h")
                    timeline_counts = (
                        timeline_df.groupby(["hour", "severity"])
                        .size()
                        .reset_index(name="count")
                    )
                else:
                    timeline_counts = pd.DataFrame(columns=["hour", "severity", "count"])
                
                if not timeline_counts.empty:
                    fig = px.bar(
                        timeline_counts,
                        x="hour",
                        y="count",
                        color="severity",
                        labels={"hour": "Time", "count": "Threats"},
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No timeline data available for the selected threats.")
            else:
                st.info("Timeline data is not available.")

        with tab3:
            st.markdown("#### Top source IP addresses")
            source_stats = {}
            for threat in threats:
                if threat.source_ip:
                    if threat.source_ip not in source_stats:
                        source_stats[threat.source_ip] = {
                            "count": 0,
                            "severities": {},
                        }
                    source_stats[threat.source_ip]["count"] += 1
                    severity = threat.severity
                    bucket = source_stats[threat.source_ip]["severities"]
                    bucket[severity] = bucket.get(severity, 0) + 1

            if source_stats:
                top_sources = sorted(
                    source_stats.items(),
                    key=lambda item: item[1]["count"],
                    reverse=True,
                )[:20]
                source_rows = []
                for ip_value, data in top_sources:
                    source_rows.append(
                        {
                            "IP Address": ip_value,
                            "Total": data["count"],
                            "Critical": data["severities"].get("CRITICAL", 0),
                            "High": data["severities"].get("HIGH", 0),
                            "Medium": data["severities"].get("MEDIUM", 0),
                            "Low": data["severities"].get("LOW", 0),
                        }
                    )
                source_df = pd.DataFrame(source_rows)
                st.dataframe(source_df, use_container_width=True)

                fig = px.bar(
                    source_df,
                    x="IP Address",
                    y="Total",
                    color="Total",
                    color_continuous_scale="Reds",
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Source IP data is not available.")

            st.markdown("#### Top destination IP addresses")
            dest_counts = {}
            for threat in threats:
                if threat.dest_ip:
                    dest_counts[threat.dest_ip] = dest_counts.get(threat.dest_ip, 0) + 1

            if dest_counts:
                top_dest = sorted(
                    dest_counts.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )[:20]
                dest_df = pd.DataFrame(top_dest, columns=["IP Address", "Threat Count"])
                st.dataframe(dest_df, use_container_width=True)
            else:
                st.info("Destination IP data is not available.")
    else:
        st.info("No threats match the current filters.")

    db.close()

