"""IP whitelist and blacklist management page."""

import pandas as pd
import streamlit as st

from autodefender.database import Database
from autodefender.ip_manager import IPListError, normalize_ip
from autodefender.suricata_manager import SuricataManager, unblock_trusted
from streamlit_pages.session_config import (
    DEMO_LOCKED,
    config_from_session,
    public_demo,
    record,
    session_ip_manager,
)


def is_valid_ip(ip: str) -> bool:
    """Validate an IPv4 or IPv6 address."""
    return normalize_ip(ip) is not None


def _remember_choice(ip: str) -> None:
    st.session_state.ip_choice = ip


def _unblock_whitelisted(ips: list, config) -> list:
    """Remove the drop rules for whitelisted IPs. Returns messages to show after the rerun."""
    notice = []
    for ip in ips:
        removed, message = unblock_trusted(config, ip)
        if removed:
            record("ip_unblocked", {
                "ip": ip, "reason": "whitelisted", "reload_failed": SuricataManager(config).reload_failed(),
            })
            st.session_state.rules_changed = True
        if message:
            notice.append(("success" if removed else "warning", message))
    return notice


def show() -> None:
    """Render the IP management page."""
    try:
        _show_lists()
    except IPListError as exc:
        # The list file couldn't be read or saved, so the change was not made
        st.error(str(exc))


def _show_lists() -> None:
    st.markdown('<div class="main-header">IP Address Management</div>', unsafe_allow_html=True)
    st.write(
        "Manage trusted and blocked IP addresses. Whitelisted IPs are ignored by the "
        "detector. Blacklisted IPs generate high-priority alerts."
    )

    for kind, message in st.session_state.pop("ip_import_notice", []):
        {"warning": st.warning, "error": st.error}.get(kind, st.success)(message)

    demo = public_demo()
    if demo:
        st.info("The IP lists are read-only in the public demo. " + DEMO_LOCKED)

    ip_manager = session_ip_manager()
    problem = ip_manager.problem()
    if problem:
        st.error(problem)
    try:
        config = config_from_session()
        db = Database(config.db_path)
    except ValueError as exc:
        st.error(f"Invalid path in current settings: {exc}")
        return

    whitelist = ip_manager.get_whitelist()
    blacklist = ip_manager.get_blacklist()
    threat_counts = db.count_threats_by_source(whitelist + blacklist)

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Whitelist")
        st.caption("IPs that should be ignored during threat detection.")

        with st.form("add_whitelist"):
            new_ip = st.text_input(
                "Add an IP to the whitelist",
                placeholder="Example: 192.168.1.100",
            )
            submitted = st.form_submit_button("Add to whitelist", disabled=demo)
            if submitted:
                if not new_ip:
                    st.error("Enter an IP address before submitting.")
                elif not is_valid_ip(new_ip):
                    st.error("The IP address format is invalid.")
                elif ip_manager.add_whitelist(new_ip):
                    record("whitelist_added", {"ip": new_ip})
                    st.session_state.ip_import_notice = [
                        ("success", f"Added {new_ip} to the whitelist."), *_unblock_whitelisted([new_ip], config)
                    ]
                    st.rerun()
                else:
                    st.warning(f"{new_ip} is already whitelisted.")

        if whitelist:
            st.markdown(f"Whitelisted IPs ({len(whitelist)} total):")
            for ip_value in whitelist:
                row_col1, row_col2 = st.columns([3, 1])
                with row_col1:
                    threat_count = threat_counts.get(ip_value, 0)
                    st.text(f"{ip_value} (would ignore {threat_count} threats)")
                with row_col2:
                    if st.button("Remove", key=f"remove_whitelist_{ip_value}", disabled=demo):
                        ip_manager.remove_whitelist(ip_value)
                        record("whitelist_removed", {"ip": ip_value})
                        st.success(f"Removed {ip_value} from the whitelist.")
                        st.rerun()
        else:
            st.info("No IP addresses are whitelisted.")

    with col2:
        st.subheader("Blacklist")
        st.caption("IPs that should trigger high-priority alerts.")

        with st.form("add_blacklist"):
            new_ip = st.text_input(
                "Add an IP to the blacklist",
                placeholder="Example: 203.0.113.50",
            )
            submitted = st.form_submit_button("Add to blacklist", disabled=demo)
            if submitted:
                if not new_ip:
                    st.error("Enter an IP address before submitting.")
                elif not is_valid_ip(new_ip):
                    st.error("The IP address format is invalid.")
                elif ip_manager.add_blacklist(new_ip):
                    record("blacklist_added", {"ip": new_ip})
                    st.success(f"Added {new_ip} to the blacklist.")
                    st.rerun()
                else:
                    st.warning(f"{new_ip} is already blacklisted.")

        if blacklist:
            st.markdown(f"Blacklisted IPs ({len(blacklist)} total):")
            for ip_value in blacklist:
                row_col1, row_col2 = st.columns([3, 1])
                with row_col1:
                    threat_count = threat_counts.get(ip_value, 0)
                    st.text(f"{ip_value} (generated {threat_count} threats)")
                with row_col2:
                    if st.button("Remove ", key=f"remove_blacklist_{ip_value}", disabled=demo):
                        ip_manager.remove_blacklist(ip_value)
                        record("blacklist_removed", {"ip": ip_value})
                        st.success(f"Removed {ip_value} from the blacklist.")
                        st.rerun()
        else:
            st.info("No IP addresses are blacklisted.")

    st.markdown("---")
    st.subheader("Bulk operations")
    bulk_col1, bulk_col2 = st.columns(2)

    with bulk_col1:
        st.markdown("#### Import from text")
        destination = st.selectbox("Import to", ["Whitelist", "Blacklist"])
        ip_text = st.text_area(
            "Enter IP addresses (one per line)",
            placeholder="192.168.1.100\n192.168.1.101\n192.168.1.102",
            height=150,
        )
        if st.button("Import addresses", disabled=demo):
            if not ip_text:
                st.error("Enter at least one IP address.")
            else:
                ip_list = [value.strip() for value in ip_text.splitlines() if value.strip()]
                valid = [ip for ip in ip_list if is_valid_ip(ip)]
                invalid = [ip for ip in ip_list if not is_valid_ip(ip)]

                added = 0
                failure = None
                try:
                    for ip in valid:
                        if destination == "Whitelist":
                            if ip_manager.add_whitelist(ip):
                                added += 1
                        else:
                            if ip_manager.add_blacklist(ip):
                                added += 1
                except IPListError as exc:
                    failure = str(exc)  # Addresses saved before this stay, so they are still recorded

                record("ip_list_imported", {"list": destination.lower(), "added": added})
                # Shown after the rerun, which clears anything written here
                notice = [("success", f"Imported {added} IP addresses into the {destination.lower()}.")]
                if invalid:
                    notice.append(("warning", f"Skipped {len(invalid)} invalid IP address(es)."))
                if failure:
                    notice.append(("error", f"The import stopped early: {failure}"))
                if destination == "Whitelist":
                    notice += _unblock_whitelisted([ip for ip in valid if ip_manager.is_whitelisted(ip)], config)
                st.session_state.ip_import_notice = notice
                st.rerun()

    with bulk_col2:
        st.markdown("#### Export lists")
        export_choice = st.selectbox("Select list", ["Whitelist", "Blacklist", "Both"])
        if st.button("Export to text"):
            if export_choice in ("Whitelist", "Both"):
                whitelist_text = "\n".join(ip_manager.get_whitelist())
                if whitelist_text:
                    st.download_button(
                        "Download whitelist",
                        whitelist_text,
                        file_name="whitelist.txt",
                        mime="text/plain",
                    )
            if export_choice in ("Blacklist", "Both"):
                blacklist_text = "\n".join(ip_manager.get_blacklist())
                if blacklist_text:
                    st.download_button(
                        "Download blacklist",
                        blacklist_text,
                        file_name="blacklist.txt",
                        mime="text/plain",
                    )

    st.markdown("---")
    st.subheader("IP analysis")

    all_threats = db.get_threats(limit=10000)
    ip_stats = {}
    for threat in all_threats:
        if not threat.source_ip:
            continue
        if threat.source_ip not in ip_stats:
            ip_stats[threat.source_ip] = {
                "count": 0,
                "severities": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "whitelisted": ip_manager.is_whitelisted(threat.source_ip),
                "blacklisted": ip_manager.is_blacklisted(threat.source_ip),
            }
        ip_stats[threat.source_ip]["count"] += 1
        if threat.severity in ip_stats[threat.source_ip]["severities"]:
            ip_stats[threat.source_ip]["severities"][threat.severity] += 1

    if ip_stats:
        top_ips = sorted(ip_stats.items(), key=lambda item: item[1]["count"], reverse=True)[
            :50
        ]
        table_rows = []
        for ip_value, stats in top_ips:
            if stats["whitelisted"]:
                status = "Whitelisted"
            elif stats["blacklisted"]:
                status = "Blacklisted"
            else:
                status = "Unmanaged"
            table_rows.append(
                {
                    "IP Address": ip_value,
                    "Status": status,
                    "Total threats": stats["count"],
                    "Critical": stats["severities"]["CRITICAL"],
                    "High": stats["severities"]["HIGH"],
                    "Medium": stats["severities"]["MEDIUM"],
                    "Low": stats["severities"]["LOW"],
                }
            )

        df = pd.DataFrame(table_rows)
        st.dataframe(df, use_container_width=True, height=400)

        st.markdown("#### Quick actions")
        st.caption("Select an IP from the table to modify lists.")
        quick_col1, quick_col2 = st.columns(2)

        with quick_col1:
            selected_ip = st.selectbox(
                "Choose an IP",
                [row["IP Address"] for row in table_rows],
            )

        with quick_col2:
            col_whitelist, col_blacklist = st.columns(2)
            # The list is rebuilt on every click and new threats can reorder it, which resets the
            # selection, so each button remembers the IP that was selected when it was drawn
            if not is_valid_ip(selected_ip):
                st.caption("This source is not a valid IP address and can't be listed.")
                selected_ip = None
            with col_whitelist:
                if selected_ip and st.button("Add to whitelist", use_container_width=True, disabled=demo,
                                             on_click=_remember_choice, args=(selected_ip,)):
                    selected_ip = st.session_state.ip_choice
                    if ip_manager.add_whitelist(selected_ip):
                        record("whitelist_added", {"ip": selected_ip})
                        st.session_state.ip_import_notice = [
                            ("success", f"Added {selected_ip} to the whitelist."),
                            *_unblock_whitelisted([selected_ip], config),
                        ]
                        st.rerun()
                    else:
                        st.warning("Already on the whitelist.")
            with col_blacklist:
                if selected_ip and st.button("Add to blacklist", use_container_width=True, disabled=demo,
                                             on_click=_remember_choice, args=(selected_ip,)):
                    selected_ip = st.session_state.ip_choice
                    if ip_manager.add_blacklist(selected_ip):
                        record("blacklist_added", {"ip": selected_ip})
                        st.success(f"Added {selected_ip} to the blacklist.")
                        st.rerun()
                    else:
                        st.warning("Already on the blacklist.")
    else:
        st.info("No IP statistics are available yet.")

    st.markdown("---")
    st.info(
        "Security note: whitelist only IPs you trust completely. Blacklisting marks an IP "
        "as suspicious but does not block traffic on its own. Always back up your lists "
        "before large changes."
    )

    db.close()

