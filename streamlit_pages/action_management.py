"""Action management page for approving or rejecting security actions."""

import logging
from datetime import datetime
from typing import Optional

import pandas as pd
import streamlit as st

from autodefender.action_engine import MANUAL_ACTIONS
from autodefender.database import Database
from autodefender.notifications.webhook import send_webhook
from streamlit_pages.session_config import (
    DEMO_LOCKED,
    config_from_session,
    public_demo,
    record,
    session_ip_manager,
    webhook_url_from_session,
)
from autodefender.mitre import techniques_for
from autodefender.suricata_manager import (
    SuricataManager,
    build_drop_rule,
    normalize_block_ip,
    parse_drop_rule,
    rule_matches_source,
)
from autodefender.utils.display import md_escape

logger = logging.getLogger(__name__)

MAX_ACTIONS_SHOWN = 500

RELOAD_FAILED = (
    "The rule is in the file, but Suricata did not confirm the reload, so it is not blocking yet. "
    "Use the reload button, or approve it again from the RELOAD_NEEDED status filter."
)
ALREADY_HANDLED = "This action was already handled (maybe in another tab). Refreshing."


def _notify_after_rerun(kind: str, message: str) -> None:
    """Rerun the page and show the message there (a rerun clears anything already written)."""
    st.session_state.action_notice = (kind, message)
    st.rerun()


def _remember_shown(shown) -> None:
    """Button callback: keep what was on screen when the button was drawn.

    A click runs the page again with fresh data before the button's code runs, so
    without this it could act on something the person never saw.
    """
    st.session_state.shown_when_clicked = shown


def _note_rule_change(manager) -> None:
    """Keep the reload warning up until Suricata has confirmed a reload."""
    if manager.needs_restart():
        st.session_state.rules_changed = True
    elif manager.config.SURICATA_AUTO_RELOAD and not manager.config.SURICATA_DRY_RUN:
        st.session_state.rules_changed = False


def _mark_reloaded(manager, db) -> None:
    """Actions whose rule was waiting for a reload are EXECUTED once Suricata has confirmed one."""
    if manager.reload_pending():
        return
    blocked = {b["ip"] for b in manager.list_blocks()}
    for action in db.get_actions(statuses=["RELOAD_NEEDED"], limit=MAX_ACTIONS_SHOWN):
        threat = db.get_threat(action.threat_id)
        if threat and normalize_block_ip(threat.source_ip) in blocked:
            db.transition_action(action.id, "RELOAD_NEEDED", "EXECUTED", datetime.now())


def _can_approve(action, config) -> bool:
    """Pending actions, plus rules that are not in force yet: dry-run ones and those waiting for a reload."""
    if action.status in ("DRY_RUN", "RELOAD_NEEDED"):
        return action.action_type == "SURICATA_DROP_RULE" and not config.SURICATA_DRY_RUN
    return action.status == "RECOMMENDED"


def _rule_for_action(action, threat):
    """Return the drop rule to apply for an action, or None if there is no safe rule.

    AI/fallback actions already hold a full rule. Playbook steps hold a plain
    description, so build the rule from the threat's source IP instead.
    A stored rule for any other address is refused.
    """
    if parse_drop_rule(action.description):
        return action.description if threat and rule_matches_source(action.description, threat.source_ip) else None
    if threat and normalize_block_ip(threat.source_ip):
        return build_drop_rule(threat.source_ip, f"AutoDefender: {threat.description}")
    return None


def _apply_drop_rule(manager, action, threat, db) -> Optional[bool]:
    """Write the action's drop rule and record the result.

    Returns True/False for success/failure, or None if the action was no
    longer pending (already handled elsewhere).
    """
    if not db.transition_action(action.id, action.status, "PROCESSING"):
        return None
    rule = _rule_for_action(action, threat)
    try:
        applied = bool(rule) and manager.add_custom_rule(rule)
    except Exception:
        logger.exception("Error applying drop rule for action %s", action.id)
        applied = False
    if applied:
        status = manager.applied_status()
        db.update_action_status(action.id, status, datetime.now() if status == "EXECUTED" else None)
    else:
        db.update_action_status(action.id, "FAILED")
    return applied


def _execute_additional_action(action, threat, db):
    """Execute non-Suricata actions such as logging or webhook."""
    now = datetime.now()
    success = False
    message = ""
    if not db.transition_action(action.id, "RECOMMENDED", "PROCESSING"):
        return None, ALREADY_HANDLED

    if action.action_type == "WEBHOOK_NOTIFY":
        payload = {
            "text": action.description,
            "threat": {
                "id": threat.id,
                "severity": threat.severity,
                "source_ip": threat.source_ip,
                "event_type": threat.event_type,
                "description": threat.description,
            },
        }
        
        # Add geographic context if available
        if threat.metadata and "geo_context" in threat.metadata:
            geo = threat.metadata["geo_context"]
            payload["threat"]["location"] = geo.get("location", "Unknown")
            payload["threat"]["isp"] = geo.get("isp", "Unknown")
        webhook_url = webhook_url_from_session()
        if not webhook_url:
            # Put it back so it can be sent once a URL is configured
            db.update_action_status(action.id, "RECOMMENDED")
            return False, "No webhook URL is configured. Add one on the Setup page."
        success = send_webhook(payload, webhook_url)
        message = "Webhook notification sent." if success else "Webhook notification failed. Check the server log."
    elif action.action_type == "LOG":
        success = True
        message = "Log action recorded."
    elif action.action_type == "ALERT":
        success = True
        message = "Marked as done. AutoDefender did not send a notification for this step."
    elif action.action_type in MANUAL_ACTIONS:
        # AutoDefender can't do these itself; record that the operator did
        success = True
        message = "Marked as done. Remember to apply this change in your firewall."
    else:
        success = True
        message = "Action marked as completed."

    db.update_action_status(
        action.id,
        "EXECUTED" if success else "FAILED",
        now if success else None,
    )
    return success, message


def show_active_blocks(config, db) -> Optional[str]:
    """List the drop rules AutoDefender wrote, with unblock and reload controls.

    Returns why nothing can be approved right now, or None.
    """
    try:
        manager = SuricataManager(config, ip_manager=session_ip_manager())
        expired = manager.expire_blocks()
        blocks = manager.list_blocks()
        problem = manager.blocking_problem()
    except Exception:
        logger.exception("Could not read the Suricata rules directory")
        st.error("Could not read the Suricata rules directory. Check the server log for details.")
        return None
    if problem:
        st.error(f"Approvals are paused. {problem}")
    damaged = [b["ip"] for b in blocks if b["damaged"]]
    if damaged:
        st.warning(
            f"The expiry record is damaged for: {', '.join(damaged)}. These blocks won't expire on their own. "
            "Unblock them below, or repair autodefender_blocks.json."
        )
    trusted = sorted({b["ip"] for b in blocks if manager.ip_manager.is_whitelisted(b["ip"])})
    if trusted:
        st.warning(f"Whitelisted but still blocked: {', '.join(trusted)}. Unblock them below.")
    if expired:
        _note_rule_change(manager)
        record("blocks_expired", {"count": expired, "reload_failed": manager.reload_failed()})

    duration = "permanent" if not config.BLOCK_DURATION_HOURS else f"{config.BLOCK_DURATION_HOURS:g} hours"
    with st.expander(f"Active blocks ({len(blocks)}), new blocks last: {duration}", expanded=False):
        if not blocks:
            st.caption("No drop rules are active.")
        else:
            st.dataframe(pd.DataFrame([
                {
                    "IP": b["ip"],
                    "SID": b["sid"],
                    "Reason": b["msg"],
                    "Blocked at (UTC)": (b["created"] or "unknown")[:19],
                    "Expires (UTC)": "unknown" if b["damaged"] else (b["expires"] or "never")[:19],
                }
                for b in blocks
            ]), use_container_width=True)
            unblock_col, button_col = st.columns([3, 1])
            with unblock_col:
                ip_to_unblock = st.selectbox("Unblock an IP", [b["ip"] for b in blocks], key="unblock_ip")
            with button_col:
                st.write("")
                if st.button("Unblock", key="unblock_button", on_click=_remember_shown, args=(ip_to_unblock,)):
                    ip_to_unblock = st.session_state.shown_when_clicked
                    if not manager.find_block(ip_to_unblock):
                        st.info(f"{ip_to_unblock} is no longer blocked.")
                    elif manager.unblock_ip(ip_to_unblock):
                        record("ip_unblocked", {"ip": ip_to_unblock, "reload_failed": manager.reload_failed()})
                        _note_rule_change(manager)
                        if manager.reload_failed():
                            _notify_after_rerun(
                                "warning",
                                f"Removed the drop rule for {ip_to_unblock} from the file, but Suricata did not "
                                "confirm the reload, so it may still block this IP.",
                            )
                        _notify_after_rerun("success", f"Removed the drop rule for {ip_to_unblock}.")
                    else:
                        st.error("Could not remove the rule (dry-run mode leaves rules unchanged).")

        if manager.needs_restart() or st.session_state.get("rules_changed"):
            st.warning("Rules changed. Suricata needs to reload them before they take effect.")
        if public_demo():
            st.caption(f"Reloading Suricata: {DEMO_LOCKED}")
        elif SuricataManager.suricatasc_available():
            if st.button("Reload Suricata rules now", key="reload_rules"):
                ok, message = manager.reload_rules()
                record("rules_reloaded" if ok else "rules_reload_failed", {"message": message})
                if ok:
                    st.session_state.rules_changed = False
                (st.success if ok else st.error)(message)
        else:
            st.caption("Install suricatasc (part of Suricata) to reload rules from here; "
                       "otherwise restart Suricata after rule changes.")
    _mark_reloaded(manager, db)
    return problem


def show() -> None:
    """Display the action management page."""
    st.markdown('<div class="main-header">Action Management</div>', unsafe_allow_html=True)

    kind, message = st.session_state.pop("action_notice", (None, ""))
    if kind:
        (st.warning if kind == "warning" else st.success)(message)

    try:
        config = config_from_session()
    except ValueError as exc:
        st.error(f"Invalid path in current settings: {exc}")
        return
    db = Database(config.db_path)

    suricata_enabled = config.SURICATA_ENABLED
    if not suricata_enabled:
        st.warning(
            "Suricata integration is disabled. Enable it in Settings or the Setup page to approve rules."
        )
    elif config.SURICATA_DRY_RUN:
        st.info("Dry-run mode is on: approved rules are logged but not written to the rules file.")
    st.caption(
        "BLOCK_IP, RATE_LIMIT, and TERMINATE are manual steps: AutoDefender records them, "
        "you apply them in your firewall. ALERT is a reminder to tell your team; no message is sent."
    )
    problem = show_active_blocks(config, db) if suricata_enabled else None

    st.subheader("Filter actions")
    status_filter = st.multiselect(
        "Status values",
        ["RECOMMENDED", "PROCESSING", "EXECUTED", "RELOAD_NEEDED", "DRY_RUN", "REJECTED", "FAILED"],
        default=["RECOMMENDED"],
    )

    actions = db.get_actions(statuses=status_filter, limit=MAX_ACTIONS_SHOWN)
    if len(actions) == MAX_ACTIONS_SHOWN:
        st.caption(f"Showing the newest {MAX_ACTIONS_SHOWN} matching actions.")

    st.subheader("Summary")
    summary_counts = db.count_actions_by_status()

    metric_cols = st.columns(4)
    metric_cols[0].metric("Recommended", summary_counts.get("RECOMMENDED", 0))
    metric_cols[1].metric("Executed", summary_counts.get("EXECUTED", 0))
    metric_cols[2].metric("Rejected", summary_counts.get("REJECTED", 0))
    metric_cols[3].metric("Failed", summary_counts.get("FAILED", 0))

    st.markdown("---")

    if actions:
        st.subheader(f"Pending and recent actions ({len(actions)} records)")
        grouped = {}
        for action in actions:
            if action.threat_id:
                grouped.setdefault(action.threat_id, []).append(action)

        for threat_id, threat_actions in grouped.items():
            threat = db.get_threat(threat_id)
            if not threat:
                continue

            header_text = f"Threat {threat_id}: {md_escape(threat.description[:120])}"
            with st.expander(header_text, expanded=threat_actions[0].status == "RECOMMENDED"):
                detail_col1, detail_col2 = st.columns(2)
                with detail_col1:
                    st.markdown(f"**Severity:** {md_escape(threat.severity)}")
                    st.markdown(f"**Source IP:** {md_escape(threat.source_ip or 'N/A')}")
                    st.markdown(f"**Event type:** {md_escape(threat.event_type)}")
                with detail_col2:
                    st.markdown(f"**Timestamp:** {md_escape(threat.timestamp)}")
                    st.markdown(f"**Destination:** {md_escape(threat.dest_ip or 'N/A')}")
                    if threat.dest_port:
                        st.markdown(f"**Port:** {md_escape(threat.dest_port)}")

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

                st.markdown("### Actions for this threat")
                for index, action in enumerate(threat_actions):
                    action_cols = st.columns([3, 1, 1])
                    with action_cols[0]:
                        st.markdown(f"**{md_escape(action.action_type)}** (status: {md_escape(action.status)})")
                        st.text(action.description)
                        if action.executed_at:
                            st.caption(f"Executed at {action.executed_at}")

                    if _can_approve(action, config):
                        with action_cols[1]:
                            if action.action_type == "SURICATA_DROP_RULE":
                                if suricata_enabled and st.button(
                                    "Approve",
                                    key=f"approve_{action.id}_{index}",
                                    disabled=bool(problem),
                                ):
                                    manager = SuricataManager(config, ip_manager=session_ip_manager())
                                    applied = _apply_drop_rule(manager, action, threat, db)
                                    if applied is None:
                                        st.info(ALREADY_HANDLED)
                                        st.rerun()
                                    record("action_approved" if applied else "action_failed", {
                                        "action_id": action.id, "type": action.action_type,
                                        "source_ip": threat.source_ip, "dry_run": config.SURICATA_DRY_RUN,
                                        "reload_failed": manager.reload_failed(),
                                    })
                                    if applied:
                                        _note_rule_change(manager)
                                        if manager.applied_status() == "RELOAD_NEEDED":
                                            _notify_after_rerun("warning", RELOAD_FAILED)
                                        _notify_after_rerun(
                                            "success",
                                            "Dry run: the rule was accepted but not written. To apply it, turn dry-run "
                                            "mode off and approve it again from the DRY_RUN status filter."
                                            if config.SURICATA_DRY_RUN else "Action approved and executed.",
                                        )
                                    else:
                                        st.error(
                                            "Failed to apply the Suricata rule. Only single-IP drop rules "
                                            "for the threat's own, non-whitelisted source IP are accepted."
                                        )
                            else:
                                if st.button(
                                    "Mark done" if action.action_type in MANUAL_ACTIONS else "Execute",
                                    key=f"execute_{action.id}_{index}",
                                ):
                                    success, message = _execute_additional_action(action, threat, db)
                                    if success is None:
                                        st.info(message)
                                        st.rerun()
                                    record("action_executed" if success else "action_failed", {
                                        "action_id": action.id, "type": action.action_type,
                                    })
                                    if success:
                                        _notify_after_rerun("success", message)
                                    else:
                                        st.error(message or "Action execution failed.")
                    else:
                        action_cols[1].write(" ")

                    if action.status == "RECOMMENDED":
                        with action_cols[2]:
                            if st.button(
                                "Reject",
                                key=f"reject_{action.id}_{index}",
                            ):
                                if db.transition_action(action.id, "RECOMMENDED", "REJECTED"):
                                    record("action_rejected", {"action_id": action.id, "type": action.action_type})
                                    st.info("Action rejected.")
                                else:
                                    st.info(ALREADY_HANDLED)
                                st.rerun()
                    elif action_cols[2]:
                        action_cols[2].write(" ")

                    if index < len(threat_actions) - 1:
                        st.markdown("---")

        recommended_actions = [a for a in actions if a.status == "RECOMMENDED"]
        if recommended_actions:
            st.markdown("---")
            st.subheader("Batch operations")
            batch_col1, batch_col2 = st.columns(2)

            with batch_col1:
                if st.button(
                    "Approve all Suricata rules",
                    disabled=not suricata_enabled or bool(problem),
                    on_click=_remember_shown,
                    args=(recommended_actions,),
                ):
                    suricata_candidates = [
                        a
                        for a in st.session_state.shown_when_clicked
                        if a.action_type == "SURICATA_DROP_RULE"
                    ]
                    if suricata_candidates:
                        manager = SuricataManager(config, ip_manager=session_ip_manager())
                        approved = 0
                        for action in suricata_candidates:
                            if _apply_drop_rule(manager, action, db.get_threat(action.threat_id), db):
                                approved += 1
                        _note_rule_change(manager)
                        record("actions_batch_approved", {
                            "approved": approved, "requested": len(suricata_candidates),
                            "dry_run": config.SURICATA_DRY_RUN, "reload_failed": manager.reload_failed(),
                        })
                        waiting = approved and manager.applied_status() == "RELOAD_NEEDED"
                        _notify_after_rerun(
                            "success" if approved == len(suricata_candidates) and not waiting else "warning",
                            f"Approved {approved} of {len(suricata_candidates)} Suricata actions."
                            + (" Dry run: no rules were written." if config.SURICATA_DRY_RUN else "")
                            + (f" {RELOAD_FAILED}" if waiting else ""),
                        )
                    else:
                        st.info("No Suricata rules are awaiting approval.")

            with batch_col2:
                if st.button("Reject all recommended actions", on_click=_remember_shown, args=(recommended_actions,)):
                    rejected = sum(
                        db.transition_action(action.id, "RECOMMENDED", "REJECTED")
                        for action in st.session_state.shown_when_clicked
                    )
                    record("actions_batch_rejected", {"count": rejected})
                    st.info(f"Rejected {rejected} actions.")
                    st.rerun()
    else:
        st.info("No actions match the selected filters.")

    st.markdown("---")
    st.subheader("Action history (latest 100)")

    history = db.get_actions(limit=100)
    if history:
        history_rows = []
        for action in history:
            timestamp_str = ""
            if action.timestamp:
                try:
                    if isinstance(action.timestamp, str):
                        dt_value = datetime.fromisoformat(action.timestamp.replace("Z", "+00:00"))
                    else:
                        dt_value = action.timestamp
                    timestamp_str = dt_value.strftime("%Y-%m-%d %H:%M:%S")
                except ValueError:
                    timestamp_str = str(action.timestamp)

            history_rows.append(
                {
                    "ID": action.id,
                    "Threat ID": action.threat_id or "N/A",
                    "Type": action.action_type,
                    "Status": action.status,
                    "Timestamp": timestamp_str,
                    "Executed": action.executed_at or "N/A",
                    "Description": (action.description[:60] + "...")
                    if len(action.description) > 60
                    else action.description,
                }
            )

        history_df = pd.DataFrame(history_rows)
        st.dataframe(history_df, use_container_width=True, height=400)
    else:
        st.info("No action history is available.")

    db.close()

