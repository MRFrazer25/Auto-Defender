"""Per-session configuration and the shared background monitor for the web console."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Optional

import streamlit as st

from autodefender import audit
from autodefender.config import Config
from autodefender.ip_manager import IPManager
from autodefender.playbooks import SHIPPED_PLAYBOOKS
from autodefender.utils.path_utils import sanitize_path

logger = logging.getLogger(__name__)

PASSWORD_ENV = "AUTODEFENDER_UI_PASSWORD"
DEMO_LOG = Path("demo/example_suricata_log.json")
DEMO_DB = Path("demo/demo_config.db")
# The demo works on a copy, which the Docker image moves to the writable /data volume.
# With no password it uses a second copy (see demo_database), so nothing added after signing in shows up there.
DEMO_WORKING_DB = Path(os.getenv("AUTODEFENDER_DEMO_DB") or "demo/generated/demo_session.db")
DEMO_LOCKED = "Turned off in the public demo. Set AUTODEFENDER_UI_PASSWORD to use it."


class SecretsError(Exception):
    """A Streamlit secrets file exists but can't be used, so a password in it would be missed."""


def configured_password() -> str:
    """Read the console password from the environment or Streamlit secrets.

    Raises SecretsError if a secrets file exists but can't be read: it may hold the password.
    """
    password = os.getenv(PASSWORD_ENV, "")
    if not password:
        try:
            password = str(st.secrets.get(PASSWORD_ENV, ""))
        except Exception as exc:
            if any(os.path.lexists(path) for path in st.config.get_option("secrets.files")):
                raise SecretsError(str(exc)) from exc
            password = ""  # No secrets.toml present
    return password


def public_demo() -> bool:
    """True when no console password is set, so anyone who opens the page can use it.

    In that mode, controls that change shared state or make the server contact
    other hosts are turned off: uploads, playbook and IP-list edits, clearing
    data, webhooks, and custom Ollama endpoints. Rule writes are forced to dry run.
    Only the demo's own log, database, rules, IP lists, and audit log are used.
    """
    return not configured_password()


def _demo_folder() -> Path:
    return DEMO_WORKING_DB.with_name(DEMO_WORKING_DB.stem + "_files")


def _demo_file(name: str) -> str:
    """Path of a file only the public demo uses, in a folder next to its database copy."""
    folder = Path(sanitize_path(str(_demo_folder())))
    folder.mkdir(parents=True, exist_ok=True)
    return str(folder / name)


def demo_database() -> Path:
    """The demo's working copy for this session."""
    return Path(_demo_file("demo.db")) if public_demo() else DEMO_WORKING_DB


def reset_demo_database() -> None:
    """Fill the demo's working copy from the committed demo database, which never changes."""
    working_db = demo_database()
    working_db.parent.mkdir(parents=True, exist_ok=True)
    source = DEMO_DB.resolve().as_uri() + "?immutable=1"  # Read-only
    # Copy through SQLite, which waits for other sessions that are using the working copy
    with closing(sqlite3.connect(source, uri=True)) as original, closing(sqlite3.connect(working_db)) as copy:
        original.backup(copy)


def session_ip_manager() -> IPManager:
    """The IP lists this session uses."""
    return IPManager(_demo_file("ip_lists.json") if public_demo() else None)


def session_audit_path() -> Optional[str]:
    """The audit log this session uses (None = the operator's)."""
    return _demo_file("audit.db") if public_demo() else None


def config_from_session() -> Config:
    """Build a Config from the values saved on the Setup and Settings pages.

    Settings live in this browser session only; nothing is written to
    process-wide environment variables, so one user's settings never leak
    into another user's session.
    """
    config = Config.get_default()
    state = st.session_state
    demo = public_demo()
    config.db_path = sanitize_path(str(demo_database()) if demo else state.get("db_path", config.db_path))
    if not demo and Path(config.db_path).resolve() == (_demo_folder() / "demo.db").resolve():
        # A password was set while this session was open: leave the database that visitors see
        config.db_path = sanitize_path(str(DEMO_WORKING_DB))
    config.ollama_endpoint = state.get("ollama_endpoint", config.ollama_endpoint)
    config.ollama_model = state.get("ollama_model", config.ollama_model) or None
    config.SURICATA_ENABLED = state.get("suricata_enabled", config.SURICATA_ENABLED)
    config.SURICATA_RULES_DIR = (
        _demo_file("rules") if demo else sanitize_path(state.get("suricata_rules_dir", config.SURICATA_RULES_DIR))
    )
    config.SURICATA_DRY_RUN = state.get("suricata_dry_run", config.SURICATA_DRY_RUN)
    config.AUTO_APPROVE_SURICATA = state.get("auto_approve_suricata", config.AUTO_APPROVE_SURICATA)
    config.BLOCK_DURATION_HOURS = state.get("block_duration_hours", config.BLOCK_DURATION_HOURS)
    config.SURICATA_AUTO_RELOAD = state.get("suricata_auto_reload", config.SURICATA_AUTO_RELOAD)
    config.PORT_SCAN_THRESHOLD = state.get("port_scan_threshold", config.PORT_SCAN_THRESHOLD)
    config.PORT_SCAN_WINDOW_SECONDS = state.get("port_scan_window_seconds", config.PORT_SCAN_WINDOW_SECONDS)
    config.ALERT_COOLDOWN_SECONDS = state.get("alert_cooldown_seconds", config.ALERT_COOLDOWN_SECONDS)
    if demo:
        if DEMO_DB.exists() and not demo_database().exists():
            reset_demo_database()
        # Visitors can't aim the server at other hosts or change real rule files
        config.ollama_endpoint = Config.OLLAMA_ENDPOINT
        config.SURICATA_DRY_RUN = True
        config.AUTO_APPROVE_SURICATA = False
        config.SURICATA_AUTO_RELOAD = False
        config.PLAYBOOKS_FILE = str(SHIPPED_PLAYBOOKS)
    return config


def record(action: str, details: Optional[dict] = None) -> None:
    """Write an audit log entry for an action taken in the web console."""
    audit.record("console", action, details, path=session_audit_path())


def webhook_url_from_session() -> str:
    """Return the webhook URL saved on the Setup page (or the WEBHOOK_URL default)."""
    if public_demo():
        return ""
    return st.session_state.get("webhook_url", Config.WEBHOOK_URL) or ""


@st.cache_resource
def _monitor_registry() -> dict:
    """Monitors running in this server process, shared by all browser sessions."""
    return {"lock": threading.Lock(), "monitors": [], "db_path": None}


def start_monitoring(log_paths: list[str], config: Config, read_from_start: bool = False) -> None:
    """Start one background monitor per log file, replacing any running ones."""
    # Imported here so pages that never monitor don't load watchdog/Ollama
    from autodefender.monitor import RealTimeMonitor

    registry = _monitor_registry()
    with registry["lock"]:
        _stop_locked(registry)
        ip_manager = session_ip_manager()
        started = []
        try:
            for path in log_paths:
                monitor = RealTimeMonitor(
                    path,
                    config,
                    ip_manager=ip_manager,
                    read_from_start=read_from_start,
                    queue_suricata_approvals=False,  # The web UI approves from the database
                )
                monitor.start()
                started.append(monitor)
        except Exception:
            for monitor in started:
                monitor.stop()
            raise
        registry["monitors"] = started
        registry["db_path"] = config.db_path
        logger.info("Web console started monitoring %s log source(s)", len(started))


def _stop_locked(registry: dict) -> None:
    for monitor in registry["monitors"]:
        try:
            monitor.stop()
        except Exception:
            logger.exception("Error stopping monitor")
    registry["monitors"] = []
    registry["db_path"] = None


def stop_monitoring() -> None:
    """Stop all background monitors."""
    registry = _monitor_registry()
    with registry["lock"]:
        _stop_locked(registry)


def monitoring_status() -> Optional[dict]:
    """Return combined stats for the running monitors, or None if none are running."""
    registry = _monitor_registry()
    with registry["lock"]:
        monitors = [m for m in registry["monitors"] if m.is_running()]
        if not monitors:
            return None
        return {
            "sources": [str(m.log_path) for m in monitors],
            "db_path": registry["db_path"],
            "events_processed": sum(m.events_processed for m in monitors),
            "threats_detected": sum(m.threats_detected for m in monitors),
        }
