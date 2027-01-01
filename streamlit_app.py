#!/usr/bin/env python3
"""AutoDefender Streamlit Web UI."""

import functools
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone

import streamlit as st

from autodefender import audit
from autodefender.login_lockout import (
    LOCKOUT_SECONDS,
    failures_for_client,
    global_backoff,
    lockout_remaining,
)
from streamlit_pages import (
    action_management, audit_log, dashboard, documentation, incidents, ip_management, playbook_editor, settings,
    setup, threat_analysis,
)
from streamlit_pages.session_config import PASSWORD_ENV, SecretsError, configured_password, public_demo

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


st.set_page_config(
    page_title="AutoDefender Web Console",
    page_icon="AutoDef",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        "About": "AutoDefender web console for Suricata monitoring and analysis."
    },
)

st.markdown(
    """
<style>
    .main-header {
        font-size: 2rem;
        font-weight: 600;
        color: #0b3d6d;
        margin-bottom: 1rem;
    }
    .subhead {
        font-size: 1.2rem;
        font-weight: 500;
        color: #244b66;
        margin-top: 1rem;
    }
    .metric-card {
        background-color: #eef2f6;
        padding: 0.75rem;
        border-radius: 0.4rem;
        margin: 0.4rem 0;
    }
</style>
""",
    unsafe_allow_html=True,
)


MIN_PASSWORD_LENGTH = 12
# Set when the console runs behind a reverse proxy that sets X-Forwarded-For
TRUST_PROXY_ENV = "AUTODEFENDER_TRUST_PROXY"
PBKDF2_ITERATIONS = 200_000
# Sign the session out after this long without any interaction
IDLE_TIMEOUT_SECONDS = 30 * 60
# Example passwords from the docs; using one unchanged would be a known default credential
PLACEHOLDER_PASSWORDS = {
    "replace-with-a-long-random-password",
    "choose-a-long-password",
    "pick-any-long-password",
}

# Page name -> its module in streamlit_pages (imported above, so only these pages can ever load)
PAGES = {
    "Setup": setup,
    "Dashboard": dashboard,
    "Incidents": incidents,
    "Threat Analysis": threat_analysis,
    "Action Management": action_management,
    "IP Management": ip_management,
    "Playbook Editor": playbook_editor,
    "Settings": settings,
    "Audit Log": audit_log,
    "Documentation": documentation,
}
RESTRICTED_BEFORE_SETUP = {
    "Dashboard", "Incidents", "Threat Analysis", "Action Management", "Playbook Editor", "IP Management",
}


@st.cache_resource
def _login_guard() -> dict:
    """In-memory sign-in state shared by every browser session in this server process.

    Failures are keyed per client so one source cannot lock out another.
    A higher global list only adds backoff, never a hard lock. The audit log
    persists per-client failures across restarts.
    """
    return {"lock": threading.Lock(), "failures": {}, "global_failures": []}


def _forwarded_client() -> str | None:
    """Original client address from X-Forwarded-For, only when the deployment trusts its proxy.

    Behind a reverse proxy every visitor shares the proxy's address, so one bad actor
    could lock everyone out. The header is easy to fake without a proxy, so it is
    off unless AUTODEFENDER_TRUST_PROXY is set.
    """
    if os.getenv(TRUST_PROXY_ENV, "").strip().lower() not in {"1", "true", "yes"}:
        return None
    try:
        forwarded = st.context.headers.get("X-Forwarded-For", "")
    except Exception:
        return None
    # The proxy appends the address it saw, so the last entry is the one it vouches for
    last = forwarded.split(",")[-1].strip() if forwarded else ""
    return last or None


def _client_key() -> str:
    """Identify the caller for lockout (trusted proxy header, Streamlit peer address, else 'unknown')."""
    forwarded = _forwarded_client()
    if forwarded:
        return forwarded
    try:
        ip = getattr(st.context, "ip_address", None)
    except Exception:
        ip = None
    # AppTest and other mocks are truthy but not a real address; ignore them
    if isinstance(ip, str) and ip.strip():
        return ip.strip()
    return "unknown"


@st.cache_resource
def _fingerprint_key() -> bytes:
    """Random per-process key for password fingerprints (never written anywhere)."""
    return secrets.token_bytes(32)


def _password_digest(password: str) -> bytes:
    """Salted PBKDF2 digest of a password, keyed to this server process."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), _fingerprint_key(), PBKDF2_ITERATIONS)


@functools.lru_cache(maxsize=4)
def _configured_password_digest(password: str) -> bytes:
    """Digest of the configured password; cached since every rerun needs it."""
    return _password_digest(password)


def _password_fingerprint(password: str) -> str:
    """Fingerprint of the configured password, used to end sessions when it changes."""
    return _configured_password_digest(password).hex()


def _persisted_failures(now: float, client_key: str) -> list:
    """Failed sign-in times from the audit log for this client since its last success."""
    since = datetime.fromtimestamp(now - LOCKOUT_SECONDS, tz=timezone.utc)
    try:
        return failures_for_client(audit.recent({"sign_in", "sign_in_failed"}, since), client_key)
    except Exception:
        logger.exception("Could not read sign-in history from the audit log")
        return []


def ensure_session_defaults() -> None:
    """Set up default session state values."""
    defaults = {
        "log_path": "",
        "setup_complete": False,
        "authenticated": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def require_password() -> bool:
    """Sign in when AUTODEFENDER_UI_PASSWORD is set. With none set, the console is open.

    The public Streamlit demo leaves it unset. Set it for a local or shared deployment
    that should not be open to everyone who can reach the page.
    """
    try:
        password_required = configured_password()
    except SecretsError:
        logger.exception("Streamlit secrets could not be read")
        st.title("AutoDefender Web Console")
        st.error(
            "The Streamlit secrets file can't be read, so the console stays closed in case it holds the password. "
            "Fix or remove the file and restart the console. The server log has the details."
        )
        st.stop()
    if not password_required:
        st.session_state.authenticated = True
        return True

    if len(password_required) < MIN_PASSWORD_LENGTH:
        st.title("AutoDefender Web Console")
        st.error(
            f"{PASSWORD_ENV} must be at least {MIN_PASSWORD_LENGTH} characters. "
            "Choose a longer password and restart the console."
        )
        st.stop()

    if password_required.strip().lower() in PLACEHOLDER_PASSWORDS:
        st.title("AutoDefender Web Console")
        st.error(
            f"{PASSWORD_ENV} is still set to the example value from the docs. "
            "Choose your own password and restart the console."
        )
        st.stop()

    fingerprint = _password_fingerprint(password_required)
    if st.session_state.authenticated and st.session_state.get("password_fingerprint") != fingerprint:
        # The password changed since this session signed in
        audit.record("console", "signed_out_password_changed")
        st.session_state.clear()
        st.session_state.authenticated = False
        st.info("The console password changed. Sign in again.")

    if st.session_state.authenticated:
        now = time.time()
        last_seen = st.session_state.get("last_activity", now)
        # A running dashboard refreshes itself, so it counts as activity
        if now - last_seen > IDLE_TIMEOUT_SECONDS:
            audit.record("console", "session_timeout")
            st.session_state.clear()
            st.session_state.authenticated = False
            st.info("You were signed out after 30 minutes of inactivity.")
        else:
            st.session_state.last_activity = now
            return True

    st.title("AutoDefender Web Console")
    st.warning("This console is protected. Enter the access password to continue.")
    with st.form("sign_in"):
        password_input = st.text_input(
            "Access password",
            type="password",
            placeholder="Enter the password provided by the administrator",
        )
        submitted = st.form_submit_button("Sign in")

    if submitted:
        guard = _login_guard()
        client = _client_key()
        # Hash before taking the lock so slow PBKDF2 work doesn't serialize every sign-in
        supplied = _password_digest(password_input)
        # Check the lockout and the password in one locked step, so parallel
        # attempts can't slip past the attempt limit
        with guard["lock"]:
            now = time.time()
            client_failures = list(guard["failures"].get(client, []))
            remaining = max(
                lockout_remaining(client_failures, now),
                lockout_remaining(_persisted_failures(now, client), now),
            )
            backoff = global_backoff(guard["global_failures"], now)
            if remaining > 0:
                audit.record(
                    "console", "sign_in_blocked",
                    {"client": client, "seconds_left": int(remaining) + 1},
                )
            else:
                # Compare fixed-length digests in constant time
                expected = _configured_password_digest(password_required)
                if hmac.compare_digest(supplied, expected):
                    guard["failures"].pop(client, None)
                    st.session_state.authenticated = True
                    st.session_state.password_fingerprint = fingerprint
                    st.session_state.last_activity = time.time()
                    logger.info("Console sign-in succeeded")
                    audit.record("console", "sign_in", {"client": client})
                    st.rerun()

                client_failures.append(now)
                client_failures = [t for t in client_failures if now - t < LOCKOUT_SECONDS]
                guard["failures"][client] = client_failures
                guard["global_failures"].append(now)
                guard["global_failures"] = [
                    t for t in guard["global_failures"] if now - t < LOCKOUT_SECONDS
                ]
                logger.warning(
                    "Console sign-in failed for %s (%s recently)", client, len(client_failures)
                )
                audit.record(
                    "console", "sign_in_failed",
                    {"client": client, "recent_failures": len(client_failures)},
                )
                if lockout_remaining(client_failures, now) > 0:
                    logger.warning(
                        "Console sign-in locked for %s for up to %s seconds",
                        client, LOCKOUT_SECONDS,
                    )
                    audit.record(
                        "console", "sign_in_locked",
                        {"client": client, "seconds": LOCKOUT_SECONDS},
                    )
        time.sleep(1 + backoff)  # Slows down guessing (outside the lock)
        if remaining > 0:
            st.error(f"Too many failed attempts. Try again in {int(remaining) + 1} seconds.")
            return False
        st.error("Password incorrect. Access denied.")

    return st.session_state.authenticated


def main() -> None:
    """Run the Streamlit application."""
    ensure_session_defaults()

    if not require_password():
        st.stop()

    st.sidebar.title("AutoDefender")
    if public_demo():
        st.sidebar.info(
            "Public demo: your own files, uploads, edits, data clearing, webhooks, and custom AI endpoints are off, "
            "and rule changes are dry runs. Set AUTODEFENDER_UI_PASSWORD to turn them on."
        )
    if configured_password() and st.sidebar.button("Sign out"):
        audit.record("console", "sign_out")
        st.session_state.clear()
        st.rerun()
    st.sidebar.markdown("---")

    pages = list(PAGES)
    force_setup_warning = False

    if st.session_state.get("navigation") not in pages:
        st.session_state.navigation = "Setup"

    if (
        not st.session_state.setup_complete
        and st.session_state.navigation in RESTRICTED_BEFORE_SETUP
    ):
        force_setup_warning = True
        st.session_state.navigation = "Setup"

    selected_page = st.sidebar.radio(
        "Navigation",
        pages,
        index=pages.index(st.session_state.navigation),
        key="navigation",
    )

    if (
        not st.session_state.setup_complete
        and selected_page in RESTRICTED_BEFORE_SETUP
    ):
        force_setup_warning = True
        selected_page = "Setup"

    if force_setup_warning:
        st.sidebar.warning("Complete the setup page before using the console.")

    PAGES[selected_page].show()

    st.sidebar.markdown("---")
    st.sidebar.caption("AutoDefender Web Console")
    st.sidebar.caption("Suricata monitoring and analysis")


if __name__ == "__main__":
    main()
