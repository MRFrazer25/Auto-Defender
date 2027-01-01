"""Web console: sign-in, every page, monitoring, and approvals (Streamlit AppTest)."""

import hashlib
import json
import os
import re
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from autodefender import audit
from autodefender.database import Database
from autodefender.models import Action, Threat
from autodefender.suricata_manager import build_drop_rule

APP_TIMEOUT = 60
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def app_env(in_repo, tmp_path, monkeypatch):
    """Run from the repo with a scratch copy of the demo database."""
    st.cache_resource.clear()  # Fresh login counters and monitor registry
    db_copy = tmp_path / "demo_copy.db"
    shutil.copyfile(in_repo / "demo" / "demo_config.db", db_copy)
    monkeypatch.setenv("AUTODEFENDER_ALLOWED_DIRS", str(tmp_path))
    monkeypatch.setenv("AUTODEFENDER_UI_PASSWORD", "test-password-for-apptest")
    return {"db": str(db_copy), "repo": in_repo}


def new_app(state=None):
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APP_TIMEOUT)
    # Override local .streamlit/secrets.toml so tests only see the fixture password
    at.secrets["AUTODEFENDER_UI_PASSWORD"] = os.getenv("AUTODEFENDER_UI_PASSWORD", "")
    for key, value in (state or {}).items():
        at.session_state[key] = value
    return at


def signed_in_app(env, page="Setup", **extra):
    """Sign in through the real login form, then open `page` with the demo settings."""
    at = new_app().run()
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    assert at.session_state["authenticated"], errors(at)
    state = {
        "setup_complete": True, "db_path": env["db"], "log_path": "demo/example_suricata_log.json",
        "suricata_enabled": True, "suricata_dry_run": True, "suricata_rules_dir": "./suricata_rules",
        "navigation": page,
    }
    state.update(extra)
    for key, value in state.items():
        at.session_state[key] = value
    return at.run()


def errors(at):
    return [e.value for e in at.error] + [str(x.value)[:300] for x in at.exception]


def nav_pages(at):
    return list(at.sidebar.radio[0].options) if at.sidebar.radio else []


def test_opens_without_a_password(app_env, monkeypatch):
    monkeypatch.delenv("AUTODEFENDER_UI_PASSWORD")
    at = new_app().run()
    assert not at.error and "Audit Log" in nav_pages(at)
    assert not any(b.label == "Sign out" for b in at.sidebar.button)


def open_console(app_env, monkeypatch):
    """Turn the password off and keep the demo's own files in the test folder. Returns the demo database path."""
    working_db = Path(app_env["db"]).with_name("demo_session.db")
    monkeypatch.setattr("streamlit_pages.session_config.DEMO_WORKING_DB", working_db)
    monkeypatch.delenv("AUTODEFENDER_UI_PASSWORD")
    return working_db.with_name("demo_session_files") / "demo.db"


def test_public_demo_turns_off_risky_controls(app_env, monkeypatch):
    open_console(app_env, monkeypatch)
    state = {"setup_complete": True, "db_path": app_env["db"], "log_path": "demo/example_suricata_log.json",
             "suricata_enabled": True, "suricata_dry_run": False, "suricata_rules_dir": "./suricata_rules",
             "ollama_endpoint": "http://10.0.0.5:11434", "webhook_url": "https://hooks.example.net/x"}
    at = new_app({**state, "navigation": "Settings"}).run()
    assert not at.exception, errors(at)
    assert any("Public demo" in i.value for i in at.sidebar.info)
    for label in ("Delete old threats",):
        assert next(b for b in at.button if b.label == label).disabled
    assert next(t for t in at.text_input if t.label == "Ollama endpoint URL").disabled
    assert next(c for c in at.checkbox if c.label.startswith("Dry-run")).disabled

    from streamlit_pages import session_config
    monkeypatch.setattr(session_config, "configured_password", lambda: "")  # Ignore any local secrets.toml
    for key, value in state.items():
        st.session_state[key] = value
    config = session_config.config_from_session()
    assert config.SURICATA_DRY_RUN and not config.AUTO_APPROVE_SURICATA
    assert config.ollama_endpoint != "http://10.0.0.5:11434"
    assert session_config.webhook_url_from_session() == ""

    at = new_app({**state, "navigation": "IP Management"}).run()
    assert not at.exception, errors(at)
    assert all(b.disabled for b in at.button if "whitelist" in b.label or "blacklist" in b.label)


def test_only_the_demo_database_can_be_downloaded_without_a_password(app_env, monkeypatch):
    def backup(at):
        assert not at.exception, errors(at)
        return field(at, "Database path").value, button(at, "Prepare backup download").disabled

    assert backup(signed_in_app(app_env, "Settings")) == (app_env["db"], False)
    state = {"setup_complete": True, "db_path": app_env["db"], "navigation": "Settings"}
    demo_db = open_console(app_env, monkeypatch)
    assert backup(new_app(state).run()) == (str(demo_db), False)  # The visitor's own choice is ignored
    monkeypatch.setattr("streamlit_pages.settings.demo_database", lambda: Path(app_env["db"]))
    assert backup(new_app(state).run()) == (str(demo_db), True)  # Any other database would be locked


def test_proxy_header_is_only_used_when_trusted(app_env, monkeypatch):
    import streamlit_app

    class FakeContext:
        headers = {"X-Forwarded-For": "198.51.100.1, 203.0.113.7"}
        ip_address = "10.0.0.2"

    monkeypatch.setattr(streamlit_app.st, "context", FakeContext())
    assert streamlit_app._client_key() == "10.0.0.2"
    monkeypatch.setenv("AUTODEFENDER_TRUST_PROXY", "1")
    assert streamlit_app._client_key() == "203.0.113.7"


def test_short_shared_password_refused(app_env, monkeypatch):
    monkeypatch.setenv("AUTODEFENDER_UI_PASSWORD", "short")
    at = new_app().run()
    assert any("at least 12" in e.value for e in at.error)


def test_shared_password_sign_in_and_idle_timeout(app_env):
    at = new_app().run()
    assert len(at.text_input) == 1 and not at.sidebar.radio  # Password only, no username
    at.text_input[0].input("wrong-password")
    at.button[0].click().run()
    assert any("Password incorrect" in e.value for e in at.error)
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    assert at.session_state["authenticated"] and nav_pages(at)

    at.session_state["last_activity"] = time.time() - 31 * 60
    at.run()
    assert not at.sidebar.radio and any("inactivity" in i.value for i in at.info)
    actions = [e["action"] for e in audit.entries()]
    assert {"sign_in_failed", "sign_in", "session_timeout"} <= set(actions)


def test_lockout_after_five_failures(app_env):
    at = new_app().run()
    for _ in range(5):
        at.text_input[0].input("not-the-password")
        at.button[0].click().run()
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    assert any("Too many failed attempts" in e.value for e in at.error)
    assert not at.sidebar.radio
    assert "sign_in_locked" in {e["action"] for e in audit.entries()}


def test_lockout_survives_restart(app_env):
    at = new_app().run()
    for _ in range(5):
        at.text_input[0].input("not-the-password")
        at.button[0].click().run()
    st.cache_resource.clear()  # Same as restarting the server: in-memory counters are gone
    at = new_app().run()
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    assert any("Too many failed attempts" in e.value for e in at.error)


def test_example_password_is_refused(app_env, monkeypatch):
    monkeypatch.setenv("AUTODEFENDER_UI_PASSWORD", "replace-with-a-long-random-password")
    at = new_app().run()
    assert any("example value" in e.value for e in at.error)


def test_password_change_signs_out(app_env, monkeypatch):
    at = new_app().run()
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    assert nav_pages(at)
    monkeypatch.setenv("AUTODEFENDER_UI_PASSWORD", "a-brand-new-password-123")
    at.run()
    assert not at.sidebar.radio and any("password changed" in i.value for i in at.info)


@pytest.mark.parametrize("page", ["Setup", "Dashboard", "Incidents", "Threat Analysis", "Action Management",
                                  "IP Management", "Playbook Editor", "Settings", "Audit Log", "Documentation"])
def test_every_page_renders(app_env, page):
    at = signed_in_app(app_env, page)
    assert not at.exception and not at.error, errors(at)


def test_dashboard_runs_real_monitoring(app_env):
    at = signed_in_app(app_env, "Dashboard")
    next(c for c in at.checkbox if "existing entries" in c.label).check()
    next(c for c in at.checkbox if c.label == "Auto-refresh").uncheck()
    next(b for b in at.button if b.label == "Start monitoring").click().run()
    deadline = time.time() + 15
    status = []
    while time.time() < deadline:
        at.run()
        status = [s.value for s in at.success if "events processed" in s.value]
        if status and "91 events processed" in status[0]:
            break
        time.sleep(0.5)
    assert status and "91 events processed" in status[0], status or errors(at)
    next(b for b in at.button if b.label == "Stop monitoring").click().run()
    assert any("Monitoring is stopped" in i.value for i in at.info)
    assert {"monitoring_started", "monitoring_stopped"} <= {e["action"] for e in audit.entries()}


def test_approving_a_rule_is_audited_and_demo_db_untouched(app_env):
    demo = app_env["repo"] / "demo" / "demo_config.db"
    before = hashlib.sha256(demo.read_bytes()).hexdigest()
    at = signed_in_app(app_env, "Action Management")
    approve = [b for b in at.button if b.label == "Approve"]
    approve[0].click().run()
    assert not at.exception, errors(at)
    assert len([b for b in at.button if b.label == "Approve"]) == len(approve) - 1
    assert "action_approved" in {e["action"] for e in audit.entries()}
    assert audit.verify() == (True, None)
    assert hashlib.sha256(demo.read_bytes()).hexdigest() == before


def test_demo_does_not_pick_an_ai_model(app_env):
    at = new_app().run()
    at.text_input[0].input("test-password-for-apptest")
    at.button[0].click().run()
    next(b for b in at.button if b.label == "Load demo configuration").click().run()
    assert not at.exception, errors(at)
    assert at.session_state["setup_complete"]
    assert at.session_state["ollama_model"] == ""  # AI stays optional; the user chooses a model


def test_settings_purge_deletes_old_threats_and_their_actions(app_env):
    import sqlite3
    at = signed_in_app(app_env, "Settings")
    next(n for n in at.number_input if "older than" in n.label).set_value(1)
    next(b for b in at.button if b.label == "Delete old threats").click().run()
    assert not at.exception and not at.error, errors(at)
    assert any("Deleted 6 threat(s) older than 1 days" in s.value for s in at.success), [s.value for s in at.success]
    conn = sqlite3.connect(app_env["db"])
    assert conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert "threats_purged" in {e["action"] for e in audit.entries()}


def button(at, label):
    return next(b for b in at.button if b.label == label)


def field(at, label):
    return next(w for w in list(at.text_input) + list(at.text_area) if w.label.startswith(label))


def test_public_demo_never_sends_the_webhook_secret(app_env, monkeypatch):
    from autodefender.config import Config
    secret = "https://hooks.example.net/made-up-secret"
    monkeypatch.setattr(Config, "WEBHOOK_URL", secret)
    assert field(signed_in_app(app_env), "Notification webhook URL").value == secret  # The operator sees it
    monkeypatch.delenv("AUTODEFENDER_UI_PASSWORD")
    at = new_app().run()
    assert not at.exception, errors(at)
    assert field(at, "Notification webhook URL").value == ""


def test_uploaded_files_replace_the_paths_on_setup(app_env, tmp_path, monkeypatch):
    monkeypatch.setattr("streamlit_pages.setup.UPLOAD_DIR", tmp_path / "uploads")
    at = signed_in_app(app_env, db_path_input=app_env["db"], log_path_input="demo/example_suricata_log.json")
    assert field(at, "AutoDefender database path").value == app_env["db"]
    at.file_uploader(key="upload_db").set_value(("mine.db", Path(app_env["db"]).read_bytes(), "application/octet-stream"))
    at.run()
    at.file_uploader(key="upload_log").set_value([("mine.json", b"{}\n", "application/json")])
    at.run()
    assert not at.exception and not at.error, errors(at)
    button(at, "Save configuration").click().run()
    uploads = str((tmp_path / "uploads").resolve())
    assert field(at, "AutoDefender database path").value.startswith(uploads)
    assert at.session_state["db_path"].startswith(uploads)
    log_paths = at.session_state["log_path"].splitlines()
    assert len(log_paths) == 2 and log_paths[1].startswith(uploads)  # Added to the existing path


def add_drop_action(path, ip="203.0.113.5", status="RECOMMENDED", timestamp=None, rule_ip=None):
    """Store a HIGH threat with one drop-rule action and return the action's ID."""
    db = Database(path)
    now = timestamp or datetime.now(timezone.utc)
    threat_id = db.add_threat(Threat(timestamp=now, source_ip=ip, dest_ip="10.0.0.5", dest_port=22, event_type="alert",
                                     severity="HIGH", description=f"test from {ip}", raw_event={}))
    action_id = db.add_action(Action(threat_id=threat_id, action_type="SURICATA_DROP_RULE", status=status,
                                     timestamp=now, description=build_drop_rule(rule_ip or ip, "test")))
    db.close()
    return action_id


def action_status(path, action_id):
    db = Database(path)
    try:
        return next(a.status for a in db.get_actions(limit=5000) if a.id == action_id)
    finally:
        db.close()


def test_dry_run_approval_can_be_applied_later(app_env, tmp_path):
    action_id = add_drop_action(app_env["db"])
    rules = tmp_path / "rules"
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(rules))
    at.button(key=f"approve_{action_id}_0").click().run()
    assert action_status(app_env["db"], action_id) == "DRY_RUN"
    assert "203.0.113.5" not in (rules / "autodefender_custom.rules").read_text()

    at.session_state["suricata_dry_run"] = False
    next(m for m in at.multiselect if m.label == "Status values").set_value(["DRY_RUN"])
    at.run()
    at.button(key=f"approve_{action_id}_0").click().run()
    assert not at.exception, errors(at)
    assert action_status(app_env["db"], action_id) == "EXECUTED"
    assert "203.0.113.5" in (rules / "autodefender_custom.rules").read_text()


def test_older_pending_action_is_listed(app_env):
    old = add_drop_action(app_env["db"], timestamp=datetime(2020, 1, 1, tzinfo=timezone.utc))
    db = Database(app_env["db"])
    for _ in range(501):
        db.add_action(Action(threat_id=1, action_type="LOG", description="done", status="EXECUTED",
                             timestamp=datetime.now()))
    db.close()
    at = signed_in_app(app_env, "Action Management")
    assert not at.exception, errors(at)
    assert f"approve_{old}_0" in [b.key for b in at.button]
    assert {m.label: m.value for m in at.metric}["Executed"] == "508"


def test_alert_step_does_not_claim_a_notification_was_sent(app_env):
    at = signed_in_app(app_env, "Action Management")
    at.button(key="execute_6_0").click().run()  # The demo database's pending ALERT action
    assert not at.exception, errors(at)
    assert action_status(app_env["db"], 6) == "EXECUTED"
    assert any("did not send" in s.value for s in at.success), [s.value for s in at.success]


def test_batch_approval_reports_failures(app_env, tmp_path, monkeypatch):
    good = add_drop_action(app_env["db"])
    bad = add_drop_action(app_env["db"], ip="192.0.2.7")
    lists = tmp_path / "ips.json"
    lists.write_text('{"whitelist": ["192.0.2.7"], "blacklist": []}')
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(lists))
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(tmp_path / "rules"),
                       suricata_dry_run=False)
    button(at, "Approve all Suricata rules").click().run()
    assert (action_status(app_env["db"], good), action_status(app_env["db"], bad)) == ("EXECUTED", "FAILED")
    messages = [m.value for m in list(at.success) + list(at.warning)]
    assert any("Approved 2 of 3" in m for m in messages), messages


def test_rule_for_another_ip_cannot_be_approved(app_env, tmp_path):
    single = add_drop_action(app_env["db"], rule_ip="198.51.100.9")
    dry = add_drop_action(app_env["db"], rule_ip="198.51.100.9", status="DRY_RUN")
    db = Database(app_env["db"])
    orphan = db.add_action(Action(threat_id=None, action_type="SURICATA_DROP_RULE", status="RECOMMENDED",
                                  timestamp=datetime.now(), description=build_drop_rule("198.51.100.10", "test")))
    db.close()
    rules = tmp_path / "rules"
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(rules), suricata_dry_run=False)
    next(m for m in at.multiselect if m.label == "Status values").set_value(["DRY_RUN", "RECOMMENDED"]).run()
    for action_id in (single, dry):
        at.button(key=f"approve_{action_id}_0").click().run()
        assert not at.exception and any("Failed to apply" in e.value for e in at.error), errors(at)
    button(at, "Approve all Suricata rules").click().run()
    assert {action_status(app_env["db"], a) for a in (single, dry, orphan)} == {"FAILED"}
    written = (rules / "autodefender_custom.rules").read_text()
    assert "198.51.100.200" in written  # Control: the demo's own valid rule was applied
    assert "198.51.100.9 " not in written and "198.51.100.10 " not in written


def test_block_with_a_damaged_expiry_record_can_be_unblocked(app_env, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "autodefender_custom.rules").write_text(build_drop_rule("203.0.113.90", "x") + "\n")
    (rules / "autodefender_blocks.json").write_text('{"9000001": null}')
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(rules), suricata_dry_run=False)
    assert not at.exception and not at.error, errors(at)
    assert any("203.0.113.90" in w.value and "expire" in w.value for w in at.warning)
    button(at, "Unblock").click().run()
    assert not at.exception and not at.error, errors(at)
    assert "203.0.113.90" not in (rules / "autodefender_custom.rules").read_text()


def test_approvals_wait_while_the_ip_lists_are_damaged(app_env, tmp_path, monkeypatch):
    lists = tmp_path / "ips.json"
    lists.write_text('{"whitelist": "203.0.113.5", "blacklist": []}')
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(lists))
    action_id = add_drop_action(app_env["db"])
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(tmp_path / "rules"), suricata_dry_run=False)
    assert any("IP lists" in e.value for e in at.error)
    assert at.button(key=f"approve_{action_id}_0").disabled and button(at, "Approve all Suricata rules").disabled
    assert action_status(app_env["db"], action_id) == "RECOMMENDED"
    lists.write_text('{"whitelist": [], "blacklist": []}')
    at.run()
    assert not at.error and not at.button(key=f"approve_{action_id}_0").disabled


def test_partly_failed_import_is_audited(app_env, tmp_path, monkeypatch):
    from autodefender.ip_manager import IPListError, IPManager
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(tmp_path / "ips.json"))
    real = IPManager.add_whitelist

    def fail_on_second(self, ip):
        if ip == "192.0.2.8":
            raise IPListError("The IP lists could not be saved.")
        return real(self, ip)

    monkeypatch.setattr(IPManager, "add_whitelist", fail_on_second)
    at = signed_in_app(app_env, "IP Management")
    field(at, "Enter IP addresses").input("192.0.2.7\n192.0.2.8")
    button(at, "Import addresses").click().run()
    assert any("could not be saved" in e.value for e in at.error), errors(at)
    imported = [json.loads(e["details"]) for e in audit.entries() if e["action"] == "ip_list_imported"]
    assert [entry["added"] for entry in imported] == [1]


def test_import_says_what_was_skipped(app_env, tmp_path, monkeypatch):
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(tmp_path / "ips.json"))
    at = signed_in_app(app_env, "IP Management")
    field(at, "Enter IP addresses").input("192.0.2.7\n10.0.0.0/8")
    button(at, "Import addresses").click().run()
    assert not at.exception, errors(at)
    assert "192.0.2.7" in (tmp_path / "ips.json").read_text()
    assert any("Skipped 1" in w.value for w in at.warning)


def test_damaged_ip_list_shows_an_error(app_env, tmp_path, monkeypatch):
    lists = tmp_path / "ips.json"
    lists.write_text('{"whitelist": ["192.0.2.7",], "blacklist": []}')
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(lists))
    at = signed_in_app(app_env, "IP Management")
    field(at, "Add an IP to the whitelist").input("192.0.2.8")
    button(at, "Add to whitelist").click().run()
    assert not at.exception and any("IP lists" in e.value for e in at.error), errors(at)
    assert "192.0.2.7" in lists.read_text()


def test_threat_filters_reach_older_rows(app_env):
    db = Database(app_env["db"])
    for i in range(1001):
        db.add_threat(Threat(timestamp=datetime.now(timezone.utc), source_ip="203.0.113.1", dest_ip=None,
                             dest_port=None, event_type="alert", severity="LOW", description="noise", raw_event={}))
    db.close()
    at = signed_in_app(app_env, "Threat Analysis")
    assert any("(500 threats)" in s.value for s in at.subheader)  # Unfiltered: the row limit applies
    next(m for m in at.multiselect if m.label == "Severity levels").set_value(["CRITICAL"]).run()
    assert any("(1 threats)" in s.value for s in at.subheader), [s.value for s in at.subheader]
    next(m for m in at.multiselect if m.label == "Severity levels").set_value(["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    field(at, "Source IP contains").input("203.0.113.45")
    at.run()
    assert any("(1 threats)" in s.value for s in at.subheader), [s.value for s in at.subheader]

    at.session_state["navigation"] = "Dashboard"
    at.run()
    assert not at.exception, errors(at)
    assert {m.label: m.value for m in at.metric}["Total threats"] == "1007"
    assert any("CRITICAL" in str(d.value.get("Severity")) for d in at.dataframe if "Severity" in d.value)


def test_dashboard_search_reaches_older_rows_of_the_same_severity(app_env):
    db = Database(app_env["db"])
    for i in range(1001):
        db.add_threat(Threat(timestamp=datetime.now(timezone.utc), source_ip="203.0.113.1", dest_ip=None,
                             dest_port=None, event_type="alert", severity="HIGH", description="noise", raw_event={}))
    db.close()

    def shown(at):
        assert not at.exception, errors(at)
        return [d.value for d in at.dataframe if "Severity" in d.value]

    at = signed_in_app(app_env, "Dashboard")
    assert set(shown(at)[0]["Source IP"]) == {"203.0.113.1"}
    field(at, "Search text").input("198.51.100.200").run()  # An older HIGH threat in the demo database
    assert [list(table["Source IP"]) for table in shown(at)] == [["198.51.100.200"]]


class PacificServerDatetime(datetime):
    """datetime on a server whose local time is UTC-8, whatever this computer uses."""

    def astimezone(self, tz=None):
        aware = self if self.tzinfo else self.replace(tzinfo=timezone(timedelta(hours=-8)))
        return aware if tz is None else datetime.astimezone(aware, tz)


def test_date_filter_uses_the_times_shown(app_env, monkeypatch):
    """The table shows threat 1 at 2025-11-15 22:35 UTC and threat 2 at 21:05 UTC."""
    monkeypatch.setattr("streamlit_pages.threat_analysis.datetime", PacificServerDatetime)
    at = signed_in_app(app_env, "Threat Analysis")
    at.checkbox[0].check().run()
    for widget in at.date_input:
        widget.set_value(datetime(2025, 11, 15).date())
    at.time_input[0].set_value(datetime(2025, 11, 15, 22, 0).time())
    at.time_input[1].set_value(datetime(2025, 11, 15, 23, 0).time())
    at.run()
    assert not at.exception, errors(at)
    assert list(at.dataframe[0].value["ID"]) == [1]


def test_top_sources_chart_ignores_the_table_filter(app_env, monkeypatch):
    import plotly.express as px
    charts, real = [], px.bar
    monkeypatch.setattr(px, "bar", lambda frame, **kwargs: charts.append((kwargs["x"], frame)) or real(frame, **kwargs))
    at = signed_in_app(app_env, "Dashboard")  # The table shows CRITICAL and HIGH by default
    assert not at.exception, errors(at)
    sources = next(frame for x, frame in charts if x == "IP Address")
    assert len(sources) == 6  # Every source in the demo database, MEDIUM and LOW included


def test_export_file_name_is_kept(app_env):
    at = signed_in_app(app_env, "Threat Analysis")
    time.sleep(1.1)  # The default name contains the time in seconds
    field(at, "File name").input("incident_42").run()
    time.sleep(1.1)
    at.run()
    assert field(at, "File name").value == "incident_42"


def playbook(name):
    return {"id": name, "name": name.upper(), "conditions": {"severity": ["HIGH"], "keywords": []},
            "steps": [{"type": "LOG", "description": f"step of {name}"}]}


def test_deleting_a_playbook_keeps_the_others_steps(app_env, tmp_path, monkeypatch):
    (tmp_path / "playbooks").mkdir()
    saved = tmp_path / "playbooks" / "playbooks.json"
    saved.write_text(json.dumps([playbook("a"), playbook("b"), playbook("c")]))
    monkeypatch.chdir(tmp_path)
    at = signed_in_app(app_env, "Playbook Editor", log_path="eve.json", suricata_rules_dir=str(tmp_path / "rules"))
    at.button(key="pb_1").click().run()
    at.button(key="pb_0").click().run()
    button(at, "[Delete] Delete").click().run()
    at.button(key="pb_1").click().run()  # C moved up into B's place
    button(at, "[Save] Save Playbook").click().run()
    assert not at.exception, errors(at)
    assert json.loads(saved.read_text()) == [playbook("b"), playbook("c")]


def test_docker_keeps_playbook_edits_when_the_container_is_recreated(app_env, tmp_path, monkeypatch):
    """Apply the image's /data settings, then swap in a fresh copy of the image's files."""
    from autodefender.ip_manager import IPManager
    from autodefender.playbooks import PlaybookManager
    from streamlit_pages import playbook_editor

    volume = tmp_path / "data"
    volume.mkdir()
    for name, value in re.findall(r"(\w+)=/data(\S*)", (ROOT / "Dockerfile").read_text()):
        monkeypatch.setenv(name, f"{volume}{value}")
    for container in ("first", "second"):
        (tmp_path / container / "playbooks").mkdir(parents=True)
        (tmp_path / container / "playbooks" / "playbooks.json").write_text(json.dumps([playbook("shipped")]))

    monkeypatch.chdir(tmp_path / "first")
    assert playbook_editor.load_playbooks() == [playbook("shipped")]
    assert playbook_editor.save_playbooks([playbook("shipped"), playbook("edited")])
    IPManager().add_whitelist("192.0.2.7")
    monkeypatch.chdir(tmp_path / "second")
    assert IPManager().get_whitelist() == ["192.0.2.7"]  # Control: other settings already persist
    assert playbook_editor.load_playbooks() == [playbook("shipped"), playbook("edited")]
    assert PlaybookManager().playbooks == [playbook("shipped"), playbook("edited")]


def files_in(folder):
    return {p: p.read_bytes() for p in Path(folder).rglob("*") if p.is_file()}


def test_open_console_only_uses_the_demo_files(app_env, tmp_path, monkeypatch):
    private = tmp_path / "private"
    (private / "rules").mkdir(parents=True)
    shutil.move(app_env["db"], private / "real.db")
    action_id = add_drop_action(str(private / "real.db"), ip="203.0.113.77")
    (private / "rules" / "autodefender_custom.rules").write_text("")
    (private / "ips.json").write_text('{"whitelist": ["192.0.2.99"], "blacklist": []}')
    (private / "eve.json").write_text("")
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(private / "ips.json"))
    monkeypatch.setenv("AUTODEFENDER_AUDIT_DB", str(private / "audit.db"))
    audit.record("console", "sign_in", {"client": "192.0.2.98"})
    before = files_in(private)
    demo_db = open_console(app_env, monkeypatch)

    for path in ("real.db", "new.db", "rules/autodefender_custom.rules"):
        state = {"setup_complete": True, "db_path": str(private / path), "log_path": str(private / "eve.json"),
                 "suricata_enabled": True, "suricata_dry_run": False, "suricata_rules_dir": str(private / "rules")}
        for page in nav_pages(new_app(state).run()):
            at = new_app({**state, "navigation": page}).run()
            assert not at.exception and not at.error, (page, errors(at))
            shown = str([t.value for t in [*at.markdown, *at.caption, *at.text, *at.dataframe, *at.text_input, *at.text_area]])
            assert not any(value in shown for value in ("203.0.113.77", "192.0.2.99", "192.0.2.98")), page
            if page == "Action Management":
                for label in ("Approve all Suricata rules", "Reject all recommended actions"):
                    for batch_button in [b for b in at.button if b.label == label]:  # Gone once all are decided
                        batch_button.click().run()
                assert not at.exception, errors(at)
    assert files_in(private) == before
    assert action_status(str(private / "real.db"), action_id) == "RECOMMENDED"
    assert demo_db.exists()


def test_open_console_demo_works_from_loading_to_decisions(app_env, monkeypatch):
    demo_db = open_console(app_env, monkeypatch)
    at = new_app().run()
    assert field(at, "AutoDefender database path").disabled and field(at, "Suricata eve.json").disabled
    button(at, "Load demo configuration").click().run()
    assert at.session_state["setup_complete"] and not at.exception and not at.error, errors(at)
    button(at, "Save configuration").click().run()
    assert at.session_state["setup_complete"] and not at.error, errors(at)

    at.session_state["navigation"] = "Action Management"
    at.run()
    next(b for b in at.button if b.label == "Approve").click().run()
    assert not at.exception and any("Dry run" in s.value for s in at.success), errors(at)
    button(at, "Reject all recommended actions").click().run()
    db = Database(str(demo_db))
    assert db.count_actions_by_status().get("RECOMMENDED", 0) == 0
    db.close()

    at.session_state["navigation"] = "Dashboard"
    at.run()
    next(c for c in at.checkbox if "existing entries" in c.label).check()
    next(c for c in at.checkbox if c.label == "Auto-refresh").uncheck()
    button(at, "Start monitoring").click().run()
    deadline = time.time() + 15
    while time.time() < deadline and not any("91 events processed" in s.value for s in at.success):
        time.sleep(0.5)
        at.run()
    assert any("91 events processed" in s.value for s in at.success), errors(at)
    button(at, "Stop monitoring").click().run()
    at.session_state["navigation"] = "Audit Log"
    at.run()
    assert "monitoring_started" in list(at.dataframe[0].value["Action"])

    at.session_state["navigation"] = "Setup"
    at.run()
    button(at, "Load demo configuration").click().run()  # Starts over from the committed data
    db = Database(str(demo_db))
    assert db.get_stats().total_threats == 6
    db.close()


def test_real_threats_in_the_demo_copy_stay_private_without_a_password(app_env, monkeypatch):
    working_db = Path(app_env["db"]).with_name("demo_session.db")
    for module in ("session_config", "setup", "settings"):
        monkeypatch.setattr(f"streamlit_pages.{module}.DEMO_WORKING_DB", working_db, raising=False)
    at = signed_in_app(app_env, "Setup")
    button(at, "Load demo configuration").click().run()
    assert at.session_state["db_path"] == str(working_db)
    add_drop_action(str(working_db), ip="203.0.113.77")  # As monitoring a real log would

    def shown(at, page):
        at.session_state["navigation"] = page
        at.run()
        assert not at.exception, errors(at)
        return str([x.value for x in [*at.markdown, *at.text, *at.dataframe]] + [e.label for e in at.expander])

    for page in ("Threat Analysis", "Action Management"):
        assert "203.0.113.77" in shown(at, page)  # Control: the operator still sees them

    monkeypatch.delenv("AUTODEFENDER_UI_PASSWORD")
    visitor = new_app({"setup_complete": True, "suricata_enabled": True, "db_path": str(working_db)}).run()
    for page in ("Threat Analysis", "Action Management"):
        text = shown(visitor, page)
        assert "203.0.113.77" not in text and "198.51.100" in text  # The built-in demo data is there

    shown(visitor, "Settings")
    visitor_db = field(visitor, "Database path").value
    monkeypatch.setenv("AUTODEFENDER_UI_PASSWORD", "test-password-for-apptest")  # Set while a page was open
    at = signed_in_app(app_env, "Settings", db_path=visitor_db)
    assert field(at, "Database path").value != visitor_db


def test_open_console_only_shows_the_built_in_playbooks(app_env, tmp_path, monkeypatch):
    saved = tmp_path / "playbooks.json"
    saved.write_text(json.dumps([playbook("private")]))
    monkeypatch.setenv("AUTODEFENDER_PLAYBOOKS", str(saved))

    def names(at):
        assert not at.exception, errors(at)
        return [b.label for b in at.sidebar.button if b.label.startswith("[Playbook]")]

    assert names(signed_in_app(app_env, "Playbook Editor")) == ["[Playbook] PRIVATE"]
    open_console(app_env, monkeypatch)
    shown = names(new_app({"setup_complete": True, "navigation": "Playbook Editor"}).run())
    assert shown and "[Playbook] PRIVATE" not in shown

    from autodefender.action_engine import ActionEngine
    from autodefender.config import Config
    from streamlit_pages import session_config
    private_only = ["private"]
    assert [p["id"] for p in ActionEngine(Config()).playbook_manager.playbooks] == private_only  # Control: the CLI
    monkeypatch.setattr(session_config, "configured_password", lambda: "")  # Ignore any local secrets.toml
    monitored = [p["id"] for p in ActionEngine(session_config.config_from_session()).playbook_manager.playbooks]
    assert monitored and "private" not in monitored


def suricatasc(monkeypatch, *results):
    """Stand in for suricatasc: each call takes the next result (the last one repeats). Returns the calls."""
    calls = []

    def run(*args, **kwargs):
        ok = results[min(len(calls), len(results) - 1)]
        calls.append(ok)
        return SimpleNamespace(stdout='{"return": "OK"}' if ok else "", stderr="", returncode=0 if ok else 1)

    monkeypatch.setattr("shutil.which", lambda name, *a, **k: "suricatasc")
    monkeypatch.setattr("autodefender.suricata_manager.subprocess.run", run)
    return calls


def reloading_app(app_env, tmp_path):
    return signed_in_app(app_env, "Action Management", suricata_rules_dir=str(tmp_path / "rules"),
                         suricata_dry_run=False, suricata_auto_reload=True)


@pytest.mark.parametrize("retry", ["approve again", "reload button"])
def test_failed_reload_is_not_reported_as_executed(app_env, tmp_path, monkeypatch, retry):
    action_id = add_drop_action(app_env["db"])
    suricatasc(monkeypatch, False, True)
    at = reloading_app(app_env, tmp_path)
    at.button(key=f"approve_{action_id}_0").click().run()
    assert not at.exception, errors(at)
    assert action_status(app_env["db"], action_id) == "RELOAD_NEEDED"
    assert any("not blocking yet" in w.value for w in at.warning)
    assert not any("pproved" in s.value for s in at.success)
    assert json.loads(audit.entries()[0]["details"])["reload_failed"]

    at = reloading_app(app_env, tmp_path)  # A new session still knows
    assert any("needs to reload" in w.value for w in at.warning)
    if retry == "approve again":
        at.multiselect[0].set_value(["RELOAD_NEEDED"]).run()
        at.button(key=f"approve_{action_id}_0").click().run()
    else:
        at.button(key="reload_rules").click().run()
    assert not at.exception, errors(at)
    assert action_status(app_env["db"], action_id) == "EXECUTED"
    at.run()
    assert not any("needs to reload" in w.value for w in at.warning)
    assert (tmp_path / "rules" / "autodefender_custom.rules").read_text().count("203.0.113.5 ") == 1


def test_batch_approval_with_a_failed_reload(app_env, tmp_path, monkeypatch):
    first, second = add_drop_action(app_env["db"]), add_drop_action(app_env["db"], ip="203.0.113.6")
    suricatasc(monkeypatch, False)
    at = reloading_app(app_env, tmp_path)
    button(at, "Approve all Suricata rules").click().run()
    assert not at.exception, errors(at)
    assert {action_status(app_env["db"], i) for i in (first, second)} == {"RELOAD_NEEDED"}
    assert any("not blocking yet" in w.value for w in at.warning)
    assert not any("pproved" in s.value for s in at.success)


@pytest.mark.parametrize("works", [False, True])
def test_unblocking_says_if_the_reload_failed(app_env, tmp_path, monkeypatch, works):
    timed_blocks(tmp_path, None)
    suricatasc(monkeypatch, works)
    at = reloading_app(app_env, tmp_path)
    button(at, "Unblock").click().run()
    assert not at.exception, errors(at)
    assert any("may still block" in w.value for w in at.warning) != works
    assert any("Removed the drop rule" in s.value for s in at.success) == works
    entry = audit.entries()[0]
    assert entry["action"] == "ip_unblocked" and json.loads(entry["details"])["reload_failed"] != works


@pytest.mark.parametrize("password", [True, False])
def test_open_console_cannot_reload_suricata(app_env, tmp_path, monkeypatch, password):
    from autodefender.suricata_manager import SuricataManager
    monkeypatch.setattr(SuricataManager, "suricatasc_available", staticmethod(lambda: True))
    if password:
        at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(tmp_path / "rules"))
    else:
        open_console(app_env, monkeypatch)
        at = new_app({"setup_complete": True, "suricata_enabled": True, "navigation": "Action Management"}).run()
    assert not at.exception, errors(at)
    assert ("Reload Suricata rules now" in [b.label for b in at.button]) == password


@pytest.mark.parametrize("content, opens", [
    (None, True), ('other = "x"\n', True), ('AUTODEFENDER_UI_PASSWORD = "unfinished\n', False),
    ('AUTODEFENDER_UI_PASSWORD = "a-password-in-the-file"\n', False)])
def test_broken_secrets_file_keeps_the_console_closed(app_env, tmp_path, monkeypatch, content, opens):
    from streamlit.runtime.secrets import Secrets
    open_console(app_env, monkeypatch)
    path = tmp_path / "secrets.toml"
    if content is not None:
        path.write_text(content)
    real = st.config.get_option
    monkeypatch.setattr(st.config, "get_option", lambda name: [str(path)] if name == "secrets.files" else real(name))
    monkeypatch.setattr(st, "secrets", Secrets())
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APP_TIMEOUT).run()
    monkeypatch.delenv("AUTODEFENDER_UI_PASSWORD", raising=False)  # Streamlit copies secrets to the environment
    assert not at.exception, errors(at)
    assert bool(nav_pages(at)) == opens
    assert any("secrets file" in e.value for e in at.error) == ("unfinished" in (content or ""))


@pytest.mark.parametrize("label, result", [
    ("Approve all Suricata rules", "EXECUTED"), ("Reject all recommended actions", "REJECTED")])
def test_batch_buttons_only_act_on_what_was_shown(app_env, tmp_path, label, result):
    shown = add_drop_action(app_env["db"])
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(tmp_path / "rules"), suricata_dry_run=False)
    arrived_later = add_drop_action(app_env["db"], ip="203.0.113.6")
    button(at, label).click().run()
    assert not at.exception, errors(at)
    assert action_status(app_env["db"], shown) == result
    assert action_status(app_env["db"], arrived_later) == "RECOMMENDED"
    button(at, label).click().run()  # Control: it is on the page now
    assert action_status(app_env["db"], arrived_later) == result


def timed_blocks(tmp_path, *expiries):
    """Write a rules folder with one block per expiry time (None = permanent), from 203.0.113.1 up."""
    rules = tmp_path / "rules"
    rules.mkdir()
    ips = [f"203.0.113.{i}" for i in range(1, len(expiries) + 1)]
    (rules / "autodefender_custom.rules").write_text(
        "".join(build_drop_rule(ip, "x", 9000000 + i) + "\n" for i, ip in enumerate(ips, 1)))
    set_expiries(rules, *expiries)
    return rules


def set_expiries(rules, *expiries):
    (rules / "autodefender_blocks.json").write_text(json.dumps({
        str(9000000 + i): {"ip": f"203.0.113.{i}", "created": None, "expires": when}
        for i, when in enumerate(expiries, 1)}))


def test_unblock_never_falls_back_to_another_ip(app_env, tmp_path):
    rules = timed_blocks(tmp_path, None, None, None)
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(rules), suricata_dry_run=False)
    at.selectbox(key="unblock_ip").set_value("203.0.113.2").run()
    set_expiries(rules, None, "2026-01-01T00:00:00+00:00", None)  # Its time runs out while the page is open
    button(at, "Unblock").click().run()
    assert not at.exception, errors(at)
    text = (rules / "autodefender_custom.rules").read_text()
    assert "203.0.113.1 " in text and "203.0.113.3 " in text and "203.0.113.2 " not in text
    at.selectbox(key="unblock_ip").set_value("203.0.113.3").run()
    button(at, "Unblock").click().run()  # Control
    text = (rules / "autodefender_custom.rules").read_text()
    assert "203.0.113.1 " in text and "203.0.113.3 " not in text


def test_reload_warning_stays_after_a_block_expires(app_env, tmp_path):
    rules = timed_blocks(tmp_path, "2026-01-01T00:00:00+00:00")
    at = signed_in_app(app_env, "Action Management", suricata_rules_dir=str(rules), suricata_dry_run=False)
    for _ in range(2):
        assert any("needs to reload" in w.value for w in at.warning)
        at.run()
    at.session_state["suricata_dry_run"] = True
    at.run()
    next(b for b in at.button if b.label == "Approve").click().run()  # A dry run doesn't settle it
    assert any("needs to reload" in w.value for w in at.warning)


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("way", ["form", "import", "quick"])
def test_whitelisting_a_blocked_ip_in_the_console(app_env, tmp_path, monkeypatch, way, dry_run):
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(tmp_path / "ips.json"))
    rules = timed_blocks(tmp_path, None, None)
    for _ in range(3):
        add_drop_action(app_env["db"], ip="203.0.113.1")
    at = signed_in_app(app_env, "IP Management", suricata_rules_dir=str(rules), suricata_dry_run=dry_run)
    if way == "form":
        field(at, "Add an IP to the whitelist").input("203.0.113.1")
        button(at, "Add to whitelist").click().run()
    elif way == "import":
        field(at, "Enter IP addresses").input("203.0.113.1")
        button(at, "Import addresses").click().run()
    else:
        next(s for s in at.selectbox if s.label == "Choose an IP").set_value("203.0.113.1").run()
        [b for b in at.button if b.label == "Add to whitelist"][-1].click().run()
    assert not at.exception and not at.error, errors(at)
    assert "203.0.113.1" in (tmp_path / "ips.json").read_text()
    text = (rules / "autodefender_custom.rules").read_text()
    assert ("203.0.113.1 " in text) == dry_run and "203.0.113.2 " in text
    messages = [m.value for m in (at.warning if dry_run else at.success)]
    assert any(("still blocked" if dry_run else "drop rule was removed") in m for m in messages), messages

    at.session_state["navigation"] = "Action Management"
    at.run()
    assert any("still blocked: 203.0.113.1" in w.value for w in at.warning) == dry_run


def test_quick_whitelist_keeps_the_ip_that_was_selected(app_env, tmp_path, monkeypatch):
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(tmp_path / "ips.json"))
    add_drop_action(app_env["db"], ip="203.0.113.1")
    at = signed_in_app(app_env, "IP Management")
    next(s for s in at.selectbox if s.label == "Choose an IP").set_value("203.0.113.1").run()
    for _ in range(9):
        add_drop_action(app_env["db"], ip="203.0.113.6")  # Now first in the list
    [b for b in at.button if b.label == "Add to whitelist"][-1].click().run()
    assert not at.exception, errors(at)
    assert json.loads((tmp_path / "ips.json").read_text())["whitelist"] == ["203.0.113.1"]


@pytest.mark.parametrize("damaged", ["[{", '{"playbooks": []}'])
def test_a_damaged_playbook_file_is_not_saved_over(app_env, tmp_path, monkeypatch, damaged):
    saved = tmp_path / "playbooks.json"
    saved.write_text(damaged)
    monkeypatch.setenv("AUTODEFENDER_PLAYBOOKS", str(saved))
    at = signed_in_app(app_env, page="Playbook Editor")
    assert not at.exception and any("Could not load playbooks" in e.value for e in at.error)
    assert not [b for b in at.button if "Create New" in b.label or "Save" in b.label]
    assert saved.read_text() == damaged


def test_deleting_after_another_session_removed_a_playbook(app_env, tmp_path, monkeypatch):
    saved = tmp_path / "playbooks.json"
    saved.write_text(json.dumps([playbook("a"), playbook("b"), playbook("c")]))
    monkeypatch.setenv("AUTODEFENDER_PLAYBOOKS", str(saved))
    at = signed_in_app(app_env, page="Playbook Editor")
    next(b for b in at.button if b.key == "pb_1").click().run()
    saved.write_text(json.dumps([playbook("b"), playbook("c")]))  # Another session deletes "a"
    next(b for b in at.button if "Delete" in b.label).click().run()
    assert json.loads(saved.read_text()) == [playbook("c")]


@pytest.mark.parametrize("page", ["Setup", "Settings"])
def test_public_demo_does_not_send_the_ollama_address(app_env, monkeypatch, page):
    from autodefender.config import Config
    monkeypatch.setattr(Config, "OLLAMA_ENDPOINT", "http://user:secret@10.0.0.5:11434")
    open_console(app_env, monkeypatch)
    at = new_app({"setup_complete": True, "navigation": page}).run()
    assert not at.exception, errors(at)
    fields = [t.value for t in at.text_input if t.label == "Ollama endpoint URL"]
    assert fields == [""]


def test_the_chosen_threat_stays_open_when_a_new_one_arrives(app_env):
    at = signed_in_app(app_env, page="Dashboard")
    box = next(s for s in at.selectbox if s.label == "Threat identifier")
    chosen = box.options[2]
    box.set_value(int(chosen.split()[1])).run()
    db = Database(app_env["db"])
    try:
        db.add_threat(Threat(timestamp=datetime.now(timezone.utc), source_ip="203.0.113.9", dest_ip="10.0.0.5", dest_port=80,
                             event_type="alert", severity="HIGH", description="new", raw_event={}))
    finally:
        db.close()
    at.run()
    box = next(s for s in at.selectbox if s.label == "Threat identifier")
    assert box.options[0] != chosen and f"Threat {box.value}" == chosen
