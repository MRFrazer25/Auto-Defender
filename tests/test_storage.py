"""Database, filtering, retention, exports, display escaping, and path checks."""

import json
import os
import shutil
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from autodefender.analyzer import HistoricalAnalyzer
from autodefender.config import Config
from autodefender.database import Database
from autodefender.exporter import threats_to_csv, threats_to_json, write_export
from autodefender.filter import ThreatFilter
from autodefender.models import Action, Threat
from autodefender.utils.display import md_escape
from autodefender.utils.path_utils import sanitize_path

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_threat(ip, description, timestamp, severity="LOW"):
    return Threat(timestamp=timestamp, source_ip=ip, dest_ip=None, dest_port=None, event_type="alert",
                  severity=severity, description=description, raw_event={})


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "test.db"))
    yield database
    database.close()


def test_queries_timezones_and_date_filter(db):
    now = datetime.now(timezone.utc)
    for t in (make_threat("203.0.113.2", "new", now, "HIGH"),
              make_threat("203.0.113.3", "naive", datetime(2026, 1, 1, 9, 0))):
        db.add_threat(t)
    assert [t.description for t in db.get_threats(source_ip="203.0.113.2")] == ["new"]
    threats = db.get_threats()
    assert all(t.timestamp.tzinfo for t in threats)
    filtered = ThreatFilter().filter_threats(threats, start_time=datetime(2025, 12, 31), end_time=now)
    assert {t.description for t in filtered} == {"new", "naive"}


def test_retention_purge_removes_threats_and_actions(db):
    for t in (make_threat("203.0.113.1", "old", T0 - timedelta(days=400)),
              make_threat("203.0.113.2", "new", datetime.now(timezone.utc))):
        tid = db.add_threat(t)
        db.add_action(Action(threat_id=tid, action_type="LOG", description="d", status="RECOMMENDED",
                             timestamp=datetime.now()))
    assert db.purge_threats_older_than(300) == 1
    assert [t.description for t in db.get_threats()] == ["new"]
    assert len(db.get_actions()) == 1


def test_concurrent_writes(db):
    errors = []

    def writer(n):
        try:
            for i in range(50):
                db.add_threat(make_threat(f"10.9.{n}.{i}", "c", datetime.now(timezone.utc)))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and db.get_stats().total_threats == 400


def test_clear(db):
    db.add_threat(make_threat("203.0.113.1", "x", T0))
    db.clear(threats=True)
    assert db.get_stats().total_threats == 0


def test_exports_neutralize_formulas_and_stay_in_exports(in_tmp):
    evil = make_threat("=cmd|' /C calc'!A0", "@SUM(1+1)", T0)
    evil.id = 1
    text = threats_to_csv([evil])
    assert "\"'=cmd" in text and "\"'@SUM" in text
    assert json.loads(threats_to_json([evil]))["total_threats"] == 1
    path = write_export([evil], "../../evil name.csv", "csv")
    assert os.path.dirname(path) == os.path.join(os.path.realpath(in_tmp), "exports")


def test_markdown_escaping():
    assert md_escape("[x](http://e)![i](http://e)") == r"\[x\]\(http\://e\)\!\[i\]\(http\://e\)"


def test_count_threats_by_source(db):
    for ip, count in (("203.0.113.2", 3), ("203.0.113.3", 1)):
        for i in range(count):
            db.add_threat(make_threat(ip, f"{ip}-{i}", T0))
    counts = db.count_threats_by_source(["203.0.113.2", "203.0.113.3", "203.0.113.9"])
    assert counts == {"203.0.113.2": 3, "203.0.113.3": 1}
    assert db.count_threats_by_source([]) == {}


def test_sqlite_backup_round_trip(db, tmp_path):
    db.add_threat(make_threat("203.0.113.4", "kept", T0, "HIGH"))
    snapshot = db.backup_bytes()
    copy_path = tmp_path / "copy.db"
    copy_path.write_bytes(snapshot)
    copy = Database(str(copy_path))
    try:
        threats = copy.get_threats()
        assert [t.description for t in threats] == ["kept"]
    finally:
        copy.close()


def test_analyze_summary_ignores_older_database_rows(tmp_path):
    db_path = tmp_path / "hist.db"
    prior = Database(str(db_path))
    prior.add_threat(make_threat("203.0.113.50", "old-db-row", T0, "CRITICAL"))
    prior.close()
    config = Config()
    config.db_path = str(db_path)
    config.ollama_endpoint = "http://127.0.0.1:9"
    analyzer = HistoricalAnalyzer(config)
    try:
        summary = analyzer.get_summary([])
        assert "old-db-row" not in summary
        assert "Threats Detected: 0" in summary
        assert "Total: 0" in summary
    finally:
        analyzer.close()


def test_path_allow_list(in_tmp, tmp_path_factory, monkeypatch):
    outside = tmp_path_factory.mktemp("outside")
    with pytest.raises(ValueError):
        sanitize_path(str(outside / "x.db"))
    with pytest.raises(ValueError):
        sanitize_path("../../etc/passwd")
    assert sanitize_path("/var/log/suricata/eve.json", include_log_dirs=True)
    with pytest.raises(ValueError):
        sanitize_path("/var/log/suricata/x.db")
    monkeypatch.setenv("AUTODEFENDER_ALLOWED_DIRS", str(outside))
    assert sanitize_path(str(outside / "x.db"))


@pytest.mark.skipif(os.name != "nt", reason="Windows paths ignore letter case")
def test_path_allow_list_ignores_case_on_windows(in_tmp):
    inside = os.path.join(str(in_tmp), "data.db")
    assert sanitize_path(inside.upper())
    assert sanitize_path(inside.lower())


def test_path_allow_list_rejects_sibling_folders(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTODEFENDER_ALLOWED_DIRS", str(tmp_path / "data"))
    with pytest.raises(ValueError):
        sanitize_path(str(tmp_path / "data-other" / "x.db"))


def test_pending_actions_are_found_behind_newer_ones(db):
    def add(status, minutes):
        db.add_action(Action(threat_id=1, action_type="LOG", description=status, status=status,
                             timestamp=T0 + timedelta(minutes=minutes)))

    add("RECOMMENDED", 0)
    for i in range(20):
        add("EXECUTED", 1 + i)
    assert [a.status for a in db.get_actions(statuses=["RECOMMENDED", "FAILED"], limit=5)] == ["RECOMMENDED"]
    assert len(db.get_actions(limit=5)) == 5
    assert db.count_actions_by_status() == {"RECOMMENDED": 1, "EXECUTED": 20}


def test_database_from_an_earlier_version_still_opens(tmp_path):
    """The shipped demo database was written before these queries existed."""
    path = tmp_path / "old.db"
    shutil.copyfile(Path(__file__).resolve().parents[1] / "demo" / "demo_config.db", path)
    old = Database(str(path))
    try:
        assert old.count_actions_by_status() == {"EXECUTED": 7, "RECOMMENDED": 2}
        assert len(old.get_actions(statuses=["RECOMMENDED"])) == 2
        assert {t.severity for t in old.get_threats(severities=["HIGH", "CRITICAL"])} == {"HIGH", "CRITICAL"}
        pending = old.get_actions(statuses=["RECOMMENDED"])[0]
        assert old.transition_action(pending.id, "RECOMMENDED", "REJECTED")
    finally:
        old.close()


def test_newest_threats_come_first_whatever_their_time_zone(db):
    west = timezone(timedelta(hours=-6))
    db.add_threat(make_threat("203.0.113.1", "older", datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)))
    db.add_threat(make_threat("203.0.113.2", "newer", datetime(2026, 1, 1, 6, 30, tzinfo=west)))  # 12:30 UTC
    for search in (db.get_threats, db.search_threats):
        assert [t.description for t in search(limit=1)] == ["newer"]
        assert [t.description for t in search()] == ["newer", "older"]


def test_database_search_matches_the_command_line_filters(db):
    """The console filters in SQL and the CLI in Python; both must agree."""
    rows = [("203.0.113.1", "SSH scan 100%", T0, "HIGH", "Block it"), ("203.0.113.12", "ssh_probe", T0, "LOW", None),
            ("2001:DB8::1", "\u00c9CLAIR probe", T0 + timedelta(hours=2), "HIGH", ""),
            (None, "naive", datetime(2026, 1, 1, 13, 0), "MEDIUM", "scan text"),
            ("198.51.100.1", "offset", datetime(2026, 1, 1, 6, 30, tzinfo=timezone(timedelta(hours=-6))), "LOW", None)]
    for ip, description, timestamp, severity, explanation in rows:
        threat = make_threat(ip, description, timestamp, severity)
        threat.ai_explanation, threat.dest_ip = explanation, "10.0.0.5" if severity == "HIGH" else None
        db.add_threat(threat)
    python = ThreatFilter()
    for query in ("", "scan", "SSH", "\u00e9clair", "100%", "h_p", "2001:db8", "alert", "missing"):
        for fields in ({}, {"source_ip": "203.0.113.1"}, {"source_ip": "db8"}, {"dest_ip": "10.0"},
                       {"has_ai_explanation": True}, {"has_ai_explanation": False},
                       {"start_time": T0 + timedelta(minutes=30), "end_time": T0 + timedelta(hours=1)}):
            expected = python.filter_threats(db.get_threats(), **fields)
            if query:
                expected = python.search_threats(expected, query)
            found = db.search_threats(text=query, **fields)
            newest_first = sorted(expected, key=lambda t: t.timestamp, reverse=True)
            assert [t.id for t in found] == [t.id for t in newest_first], (query, fields)
    assert len(db.search_threats(limit=2)) == 2
    assert [t.description for t in db.search_threats(text="scan", include_analysis=False)] == ["SSH scan 100%"]
    assert len(db.search_threats(severities=["HIGH"])) == 2


CRITICAL_ALERT = json.dumps({
    "timestamp": T0.isoformat(), "event_type": "alert", "src_ip": "203.0.113.40", "dest_ip": "10.0.0.5",
    "dest_port": 80, "alert": {"signature": "critical test", "category": "x", "severity": 1}}).encode()


@pytest.mark.parametrize("bad_line", [
    b"",  # Control: a clean log
    b'{"event_type": "flow", "src_ip": ["192.0.2.1"], "dest_port": 80}',
    b'{"event_type": "alert", "src_ip": "192.0.2.1", "dest_ip": ["10.0.0.5"], "alert": {"signature": "y"}}',
    b'{"event_type": "flow", "src_ip": "192.0.2.\xff"}',
])
def test_one_bad_event_does_not_end_the_analysis(tmp_path, bad_line):
    log = tmp_path / "eve.json"
    log.write_bytes(bad_line + b"\n" + CRITICAL_ALERT + b"\n")
    config = Config()
    config.db_path = str(tmp_path / "hist.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    analyzer = HistoricalAnalyzer(config)
    try:
        threats = analyzer.analyze_file(str(log))
        assert "CRITICAL" in [t.severity for t in threats]
        assert all(t.id for t in threats)  # Only stored threats are reported
    finally:
        analyzer.close()


def test_time_limits_compare_moments_not_text(db):
    pacific = timezone(timedelta(hours=-8))
    db.add_threat(make_threat("203.0.113.2", "17:00 UTC", datetime(2026, 1, 1, 9, 0, tzinfo=pacific)))
    db.add_threat(make_threat("203.0.113.3", "15:00 UTC", datetime(2026, 1, 1, 15, 0, tzinfo=timezone.utc)))
    limit = datetime(2026, 1, 1, 16, 0, tzinfo=timezone.utc)
    assert [t.description for t in db.get_threats(start_time=limit)] == ["17:00 UTC"]
    assert [t.description for t in db.get_threats(end_time=limit)] == ["15:00 UTC"]


def test_a_file_that_was_only_partly_analyzed_is_named(tmp_path, monkeypatch):
    log = tmp_path / "eve.json"
    log.write_bytes(CRITICAL_ALERT + b"\n")
    config = Config()
    config.db_path = str(tmp_path / "part.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    analyzer = HistoricalAnalyzer(config)
    try:
        analyzer.analyze_file(str(log))
        assert analyzer.incomplete_files == []

        def locked(threat):
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(analyzer.database, "add_threat", locked)
        log.write_bytes(CRITICAL_ALERT.replace(b"critical test", b"another test") + b"\n")
        analyzer.analyze_file(str(log))
        assert analyzer.incomplete_files == [str(log)]
    finally:
        analyzer.close()
