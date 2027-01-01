"""Live log tailing: partial lines, rotation, and storage."""

import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from autodefender.config import Config
from autodefender.database import Database
from autodefender.monitor import RealTimeMonitor
import autodefender.monitor as monitor_mod

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def alert_line(i):
    return json.dumps({
        "timestamp": (T0 + timedelta(seconds=i)).isoformat(), "event_type": "alert",
        "src_ip": "203.0.113.77", "dest_ip": "10.0.0.5", "dest_port": 80, "proto": "TCP",
        "alert": {"signature": f"ET TEST {i}", "category": "Test", "severity": 2},
    })


def wait_for(condition, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.1)
    return False


def test_tailing_partial_lines_and_rotation(tmp_path):
    log = tmp_path / "eve.json"
    log.write_text("")
    config = Config()
    config.db_path = str(tmp_path / "monitor.db")
    config.ollama_endpoint = "http://127.0.0.1:9"  # Nothing listens here; explanations fall back
    monitor = RealTimeMonitor(str(log), config, poll_interval=0.1, queue_suricata_approvals=False)
    monitor.start()
    try:
        with open(log, "a") as fh:
            fh.write(alert_line(1) + "\n" + alert_line(2)[:40])  # Second line half-written
        assert wait_for(lambda: monitor.events_processed == 1)
        time.sleep(0.5)
        assert monitor.events_processed == 1 and monitor.parser.error_count == 0

        with open(log, "a") as fh:
            fh.write(alert_line(2)[40:] + "\n")
        assert wait_for(lambda: monitor.events_processed == 2)

        log.write_text(alert_line(3) + "\n")  # Rotated / truncated
        assert wait_for(lambda: monitor.events_processed == 3)
    finally:
        monitor.stop()

    db = Database(config.db_path)
    try:
        assert len(db.get_threats()) == 3
    finally:
        db.close()


def test_chunked_read_processes_large_growth(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "READ_CHUNK_SIZE", 80)
    log = tmp_path / "eve.json"
    log.write_text("")
    config = Config()
    config.db_path = str(tmp_path / "chunk.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    monitor = RealTimeMonitor(str(log), config, poll_interval=0.1, queue_suricata_approvals=False)
    monitor.start()
    try:
        payload = "".join(alert_line(i) + "\n" for i in range(10, 20))
        log.write_text(payload)
        assert wait_for(lambda: monitor.events_processed == 10)
    finally:
        monitor.stop()


def test_rotation_to_a_larger_file_starts_over(tmp_path):
    """A rotated-in file that is already bigger than the old position is still read from the start."""
    log = tmp_path / "eve.json"
    log.write_text(alert_line(1)[:30])  # Half-written line in the old file
    seen = []
    handler = monitor_mod.SuricataLogHandler(seen.append, str(log), start_from_beginning=True)
    handler.process_new_lines()
    assert seen == []
    rotated = tmp_path / "eve.json.1"
    log.rename(rotated)
    new = tmp_path / "eve.new"
    new.write_text(alert_line(2) + "\n" + alert_line(3) + "\n")
    new.rename(log)
    handler.process_new_lines()
    assert [json.loads(line)["alert"]["signature"] for line in seen] == ["ET TEST 2", "ET TEST 3"]


def test_lines_written_just_before_rotation_are_read(tmp_path):
    log = tmp_path / "eve.json"
    log.write_text(alert_line(1) + "\n")
    seen = []
    handler = monitor_mod.SuricataLogHandler(seen.append, str(log), start_from_beginning=True)
    handler.process_new_lines()
    with open(log, "a") as fh:
        fh.write(alert_line(2) + "\n" + alert_line(3)[:30])  # Not read yet when the file is renamed
    log.rename(tmp_path / "eve.json.1")
    (tmp_path / "eve.json.2").write_text(alert_line(9) + "\n" * 500)  # An older rotated log stays untouched
    log.write_text(alert_line(4) + "\n")
    handler.process_new_lines()
    handler.process_new_lines()
    assert [json.loads(line)["alert"]["signature"] for line in seen] == ["ET TEST 1", "ET TEST 2", "ET TEST 4"]


def test_lines_written_to_the_old_log_after_rotation_are_read(tmp_path):
    """Suricata keeps writing to the renamed file until it is told to reopen its log."""
    log, rotated = tmp_path / "eve.json", tmp_path / "eve.json.1"
    log.write_text(alert_line(1) + "\n")
    seen = []
    handler = monitor_mod.SuricataLogHandler(seen.append, str(log), start_from_beginning=True)
    handler.process_new_lines()
    log.rename(rotated)
    log.write_text("")
    handler.process_new_lines()  # The new log is there but still empty
    for text in (alert_line(2) + "\n" + alert_line(3)[:30], alert_line(3)[30:] + "\n"):
        with open(rotated, "a") as fh:
            fh.write(text)
        handler.process_new_lines()
    with open(rotated, "a") as fh:
        fh.write(alert_line(4) + "\n")  # The last one before Suricata reopens
    log.write_text(alert_line(5) + "\n")
    handler.process_new_lines()
    with open(log, "a") as fh:
        fh.write(alert_line(6) + "\n")
    handler.process_new_lines()
    assert [json.loads(line)["alert"]["signature"] for line in seen] == [f"ET TEST {i}" for i in range(1, 7)]


def test_last_line_without_a_line_break_is_read_once(tmp_path):
    log = tmp_path / "eve.json"
    log.write_text(alert_line(1) + "\n" + alert_line(2))
    seen = []
    handler = monitor_mod.SuricataLogHandler(seen.append, str(log), start_from_beginning=True)
    for _ in range(3):
        handler.process_new_lines()
    assert [json.loads(line)["alert"]["signature"] for line in seen] == ["ET TEST 1", "ET TEST 2"]
    with open(log, "a") as fh:
        fh.write("\n" + alert_line(3) + "\n")
    handler.process_new_lines()
    assert [json.loads(line)["alert"]["signature"] for line in seen] == ["ET TEST 1", "ET TEST 2", "ET TEST 3"]


def test_an_alert_waits_for_a_locked_database(tmp_path, monkeypatch):
    log = tmp_path / "eve.json"
    log.write_text("")
    config = Config()
    config.db_path = str(tmp_path / "locked.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    monitor = RealTimeMonitor(str(log), config, poll_interval=0.1, queue_suricata_approvals=False)
    save, failures = monitor.database.add_threat, [sqlite3.OperationalError("database is locked")] * 2

    def busy_twice(threat):
        if failures:
            raise failures.pop()
        return save(threat)

    monkeypatch.setattr(monitor.database, "add_threat", busy_twice)
    monitor.start()
    try:
        with open(log, "a") as fh:
            fh.write(alert_line(1) + "\n")
        assert wait_for(lambda: monitor.database.get_threats())
    finally:
        monitor.stop()
