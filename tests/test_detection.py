"""Parser and detector behavior on realistic Suricata events."""

import errno
import gzip
import io
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from rich.console import Console

from autodefender.action_engine import ActionEngine
from autodefender.config import Config
from autodefender.detector import ThreatDetector
from autodefender.ip_manager import IPListError, IPManager
from autodefender.models import Action
from autodefender.parser import SuricataParser

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
parser = SuricataParser()


def event(src, port, seconds, event_type="flow", **extra):
    data = {"timestamp": (T0 + timedelta(seconds=seconds)).isoformat(), "event_type": event_type,
            "src_ip": src, "dest_ip": "10.0.0.5", "dest_port": port, "proto": "TCP"}
    data.update(extra)
    return parser.extract_event_data(data)


def alert(src, seconds, severity, signature="ET POLICY test", **alert_extra):
    return event(src, 80, seconds, "alert", alert={"signature": signature, "category": "Misc",
                                                   "severity": severity, **alert_extra})


def test_parser_reads_proto_and_utc_timestamps():
    data = parser.extract_event_data(json.loads(
        '{"timestamp":"2024-11-11T10:00:01.1+0000","proto":"UDP","src_ip":"192.0.2.4"}'))
    assert data["protocol"] == "UDP"
    assert data["timestamp"].tzinfo is not None


def test_parser_rejects_bad_input():
    assert parser.parse_event("[1, 2]") is None
    assert parser.parse_event("not json") is None
    assert parser.parse_event("x" * 1_000_001) is None


def test_port_scan_within_window():
    det = ThreatDetector(Config())
    threats = [det.detect(event("203.0.113.9", 1000 + i, i * 0.5)) for i in range(10)]
    assert [t.event_type for t in threats if t] == ["port_scan"]


def test_slow_probing_is_not_a_scan():
    det = ThreatDetector(Config())
    threats = [det.detect(event("203.0.113.10", 2000 + i, i * 30)) for i in range(15)]
    assert not any(t and t.event_type == "port_scan" for t in threats)


def test_repeat_hits_are_deduplicated_until_cooldown_ends():
    det = ThreatDetector(Config())
    hits = [det.detect(event("203.0.113.11", 22, i)) for i in range(20)]
    assert len([t for t in hits if t]) == 1
    later = det.detect(event("203.0.113.11", 22, 700))
    assert later is not None and later.event_type == "suspicious_port"


def test_suricata_severity_is_used():
    det = ThreatDetector(Config())
    assert det.detect(alert("203.0.113.12", 0, 3)).severity == "LOW"
    assert det.detect(alert("203.0.113.13", 1, 2)).severity == "MEDIUM"
    assert det.detect(alert("203.0.113.14", 2, 1)).severity == "HIGH"
    assert det.detect(alert("203.0.113.15", 3, 1, "ET EXPLOIT x", action="blocked")).severity == "LOW"


def test_alert_repeat_is_suppressed_until_cooldown_ends():
    det = ThreatDetector(Config())
    first = det.detect(alert("203.0.113.20", 0, 1, "ET SCAN ssh", signature_id=1001))
    assert first is not None and first.event_type == "alert"
    assert det.detect(alert("203.0.113.20", 5, 1, "ET SCAN ssh", signature_id=1001)) is None
    other = det.detect(alert("203.0.113.20", 6, 1, "ET EXPLOIT x", signature_id=1002))
    assert other is not None
    later = det.detect(alert("203.0.113.20", 700, 1, "ET SCAN ssh", signature_id=1001))
    assert later is not None


def test_blacklist_and_whitelist(tmp_path):
    ips = IPManager(str(tmp_path / "ips.json"))
    ips.add_blacklist("198.51.100.66")
    ips.add_whitelist("192.0.2.7")
    det = ThreatDetector(Config(), ip_manager=ips)
    first = det.detect(event("198.51.100.66", 443, 0))
    assert first.event_type == "blacklisted_ip" and first.severity == "HIGH"
    assert det.detect(event("198.51.100.66", 443, 5)) is None
    assert det.detect(event("192.0.2.7", 22, 0)) is None


def test_connection_burst_is_unusual_traffic():
    det = ThreatDetector(Config())
    threats = [det.detect(event("203.0.113.13", 80, i * 0.05)) for i in range(120)]
    assert any(t and t.event_type == "unusual_traffic" for t in threats)


def test_tracking_memory_is_bounded():
    det = ThreatDetector(Config())
    det.MAX_TRACKED_IPS = 100
    for i in range(1000):
        det.detect(event(f"10.1.{i // 250}.{i % 250}", 80, i * 120))
    assert len(det.ip_activity) <= 100


def test_invalid_ports_are_ignored():
    assert ThreatDetector(Config()).detect(event("203.0.113.14", "abc", 0)) is None


def test_ip_lists_validate_and_normalize(tmp_path):
    ips = IPManager(str(tmp_path / "ips.json"))
    try:
        ips.add_blacklist("not-an-ip")
        raise AssertionError("invalid IP accepted")
    except ValueError:
        pass
    assert ips.add_blacklist("2001:db8::1")
    assert ips.is_blacklisted("2001:0db8:0::1")


def test_whitelist_reloads_when_file_changes(tmp_path, monkeypatch):
    monkeypatch.setattr("autodefender.ip_manager.RELOAD_CHECK_INTERVAL", 0)
    path = tmp_path / "ips.json"
    writer = IPManager(str(path))
    reader = IPManager(str(path))
    assert not reader.is_whitelisted("203.0.113.8")
    writer.add_whitelist("203.0.113.8")
    assert reader.is_whitelisted("203.0.113.8")
    writer.remove_whitelist("203.0.113.8")
    assert not reader.is_whitelisted("203.0.113.8")


def test_edits_from_two_managers_are_both_kept(tmp_path):
    """An edit starts from the latest file, so it can't erase a change saved by another page or process."""
    path = tmp_path / "ips.json"
    first, second = IPManager(str(path)), IPManager(str(path))
    first.add_whitelist("203.0.113.8")
    second.add_blacklist("203.0.113.9")
    assert IPManager(str(path)).get_whitelist() == ["203.0.113.8"]
    assert first.remove_whitelist("203.0.113.8")  # Sees second's blacklist entry too
    assert IPManager(str(path)).get_blacklist() == ["203.0.113.9"]


def test_lookups_do_not_stat_the_file_every_time(tmp_path, monkeypatch):
    ips = IPManager(str(tmp_path / "ips.json"))
    stamps = []
    real = ips._file_stamp
    monkeypatch.setattr(ips, "_file_stamp", lambda: stamps.append(1) or real())
    for _ in range(100):
        ips.is_whitelisted("203.0.113.8")
    assert len(stamps) <= 1


# Flow records say which TCP flags the source sent ("ts" = to server); 02 is a SYN, 1b a whole client connection
SYN = {"tcp": {"tcp_flags": "16", "tcp_flags_ts": "02", "tcp_flags_tc": "14", "syn": True, "rst": True, "ack": True}}


def port_scans(det, ports, start=0.0, step=0.5, **extra):
    found = [det.detect(event("203.0.113.30", port, start + i * step, **extra)) for i, port in enumerate(ports)]
    return [t for t in found if t and t.event_type == "port_scan"]


def test_large_port_scan_is_rated_high():
    small = port_scans(ThreatDetector(Config()), range(2000, 2030), **SYN)
    assert [t.severity for t in small] == ["MEDIUM"]
    large = port_scans(ThreatDetector(Config()), range(2000, 2100), **SYN)
    assert [t.severity for t in large] == ["MEDIUM", "HIGH"]


def test_port_scan_alerts_and_tracking_stay_bounded():
    det = ThreatDetector(Config())
    found = port_scans(det, range(10000, 13000), step=0.01, **SYN)
    assert [t.severity for t in found] == ["MEDIUM", "HIGH"]  # One of each per cooldown
    assert len(det.ip_activity["203.0.113.30"]["ports"]) <= 50


@pytest.mark.parametrize("extra", [
    {"src_port": 8000},  # A server on a high port answering 100 clients behind one address
    {"src_port": 443, "tcp": {"tcp_flags": "1a", "tcp_flags_ts": "18", "tcp_flags_tc": "10", "ack": True}},
    {"src_port": 8000, "tcp": {"tcp_flags": "00", "tcp_flags_ts": "00", "tcp_flags_tc": "00"}},
    {"src_port": 8000, "tcp": {"tcp_flags": "1b", "syn": True, "ack": True}},  # Doesn't say who sent the SYN
    {"src_port": 8000, "tcp": {"tcp_flags_ts": ["02"]}},
    {"src_port": 8000, "event_type": "netflow", "tcp": {"tcp_flags": "12", "syn": True, "ack": True}},
    {"src_port": 8000, "event_type": "fileinfo"},
    {"src_port": 53, "proto": "UDP"},  # DNS answers, or a UDP scan sent from port 53
    {"dest_ip": None, **SYN},
    {"dest_ip": "not-an-address", **SYN},
    {"dest_ip": ["10.0.0.5"], **SYN},
])
def test_unclear_traffic_to_many_ports_is_reported_but_never_high(extra):
    found = port_scans(ThreatDetector(Config()), range(40000, 40100), **extra)
    assert [t.severity for t in found] == ["MEDIUM"]


def test_scan_spread_over_many_hosts_is_not_high():
    """Many clients behind one address reach many ports, but on many hosts."""
    det = ThreatDetector(Config())
    events = [event("192.0.2.1", 6000 + i, i * 0.5, dest_ip=f"198.51.100.{i}", **SYN) for i in range(100)]
    assert [t.severity for t in map(det.detect, events) if t and t.event_type == "port_scan"] == ["MEDIUM"]


def test_clients_of_one_service_are_not_a_port_scan():
    det = ThreatDetector(Config())
    events = [event("192.0.2.1", 443, i * 0.5, src_port=40000 + i, **SYN) for i in range(100)]
    assert not [t for t in map(det.detect, events) if t and t.event_type == "port_scan"]


@pytest.mark.parametrize("extra", [
    {"src_port": 54321, **SYN},  # Scanners often send every probe from one port
    {"src_port": 443, **SYN},  # A service port as the source doesn't hide a scan
    {"tcp": {"tcp_flags_ts": "1b"}},  # Ports that were open and answered
])
def test_connection_attempts_to_one_host_are_a_high_scan(extra):
    assert "HIGH" in [t.severity for t in port_scans(ThreatDetector(Config()), range(2000, 2100), **extra)]


def test_one_host_written_two_ways_is_one_host():
    det = ThreatDetector(Config())
    found = []
    for i in range(60):
        dest = "2001:db8::5" if i % 2 else "2001:0db8:0:0::5"
        found += port_scans(det, [2000 + i], start=i * 0.5, dest_ip=dest, **SYN)
    assert "HIGH" in [t.severity for t in found]


def test_scan_tracking_is_bounded_per_source():
    det = ThreatDetector(Config())
    for i in range(2000):
        det.detect(event("203.0.113.32", 1000 + i, i * 0.001, dest_ip=f"10.2.{i // 250}.{i % 250}", **SYN))
    assert 0 < len(det.ip_activity["203.0.113.32"]["targets"]) <= det.MAX_SCAN_TARGETS


def test_malformed_destination_does_not_hide_the_next_alert():
    for bad in ({"dest_ip": ["10.0.0.5"]}, {"dest_ip": {}}):
        det = ThreatDetector(Config())
        first = det.detect(event("203.0.113.22", 80, 0, "alert", alert={"signature": "x", "severity": 1}, **bad))
        assert first is not None and first.dest_ip is None  # Kept, without the unusable address
    det = ThreatDetector(Config())
    with pytest.raises(TypeError):
        det.detect(alert("203.0.113.22", 0, [1]))
    assert det.detect(alert("203.0.113.22", 5, 1)).severity == "HIGH"


def test_out_of_order_events_are_not_a_burst():
    """Rotated logs can be read newest first; hours-apart events are not one scan."""
    for tenth, expected in ((10, 1), (-7200, 0)):
        det = ThreatDetector(Config())
        port_scans(det, range(3000, 3009))
        assert len(port_scans(det, [3009], start=tenth)) == expected

    for last, expected in ((1, 1), (-7200, 0)):
        det = ThreatDetector(Config())
        for i in range(99):
            det.detect(event("203.0.113.31", 80, i * 0.01))
        threat = det.detect(event("203.0.113.31", 80, last))
        assert (threat is not None) == bool(expected)


def test_one_late_event_does_not_hide_a_scan_or_a_burst():
    """Suricata can log one old flow in the middle of newer ones."""
    for extra in ({}, {"tcp": {"tcp_flags_ts": "02"}}):
        config = Config()
        config.PORT_SCAN_THRESHOLD, config.PORT_SCAN_WINDOW_SECONDS = 50, 10
        det = ThreatDetector(config)
        found = [det.detect(event("203.0.113.40", 30000 + i, 0, **extra)) for i in range(48)]
        found.append(det.detect(event("203.0.113.40", 31000, -3600, **extra)))
        found += [det.detect(event("203.0.113.40", 30048 + i, 1, **extra)) for i in range(2)]
        assert [(t.event_type, t.severity) for t in found if t] == [("port_scan", "HIGH" if extra else "MEDIUM")]
        assert "50 different ports" in found[-1].description

    det = ThreatDetector(Config())
    found = [det.detect(event("203.0.113.41", 80, late)) for late in [0] * 99 + [-3600, 1]]
    assert [t.event_type for t in found if t] == ["unusual_traffic"] and found[-1] is not None
    assert "100 connections" in found[-1].description


def test_a_late_repeat_does_not_make_newer_activity_look_old():
    """The same connection or port, logged again with an earlier time."""
    det = ThreatDetector(Config())
    times = [(i, 12) for i in range(98)] + [(1, 0), (200, 13), (201, 13)]
    found = [det.detect(event("203.0.113.42", 443, late, flow_id=flow)) for flow, late in times]
    assert found[-1] is not None and found[-1].event_type == "unusual_traffic"

    for extra in ({}, {"tcp": {"tcp_flags_ts": "02"}}):
        config = Config()
        config.PORT_SCAN_THRESHOLD, config.PORT_SCAN_WINDOW_SECONDS = 50, 10
        det = ThreatDetector(config)
        times = [(i, 12) for i in range(48)] + [(1, 5), (48, 16), (49, 16)]
        found = [det.detect(event("203.0.113.43", 30000 + port, late, **extra)) for port, late in times]
        assert found[-1] is not None and "50 different ports" in found[-1].description


def test_ports_spread_over_two_windows_are_not_one_large_scan():
    """Read out of order: 25 ports a minute after the other 25 never makes 50 within one window."""
    config = Config()
    config.PORT_SCAN_THRESHOLD, config.PORT_SCAN_WINDOW_SECONDS = 10, 60
    for later, severities in ((61, {"MEDIUM"}), (50, {"MEDIUM", "HIGH"})):
        det = ThreatDetector(config)
        times = [(p, later) for p in range(1, 26)] + [(p, 0) for p in range(26, 50)] + [(50, 2)]
        found = [det.detect(event("203.0.113.44", 30000 + p, late, tcp={"tcp_flags_ts": "02"})) for p, late in times]
        assert {t.severity for t in found if t and t.event_type == "port_scan"} == severities


def test_blocked_alert_does_not_hide_an_allowed_one():
    det = ThreatDetector(Config())
    blocked = det.detect(alert("203.0.113.21", 0, 1, "ET EXPLOIT x", signature_id=2001, action="blocked"))
    assert blocked.severity == "LOW"
    allowed = det.detect(alert("203.0.113.21", 60, 1, "ET EXPLOIT x", signature_id=2001, action="allowed"))
    assert allowed is not None and allowed.severity == "HIGH"
    assert det.detect(alert("203.0.113.21", 70, 1, "ET EXPLOIT x", signature_id=2001, action="allowed")) is None


def test_damaged_ip_list_is_not_overwritten(tmp_path, monkeypatch):
    monkeypatch.setattr("autodefender.ip_manager.RELOAD_CHECK_INTERVAL", 0)
    path = tmp_path / "ips.json"
    ips = IPManager(str(path))
    ips.add_whitelist("192.0.2.7")
    damaged = path.read_text().replace('"192.0.2.7"', '"192.0.2.7",')  # Trailing comma from a hand edit
    path.write_text(damaged)

    assert ips.is_whitelisted("192.0.2.7")  # A running monitor keeps the last good lists
    for manager in (ips, IPManager(str(path))):
        with pytest.raises(IPListError):
            manager.add_blacklist("203.0.113.9")
        assert path.read_text() == damaged

    path.write_text(damaged.replace('",', '"'))  # Repaired: edits work again
    assert ips.add_blacklist("203.0.113.9")
    assert IPManager(str(path)).get_whitelist() == ["192.0.2.7"]


@pytest.mark.parametrize("content", [
    '{"whitelist": [["192.0.2.7"]]}', '{"whitelist": ["192.0.2.0/24"]}', '{"whitelist": [], "blacklist": [null]}',
    '{"whitelist": "192.0.2.7", "blacklist": []}', '{"whitelist": [], "blacklist": {}}', '["192.0.2.7"]', "", "{"])
def test_wrongly_shaped_ip_list_is_refused(tmp_path, content):
    path = tmp_path / "ips.json"
    path.write_text(content)
    ips = IPManager(str(path))
    assert ips.problem()
    with pytest.raises(IPListError):
        ips.add_blacklist("203.0.113.9")
    assert path.read_text() == content
    path.write_text('{"whitelist": ["192.0.2.7"]}')  # A missing list has always meant an empty one
    assert ips.problem() is None and ips.is_whitelisted("192.0.2.7")


def test_interrupted_save_keeps_the_old_ip_lists(tmp_path, monkeypatch):
    path = tmp_path / "ips.json"
    ips = IPManager(str(path))
    ips.add_whitelist("192.0.2.7")
    before = path.read_text()
    real_open = open

    def full_disk(file, mode="r", *args, **kwargs):
        handle = real_open(file, mode, *args, **kwargs)
        if "w" in mode:
            handle.close()  # The file was opened (and emptied), then nothing more could be written
            raise OSError("disk full")
        return handle

    monkeypatch.setattr("builtins.open", full_disk)
    with pytest.raises(IPListError):
        ips.add_whitelist("192.0.2.8")
    monkeypatch.undo()
    assert path.read_text() == before
    assert ips.add_whitelist("192.0.2.8")
    assert IPManager(str(path)).get_whitelist() == ["192.0.2.7", "192.0.2.8"]
    assert not list(tmp_path.glob("*.tmp"))


def test_one_bad_entry_keeps_the_last_good_lists(tmp_path, monkeypatch):
    monkeypatch.setattr("autodefender.ip_manager.RELOAD_CHECK_INTERVAL", 0)
    path = tmp_path / "ips.json"
    ips = IPManager(str(path))
    ips.add_whitelist("192.0.2.7")
    path.write_text('{"whitelist": ["192.0.2.8", "192.0.2.x"], "blacklist": []}')
    assert ips.is_whitelisted("192.0.2.7") and not ips.is_whitelisted("192.0.2.8")
    assert "192.0.2.x" in ips.problem()  # Says which entry to repair
    path.write_text('{"whitelist": ["192.0.2.8"], "blacklist": []}')
    assert ips.is_whitelisted("192.0.2.8") and ips.problem() is None


def test_ip_list_save_waits_for_a_reader(tmp_path, monkeypatch):
    """Windows refuses to replace a file while another process is reading it."""
    path = tmp_path / "ips.json"
    ips = IPManager(str(path))
    real_replace, calls = os.replace, []

    def replace(source, target):
        calls.append(target)
        if len(calls) == 1:
            raise PermissionError(errno.EACCES, "in use")
        real_replace(source, target)

    monkeypatch.setattr("autodefender.ip_manager.os.replace", replace)
    assert ips.add_whitelist("192.0.2.7")
    assert IPManager(str(path)).get_whitelist() == ["192.0.2.7"]


def test_ip_list_that_cannot_be_replaced_is_left_alone(tmp_path, monkeypatch):
    """A file mounted on its own into a container can't be swapped, and rewriting it in place could lose it."""
    path = tmp_path / "ips.json"
    ips = IPManager(str(path))
    ips.add_whitelist("192.0.2.7")
    before = path.read_text()

    def busy(source, target):
        raise OSError(errno.EBUSY, "Device or resource busy")

    with monkeypatch.context() as patch:
        patch.setattr("autodefender.ip_manager.os.replace", busy)
        with pytest.raises(IPListError, match="folder"):
            ips.add_whitelist("192.0.2.8")
    assert path.read_text() == before and not list(tmp_path.glob("*.tmp"))
    assert ips.add_whitelist("192.0.2.8")  # Control: a normal file can be edited


def test_links_to_one_ip_list_share_a_lock(tmp_path, monkeypatch):
    monkeypatch.setattr("autodefender.ip_manager.LOCK_TIMEOUT_SECONDS", 0)
    path = tmp_path / "ips.json"
    IPManager(str(path))
    links = [tmp_path / "console.json", tmp_path / "cli.json"]
    for link in links:
        try:
            link.symlink_to(path)
        except OSError:
            pytest.skip("this account can't create symbolic links")
    console, cli = (IPManager(str(link)) for link in links)
    real_save, refused = console._save_lists, []

    def save_after_another_edit(whitelist, blacklist):
        try:
            cli.add_whitelist("192.0.2.8")
        except IPListError:
            refused.append("192.0.2.8")
        real_save(whitelist, blacklist)

    monkeypatch.setattr(console, "_save_lists", save_after_another_edit)
    console.add_whitelist("192.0.2.7")
    for ip in refused:
        assert cli.add_whitelist(ip)
    assert IPManager(str(path)).get_whitelist() == ["192.0.2.7", "192.0.2.8"]
    assert all(link.is_symlink() for link in links)


def test_simultaneous_ip_list_edits_are_both_kept(tmp_path, monkeypatch):
    """The CLI tries to save between the console's read and its save."""
    monkeypatch.setattr("autodefender.ip_manager.LOCK_TIMEOUT_SECONDS", 0, raising=False)  # Give up at once
    path = tmp_path / "ips.json"
    console, cli = IPManager(str(path)), IPManager(str(path))
    real_save, refused = console._save_lists, []

    def save_after_another_edit(whitelist, blacklist):
        try:
            cli.add_whitelist("192.0.2.8")
        except IPListError:
            refused.append("192.0.2.8")
        real_save(whitelist, blacklist)

    monkeypatch.setattr(console, "_save_lists", save_after_another_edit)
    console.add_whitelist("192.0.2.7")
    for ip in refused:  # An edit that couldn't be made says so, and works when tried again
        assert cli.add_whitelist(ip)
    assert IPManager(str(path)).get_whitelist() == ["192.0.2.7", "192.0.2.8"]


def test_failed_ip_list_save_is_reported(tmp_path, monkeypatch, capsys):
    ips = IPManager(str(tmp_path / "missing" / "ips.json"))  # The folder doesn't exist, so saving fails
    with pytest.raises(IPListError):
        ips.add_whitelist("192.0.2.7")
    assert not ips.is_whitelisted("192.0.2.7")

    import main
    monkeypatch.setattr("sys.argv", ["main.py", "--whitelist", "192.0.2.7"])
    for folder, code, text in (("missing", 1, "Error"), (".", 0, "[OK]")):
        monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(tmp_path / folder / "ips.json"))
        try:
            main.main()
            result = 0
        except SystemExit as exc:
            result = exc.code or 0
        output = capsys.readouterr().out
        assert result == code and text in output
        assert ("[OK]" in output) == (code == 0)


def test_list_ips_reports_a_damaged_file(tmp_path, monkeypatch, capsys):
    import main
    path = tmp_path / "ips.json"
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(path))
    monkeypatch.setattr("sys.argv", ["main.py", "--list-ips"])
    for content, code in (('{"whitelist": ["192.0.2.7"], "blacklist": []}', 0), ('{"whitelist": "192.0.2.7"}', 1)):
        path.write_text(content)
        with pytest.raises(SystemExit) as stop:
            main.main()
        assert (stop.value.code or 0) == code
        assert ("Error" in capsys.readouterr().out) == bool(code)


def test_existing_ip_list_file_still_loads(tmp_path):
    path = tmp_path / "ips.json"
    path.write_text('{\n  "whitelist": [\n    "192.0.2.7"\n  ],\n  "blacklist": [\n    "203.0.113.9"\n  ]\n}')
    ips = IPManager(str(path))
    assert ips.get_whitelist() == ["192.0.2.7"] and ips.get_blacklist() == ["203.0.113.9"]


OWN, OUTSIDE = "10.0.0.5", "203.0.113.9"


def one_alert(src, dest, config=None, ip_manager=None, sides=None, **fields):
    """Detect one priority 1 alert and return (threat, its recommended action types)."""
    details = {"signature": "ET TEST", "severity": 1, **(sides or {})}
    threat = ThreatDetector(config or Config(), ip_manager=ip_manager).detect(
        event(src, 80, 0, "alert", dest_ip=dest, src_port=40000, alert=details, **fields))
    return threat, [a.action_type for a in ActionEngine(Config()).recommend_actions(threat)] if threat else []


def named(attacker, victim):
    """What Suricata adds to an alert when its rule has the "target" keyword."""
    return {"source": {"ip": attacker, "port": 1}, "target": {"ip": victim, "port": 2}}


@pytest.mark.parametrize("src, dest, fields", [
    (OUTSIDE, OWN, {"direction": "to_client"}),  # An ordinary server's answer
    (OWN, OUTSIDE, {"direction": "to_client"}),  # Your server's answer to its attacker
    (OWN, OUTSIDE, {"direction": "to_server"}),  # Your infected machine calling out
    (OWN, OUTSIDE, {"direction": "to_server", "sides": named(OWN, OUTSIDE)}),
    (OUTSIDE, OWN, {}),  # Suricata 6 doesn't log the direction
    (OUTSIDE, OWN, {"direction": ["to_server"]}),
    (OUTSIDE, OWN, {"sides": named("198.51.100.1", "198.51.100.2")}),
])
def test_unclear_attacker_is_reported_but_not_blocked(src, dest, fields):
    threat, actions = one_alert(src, dest, **fields)
    assert (threat.source_ip, threat.severity) == (src, "HIGH")
    assert threat.metadata["attacker_unclear"]
    assert actions == ["ALERT", "LOG"]


@pytest.mark.parametrize("src, dest, fields, attacker", [
    (OUTSIDE, OWN, {"direction": "to_server"}, OUTSIDE),
    ("10.0.0.8", OWN, {"direction": "to_server"}, "10.0.0.8"),  # From inside your own network
    (OUTSIDE, OWN, {"direction": "to_client", "sides": named(OUTSIDE, OWN)}, OUTSIDE),
    (OWN, OUTSIDE, {"direction": "to_client", "sides": named(OUTSIDE, OWN)}, OUTSIDE),
])
def test_clear_attacker_can_be_blocked(src, dest, fields, attacker):
    threat, actions = one_alert(src, dest, **fields)
    assert threat.source_ip == attacker and not threat.metadata
    assert "SURICATA_DROP_RULE" in actions


def test_alert_on_a_trusted_servers_answer_still_names_the_attacker(tmp_path):
    ips = IPManager(str(tmp_path / "ips.json"))
    ips.add_whitelist(OWN)
    threat, _ = one_alert(OWN, OUTSIDE, ip_manager=ips, direction="to_client", sides=named(OUTSIDE, OWN))
    assert (threat.source_ip, threat.dest_ip, threat.dest_port) == (OUTSIDE, OWN, 40000)
    ips.add_whitelist(OUTSIDE)
    ips._reload_if_stale(force=True)
    assert one_alert(OWN, OUTSIDE, ip_manager=ips, sides=named(OUTSIDE, OWN))[0] is None  # Control


def test_blacklisted_source_can_be_blocked_whatever_the_direction(tmp_path):
    ips = IPManager(str(tmp_path / "ips.json"))
    ips.add_blacklist(OUTSIDE)
    assert "SURICATA_DROP_RULE" in one_alert(OUTSIDE, OWN, ip_manager=ips, direction="to_client")[1]


def test_own_public_addresses_can_be_configured():
    config = Config()
    assert "SURICATA_DROP_RULE" in one_alert(OUTSIDE, "198.51.100.1", config, direction="to_server")[1]
    config.HOME_NET = "203.0.113.0/24, 2001:db8::/32"
    assert "SURICATA_DROP_RULE" not in one_alert(OUTSIDE, "198.51.100.1", config, direction="to_server")[1]
    config.HOME_NET = "203.0.113.0/33"
    with pytest.raises(ValueError):
        ThreatDetector(config)


def test_playbooks_do_not_block_an_unclear_attacker(monkeypatch):
    steps = [Action(threat_id=0, action_type=kind, description="x", status="RECOMMENDED", timestamp=T0)
             for kind in ("SURICATA_DROP_RULE", "WEBHOOK_NOTIFY")]
    monkeypatch.setattr("autodefender.playbooks.PlaybookManager.generate_actions", lambda self, threat: list(steps))
    assert one_alert(OUTSIDE, OWN, direction="to_client")[1] == ["ALERT", "LOG", "WEBHOOK_NOTIFY"]
    assert one_alert(OUTSIDE, OWN, direction="to_server")[1].count("SURICATA_DROP_RULE") == 2


@pytest.mark.parametrize("flow_ids, burst", [([7] * 120, False), (range(120), True), ([None] * 120, True)])
def test_burst_counts_connections_not_events(flow_ids, burst):
    det = ThreatDetector(Config())
    found = [det.detect(event("203.0.113.13", 80, i * 0.05, "http", flow_id=flow))
             for i, flow in enumerate(flow_ids)]
    assert any(t and t.event_type == "unusual_traffic" for t in found) == burst


def test_source_blacklisted_during_the_cooldown_is_raised_again(tmp_path):
    ips = IPManager(str(tmp_path / "ips.json"))
    det = ThreatDetector(Config(), ip_manager=ips)
    assert det.detect(alert(OUTSIDE, 0, 3)).severity == "LOW"
    assert det.detect(alert(OUTSIDE, 1, 3)) is None  # Control: a plain repeat stays suppressed
    ips.add_blacklist(OUTSIDE)
    assert det.detect(alert(OUTSIDE, 2, 3)).severity == "HIGH"
    assert det.detect(alert(OUTSIDE, 3, 3)) is None


def test_ip_list_without_a_whitelist_is_refused(tmp_path):
    lists = tmp_path / "ips.json"
    ips = IPManager(str(lists))
    ips.add_whitelist(OWN)
    lists.write_text('{"blacklist": []}')
    assert "whitelist" in ips.problem() and ips.is_whitelisted(OWN)
    with pytest.raises(IPListError):
        ips.add_blacklist(OUTSIDE)
    lists.write_text('{"whitelist": ["10.0.0.5"]}')  # Control: a list written by hand may leave out the blacklist
    assert ips.problem() is None and ips.add_blacklist(OUTSIDE)


@pytest.mark.parametrize("src, dest, severity", [
    (OWN, OUTSIDE, "MEDIUM"), (OWN, "10.0.0.8", "HIGH"), (OUTSIDE, OWN, "HIGH")])
def test_own_machines_outgoing_connections_are_not_a_high_scan(src, dest, severity):
    det = ThreatDetector(Config())
    found = [det.detect(event(src, 40000 + i, i * 0.5, dest_ip=dest, tcp={"tcp_flags_ts": "02"})) for i in range(100)]
    assert [t.severity for t in found if t and t.event_type == "port_scan"][-1] == severity


def test_a_flood_from_one_source_does_not_slow_detection_down(monkeypatch):
    """Counts the table entries looked at, which grew with the square of the number of events."""
    looked_at = 0
    real_trim, real_count = ThreatDetector._not_older, ThreatDetector._around

    def counted(real):
        def wrapper(entries, *args):
            nonlocal looked_at
            looked_at += len(entries)
            return real(entries, *args)
        return staticmethod(wrapper)

    monkeypatch.setattr(ThreatDetector, "_not_older", counted(real_trim))
    monkeypatch.setattr(ThreatDetector, "_around", counted(real_count))
    det = ThreatDetector(Config())
    found = [det.detect(event("203.0.113.5", 80, i * 0.002, flow_id=i)) for i in range(4000)]
    assert [t.event_type for t in found if t] == ["unusual_traffic"]
    assert looked_at < 4000 * 20


def test_a_steady_low_rate_is_not_a_burst():
    """Old connections may stay in the table for a while, but never count."""
    det = ThreatDetector(Config())
    found = [det.detect(event("203.0.113.5", 80, i * 0.2, flow_id=i)) for i in range(1000)]
    assert not any(found)
    assert len(det.ip_activity["203.0.113.5"]["connections"]) <= 110


def test_an_absurd_timestamp_is_not_parsed(monkeypatch):
    from autodefender import parser as parser_module

    monkeypatch.setattr(parser_module.date_parser, "parse", lambda text: pytest.fail("parsed"))
    assert parser.extract_event_data({"timestamp": "1." * 200_000})["timestamp"] is None


@pytest.mark.parametrize("content, threats, unread", [
    (lambda text: text.encode(), 3, 0),
    (lambda text: text.encode("utf-8-sig"), 3, 0),
    (lambda text: text.encode("utf-16"), 3, 0),  # PowerShell's >
    (lambda text: gzip.compress(text.encode()), 0, None),
    (lambda text: b"[" + text.encode().replace(b"\n", b",") + b"{}]", 0, 1),
    (lambda text: text.encode() + b'{"timestamp": "2026', 3, 1),
    (lambda text: text.replace("ET POLICY test", "\\ud800", 1).encode(), 2, 1),
])
def test_a_log_that_was_not_fully_read_is_not_reported_as_clean(tmp_path, monkeypatch, content, threats, unread):
    import main
    line = json.dumps({"event_type": "alert", "src_ip": "203.0.113.%d", "dest_ip": "10.0.0.5", "timestamp": "%s",
                       "direction": "to_server", "alert": {"signature": "ET POLICY test", "severity": 1}})
    log = tmp_path / "eve.json"
    log.write_bytes(content("".join(line % (i, T0.isoformat()) + "\n" for i in range(3))))
    config = Config()
    config.db_path = str(tmp_path / "a.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    monkeypatch.setattr(main, "console", Console(file=io.StringIO(), width=300))
    main.analyze_mode(config, [str(log)])
    shown = main.console.file.getvalue()
    assert f"Threats Detected: {threats}" in shown
    assert ("not fully analyzed" in shown) is (unread != 0)
    assert "No threats were found in the analyzed paths" not in shown
    if unread is not None:
        assert f"Not Read: {unread} " in shown
    assert ("Files Analyzed: 1" in shown) is (threats > 0)


@pytest.mark.parametrize("entry", [
    "x", None, {"name": "a", "steps": ["LOG"]}, {"steps": [{"type": []}]}, {"conditions": {"keywords": [1]}}])
def test_a_malformed_playbook_does_not_remove_the_other_actions(tmp_path, monkeypatch, entry):
    path = tmp_path / "playbooks.json"
    path.write_text(json.dumps([entry, {"name": "good", "steps": [{"type": "LOG", "description": "note"}]}]))
    monkeypatch.setenv("AUTODEFENDER_PLAYBOOKS", str(path))
    threat = ThreatDetector(Config()).detect(
        event("203.0.113.5", 80, 0, "alert", direction="to_server", alert={"signature": "ET TEST", "severity": 1}))
    actions = ActionEngine(Config()).recommend_actions(threat)
    assert actions[0].action_type == "SURICATA_DROP_RULE"
    assert actions[-1].description == "[good] note"


def test_threat_descriptions_have_no_terminal_control_codes():
    threat = ThreatDetector(Config()).detect(alert("203.0.113.5", 0, 1, "x\x1b[2J\x9b8m y"))
    assert threat.description == "Suricata Alert: x [2J 8m y (Category: misc)"
