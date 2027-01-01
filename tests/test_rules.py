"""Suricata rule safety, active blocks, unblocking, and expiry."""

import copy
import io
import json
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from rich.console import Console

from autodefender.ai_explainer import AIExplainer
from autodefender import suricata_manager
from autodefender.approval_handler import ApprovalHandler
from autodefender.config import Config
from autodefender.ip_manager import IPListError, IPManager
from autodefender.models import Action, Threat
from autodefender.monitor import RealTimeMonitor
from autodefender.suricata_manager import SuricataManager, build_drop_rule, parse_drop_rule

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def threat(ip, description="Suricata Alert: ET SCAN test"):
    return Threat(timestamp=T0, source_ip=ip, dest_ip="10.0.0.1", dest_port=22, event_type="alert",
                  severity="HIGH", description=description, raw_event={}, id=1)


@pytest.fixture
def manager(tmp_path):
    config = Config()
    config.SURICATA_ENABLED = True
    config.SURICATA_RULES_DIR = str(tmp_path / "rules")
    config.SURICATA_DRY_RUN = False
    ips = IPManager(str(tmp_path / "ips.json"))
    ips.add_whitelist("192.0.2.7")
    return SuricataManager(config, ip_manager=ips)


def rule_monitor(tmp_path, ip_manager=None, **settings):
    """A monitor that can write rules, without watching its (empty) log."""
    log = tmp_path / "eve.json"
    log.write_text("")
    config = Config()
    config.db_path = str(tmp_path / "m.db")
    config.ollama_endpoint = "http://127.0.0.1:9"
    config.SURICATA_ENABLED = True
    config.SURICATA_RULES_DIR = str(tmp_path / "rules")
    config.SURICATA_DRY_RUN = False
    for name, value in settings.items():
        setattr(config, name, value)
    monitor = RealTimeMonitor(str(log), config, ip_manager=ip_manager)
    monitor.running = True
    return monitor


def drop_action(monitor, ip, rule_ip=None):
    """Store a threat from `ip` with a pending rule that blocks `rule_ip` (default: the same address)."""
    threat_id = monitor.database.add_threat(threat(ip))
    action = Action(threat_id=threat_id, action_type="SURICATA_DROP_RULE", status="RECOMMENDED", timestamp=T0,
                    description=build_drop_rule(rule_ip or ip, "test"))
    action.id = monitor.database.add_action(action)
    return action


@pytest.mark.parametrize("rule, expected", [
    ('drop ip 203.0.113.5 any -> any any (msg:"ok"; sid:5; rev:1;)', True),
    ('drop ip any any -> any any (msg:"203.0.113.5"; sid:5; rev:1;)', False),
    ('drop ip 198.51.100.9 any -> any any (msg:"x"; sid:1; rev:1;)', False),
    ('drop ip 203.0.113.5 any -> any any (msg:"x"; sid:1; rev:1;)\npass ip any any -> any any (msg:"y"; sid:2; rev:1;)', False),
    ('pass ip 203.0.113.5 any -> any any (msg:"x"; sid:1; rev:1;)', False),
    ('drop ip 203.0.113.5 any -> any any (msg:"x"; sid:1; rev:1; threshold: type limit;)', False),
    ('drop ip 203.0.113.0/24 any -> any any (msg:"x"; sid:1; rev:1;)', False),
])
def test_ai_rules_must_block_exactly_the_threat_ip(rule, expected):
    explainer = AIExplainer.__new__(AIExplainer)
    assert explainer._validate_ai_rule(rule, threat("203.0.113.5")) is expected


def test_fallback_rule_is_safe():
    explainer = AIExplainer.__new__(AIExplainer)
    assert explainer._fallback_suricata_rule(threat(None)) is None
    assert explainer._fallback_suricata_rule(threat("127.0.0.1")) is None
    hostile = 'x"; sid:1;)\npass ip any any -> any any (msg:"y' + "\\"
    rule = explainer._fallback_suricata_rule(threat("203.0.113.5", hostile))
    assert parse_drop_rule(rule) and "\n" not in rule


def test_unique_sids_whitelist_and_backup_pruning(manager):
    for i in range(13):
        assert manager.add_custom_rule(build_drop_rule(f"203.0.113.{100 + i}", "test"))
    sids = [b["sid"] for b in manager.list_blocks()]
    assert len(sids) == len(set(sids)) == 13
    assert not manager.add_custom_rule(build_drop_rule("192.0.2.7", "whitelisted"))
    backups = list(manager.rules_dir.glob("*.backup.*"))
    assert len(backups) <= 10


def test_same_ip_is_blocked_once(manager):
    assert manager.add_custom_rule(build_drop_rule("203.0.113.50", "a"))
    assert manager.add_custom_rule(build_drop_rule("203.0.113.50", "b"))
    assert len(manager.list_blocks()) == 1


def test_unblock_removes_only_that_rule(manager):
    manager.custom_rules_file.write_text("# operator comment\nalert ip any any -> any any (msg:\"keep\"; sid:1; rev:1;)\n")
    manager.add_custom_rule(build_drop_rule("203.0.113.60", "a"))
    manager.add_custom_rule(build_drop_rule("203.0.113.61", "b"))
    assert manager.unblock_ip("203.0.113.60")
    content = manager.custom_rules_file.read_text()
    assert "203.0.113.60" not in content and "203.0.113.61" in content
    assert "# operator comment" in content and 'msg:"keep"' in content
    assert not manager.unblock_ip("203.0.113.60")


def test_blocks_expire(manager):
    manager.config.BLOCK_DURATION_HOURS = 2
    manager.add_custom_rule(build_drop_rule("203.0.113.70", "temporary"))
    manager.config.BLOCK_DURATION_HOURS = 0
    manager.add_custom_rule(build_drop_rule("203.0.113.71", "permanent"))
    blocks = {b["ip"]: b for b in manager.list_blocks()}
    assert blocks["203.0.113.70"]["expires"] and blocks["203.0.113.71"]["expires"] is None
    assert manager.expire_blocks(datetime.now(timezone.utc) + timedelta(hours=1)) == 0
    assert manager.expire_blocks(datetime.now(timezone.utc) + timedelta(hours=3)) == 1
    assert [b["ip"] for b in manager.list_blocks()] == ["203.0.113.71"]


def test_dry_run_writes_nothing(manager):
    manager.config.SURICATA_DRY_RUN = True
    assert manager.add_custom_rule(build_drop_rule("203.0.113.80", "dry"))
    assert manager.list_blocks() == []


def test_reload_without_suricatasc(manager, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    ok, message = manager.reload_rules()
    assert not ok and "not installed" in message


def test_same_second_backups_are_unique(manager):
    manager.add_custom_rule(build_drop_rule("203.0.113.81", "first"))
    names = [manager.backup_rules_file().name for _ in range(3)]
    assert len(set(names)) == 3


def test_two_managers_do_not_reuse_sids(tmp_path):
    config = Config()
    config.SURICATA_ENABLED = True
    config.SURICATA_RULES_DIR = str(tmp_path / "rules")
    config.SURICATA_DRY_RUN = False
    first = SuricataManager(config)
    second = SuricataManager(config)
    errors = []

    def write(manager, offset):
        try:
            for i in range(8):
                manager.add_custom_rule(build_drop_rule(f"198.51.100.{offset + i}", "race"))
        except Exception as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=write, args=(first, 1)),
        threading.Thread(target=write, args=(second, 20)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    sids = [block["sid"] for block in first.list_blocks()]
    assert len(sids) == len(set(sids)) == 16


def test_failed_expiry_record_does_not_leave_a_permanent_rule(manager, monkeypatch):
    manager.config.BLOCK_DURATION_HOURS = 1
    real = manager._save_blocks

    def fail(blocks):
        raise OSError("disk full")

    monkeypatch.setattr(manager, "_save_blocks", fail)
    assert not manager.add_custom_rule(build_drop_rule("203.0.113.90", "timed"))
    assert manager.custom_rules_file.read_text() == ""
    monkeypatch.setattr(manager, "_save_blocks", real)
    assert manager.add_custom_rule(build_drop_rule("203.0.113.90", "timed"))
    assert manager.find_block("203.0.113.90")["expires"]


def test_damaged_expiry_records_are_not_overwritten(manager):
    manager.config.BLOCK_DURATION_HOURS = 1
    for i in range(2):
        assert manager.add_custom_rule(build_drop_rule(f"203.0.113.{91 + i}", "timed"))
    damaged = manager.blocks_file.read_text()[:-1]
    manager.blocks_file.write_text(damaged)
    assert not manager.add_custom_rule(build_drop_rule("203.0.113.93", "timed"))
    assert manager.unblock_ip("203.0.113.91")  # Lifting a block never waits for a repair
    assert manager.blocks_file.read_text() == damaged

    manager.blocks_file.write_text(damaged + "}")
    assert manager.add_custom_rule(build_drop_rule("203.0.113.93", "timed"))
    assert all(b["expires"] for b in manager.list_blocks())


def test_health_check_keeps_the_reload_warning(manager, monkeypatch):
    assert not manager.needs_restart()
    manager.add_custom_rule(build_drop_rule("203.0.113.94", "new"))
    manager.check_health()
    assert manager.needs_restart()
    monkeypatch.setattr("shutil.which", lambda name: "suricatasc")
    monkeypatch.setattr("autodefender.suricata_manager.subprocess.run",
                        lambda *a, **k: SimpleNamespace(stdout='{"return": "OK"}', stderr="", returncode=0))
    assert manager.reload_rules()[0] and not manager.needs_restart()


@pytest.mark.parametrize("auto", [True, False])
def test_nothing_is_blocked_while_the_ip_lists_are_unreadable(tmp_path, auto):
    lists = tmp_path / "ips.json"
    lists.write_text('{"whitelist": "192.0.2.7", "blacklist": []}')
    monitor = rule_monitor(tmp_path, ip_manager=IPManager(str(lists)), AUTO_APPROVE_SURICATA=auto)

    def approve(ip):
        """Approve a new rule the way the monitor would, and return the resulting status."""
        action = drop_action(monitor, ip)
        if auto:
            monitor._process_suricata_actions(threat(ip), [action], use_ai=False)
        else:
            monitor.approve_suricata_action(action)
        return next(a.status for a in monitor.database.get_actions() if a.id == action.id)

    try:
        assert approve("192.0.2.7") == "RECOMMENDED"  # Can be decided after the repair
        assert approve("203.0.113.5") == "RECOMMENDED"
        assert not monitor.suricata_manager.add_custom_rule(build_drop_rule("192.0.2.7", "test"))
        assert monitor.suricata_manager.list_blocks() == []

        lists.write_text('{"whitelist": ["192.0.2.7"], "blacklist": []}')
        assert approve("192.0.2.7") == "FAILED"
        assert approve("203.0.113.5") == "EXECUTED"
        assert [b["ip"] for b in monitor.suricata_manager.list_blocks()] == ["203.0.113.5"]
    finally:
        monitor.stop()


@pytest.mark.parametrize("clear", [True, False])
def test_only_a_clear_port_scan_is_blocked_automatically(tmp_path, clear):
    """Auto-approval on and dry run off: a busy server's answers must stay a decision for a person."""
    monitor = rule_monitor(tmp_path, AUTO_APPROVE_SURICATA=True)
    monitor._submit_ai_task = lambda func, *args: func(*args) or True  # Run queued work right away
    try:
        for i in range(100):
            monitor._process_event(json.dumps({
                "timestamp": (T0 + timedelta(seconds=i * 0.5)).isoformat(), "event_type": "flow", "proto": "TCP",
                "src_ip": "203.0.113.5", "src_port": 8000, "dest_ip": "10.0.0.5", "dest_port": 40000 + i,
                "tcp": {"tcp_flags": "1b", "tcp_flags_ts": "02" if clear else "18", "syn": True, "ack": True}}))
        blocked = [b["ip"] for b in monitor.suricata_manager.list_blocks()]
        assert blocked == (["203.0.113.5"] if clear else [])
        assert "port_scan" in {t.event_type for t in monitor.database.get_threats()}
        if not clear:
            assert {a.status for a in monitor.database.get_actions()} == {"RECOMMENDED"}
    finally:
        monitor.stop()


@pytest.mark.parametrize("trusted, blocked", [("203.0.113.5", False), ("203.0.113.6", True)])
def test_address_trusted_while_an_approval_waits_is_not_blocked(manager, trusted, blocked):
    other_process = IPManager(str(manager.ip_manager.config_path))
    real_access = manager._exclusive_rules_access

    @contextmanager
    def access_after_a_wait():
        with real_access():
            other_process.add_whitelist(trusted)
            yield

    manager._exclusive_rules_access = access_after_a_wait
    assert manager.add_custom_rule(build_drop_rule("203.0.113.5", "test")) == blocked
    assert bool(manager.list_blocks()) == blocked


def test_ip_lists_cannot_change_while_a_rule_is_written(manager, monkeypatch):
    monkeypatch.setattr("autodefender.ip_manager.LOCK_TIMEOUT_SECONDS", 0)
    other_process = IPManager(str(manager.ip_manager.config_path))
    real_save, refused = manager._save_blocks, []

    def save_during_an_edit(blocks):
        try:
            other_process.add_whitelist("203.0.113.5")
        except IPListError:
            refused.append(True)
        real_save(blocks)

    monkeypatch.setattr(manager, "_save_blocks", save_during_an_edit)
    assert manager.add_custom_rule(build_drop_rule("203.0.113.5", "test"))
    assert refused == [True]
    assert other_process.add_whitelist("203.0.113.5")  # Control: free again afterwards


@pytest.mark.parametrize("record", [
    None, [], "x", {}, {"expires": 5}, {"expires": "soon"}, {"expires": None, "created": 5}])
def test_one_damaged_expiry_record_does_not_affect_other_blocks(manager, record):
    manager.config.BLOCK_DURATION_HOURS = 1
    for last in (90, 91, 92):
        assert manager.add_custom_rule(build_drop_rule(f"203.0.113.{last}", "timed"))
    records = json.loads(manager.blocks_file.read_text())
    records["9000001"] = record
    manager.blocks_file.write_text(json.dumps(records))

    assert [(b["ip"][-2:], bool(b["expires"]), b["damaged"]) for b in manager.list_blocks()] == [
        ("90", False, True), ("91", True, False), ("92", True, False)]
    assert manager.add_custom_rule(build_drop_rule("203.0.113.93", "timed"))
    assert json.loads(manager.blocks_file.read_text())["9000001"] == record  # Kept for a repair
    assert manager.unblock_ip("203.0.113.91")
    assert manager.expire_blocks(datetime.now(timezone.utc) + timedelta(hours=2)) == 2
    assert [b["ip"] for b in manager.list_blocks()] == ["203.0.113.90"]
    assert manager.unblock_ip("203.0.113.90") and manager.list_blocks() == []


def test_expiry_without_a_time_zone_is_utc(manager):
    manager.config.BLOCK_DURATION_HOURS = 1
    manager.add_custom_rule(build_drop_rule("203.0.113.90", "timed"))
    records = json.loads(manager.blocks_file.read_text())
    records["9000001"]["expires"] = "2026-01-01T02:00:00"
    manager.blocks_file.write_text(json.dumps(records))
    assert manager.expire_blocks(T0 + timedelta(hours=1)) == 0
    assert manager.expire_blocks(T0 + timedelta(hours=3)) == 1


def test_approval_needs_a_rule_for_the_threats_own_ip(tmp_path):
    monitor = rule_monitor(tmp_path)
    try:
        wrong = drop_action(monitor, "203.0.113.5", rule_ip="198.51.100.9")
        orphan = drop_action(monitor, "203.0.113.5")
        orphan.threat_id = None
        good = drop_action(monitor, "203.0.113.5")
        assert [monitor.approve_suricata_action(a) for a in (wrong, orphan, good)] == [False, False, True]
        assert [b["ip"] for b in monitor.suricata_manager.list_blocks()] == ["203.0.113.5"]
    finally:
        monitor.stop()


def test_prompt_says_when_an_approved_rule_was_not_applied(monkeypatch):
    monkeypatch.setattr("autodefender.approval_handler.Confirm.ask", lambda *a, **k: True)
    action = Action(threat_id=1, action_type="SURICATA_DROP_RULE", description="x", status="RECOMMENDED", timestamp=T0)
    for applied in (True, False):
        console = Console(record=True, width=200, file=io.StringIO())
        handler = ApprovalHandler(console)
        handler.set_approval_callback(lambda a, applied=applied: applied)
        assert handler.prompt_approval(action)
        assert ("not applied" in console.export_text()) == (not applied)


@pytest.mark.parametrize("auto", [True, False])
@pytest.mark.parametrize("dry_run, expected", [(True, "DRY_RUN"), (False, "EXECUTED")])
def test_dry_run_approval_is_not_recorded_as_executed(tmp_path, auto, dry_run, expected):
    monitor = rule_monitor(tmp_path, SURICATA_DRY_RUN=dry_run, AUTO_APPROVE_SURICATA=auto)
    try:
        action = drop_action(monitor, "203.0.113.5")
        if auto:
            monitor._process_suricata_actions(threat("203.0.113.5"), [action], use_ai=False)
        else:
            assert monitor.approve_suricata_action(action)
        stored = monitor.database.get_actions()[0]
        assert stored.status == expected
        assert (stored.executed_at is None) == dry_run
        assert len(monitor.suricata_manager.list_blocks()) == (0 if dry_run else 1)
    finally:
        monitor.stop()


def test_existing_rule_files_still_work(tmp_path):
    """Files as earlier versions wrote them: one timed block and one without a tracking record."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "autodefender_custom.rules").write_text(
        'drop ip 203.0.113.70 any -> any any (msg:"timed"; sid:9000001; rev:1;)\n'
        'drop ip 203.0.113.71 any -> any any (msg:"untracked"; sid:9000002; rev:1;)\n')
    (rules / "autodefender_blocks.json").write_text(
        '{\n  "9000001": {\n    "ip": "203.0.113.70",\n    "created": "2026-01-01T00:00:00+00:00",\n'
        '    "expires": "2026-01-01T02:00:00+00:00"\n  }\n}')
    config = Config()
    config.SURICATA_ENABLED = True
    config.SURICATA_RULES_DIR = str(rules)
    config.SURICATA_DRY_RUN = False
    manager = SuricataManager(config)
    assert [b["expires"] for b in manager.list_blocks()] == ["2026-01-01T02:00:00+00:00", None]
    assert manager.add_custom_rule(build_drop_rule("203.0.113.72", "new"))
    assert manager.expire_blocks(T0 + timedelta(hours=3)) == 1
    assert [b["sid"] for b in manager.list_blocks()] == [9000002, 9000003]


@pytest.mark.parametrize("rule_ip, blocked", [("198.51.100.9", False), ("203.0.113.5", True)])
def test_automatic_approval_needs_a_rule_for_the_threats_own_ip(tmp_path, monkeypatch, rule_ip, blocked):
    monitor = rule_monitor(tmp_path, AUTO_APPROVE_SURICATA=True)
    monkeypatch.setattr(monitor.ai_explainer, "suggest_suricata_rule", lambda threat: build_drop_rule(rule_ip, "x"))
    try:
        action = drop_action(monitor, "203.0.113.5")
        monitor._process_suricata_actions(threat("203.0.113.5"), [action], use_ai=True)
        assert bool(monitor.suricata_manager.list_blocks()) == blocked
        assert monitor.database.get_actions()[0].status == ("EXECUTED" if blocked else "FAILED")
    finally:
        monitor.stop()


@pytest.mark.parametrize("ending", ["", "\n"])
@pytest.mark.parametrize("last_line", ["# note", build_drop_rule("203.0.113.1", "old", 9000001)])
def test_rule_is_added_on_its_own_line(manager, last_line, ending):
    manager.custom_rules_file.write_text(last_line + ending)
    assert manager.add_custom_rule(build_drop_rule("203.0.113.2", "new"))
    lines = manager.custom_rules_file.read_text().splitlines()
    assert len(lines) == 2 and lines[0] == last_line
    assert manager.find_block("203.0.113.2")


@pytest.mark.parametrize("remove", ["unblock", "expire"])
def test_reused_rule_number_does_not_remove_another_ips_block(manager, remove):
    """Another process swaps the rule for one with the same SID while this one waits for the lock."""
    manager.config.BLOCK_DURATION_HOURS = 1
    manager.add_custom_rule(build_drop_rule("203.0.113.1", "old"))
    real_access = manager._exclusive_rules_access

    @contextmanager
    def access_after_a_swap():
        with real_access():
            manager.custom_rules_file.write_text(build_drop_rule("203.0.113.2", "new", 9000001) + "\n")
            manager.blocks_file.write_text('{"9000001": {"ip": "203.0.113.2", "created": null, "expires": null}}')
            yield

    manager._exclusive_rules_access = access_after_a_swap
    if remove == "unblock":
        assert not manager.unblock_ip("203.0.113.1")
    else:
        assert manager.expire_blocks(datetime.now(timezone.utc) + timedelta(hours=2)) == 0
    assert [b["ip"] for b in manager.list_blocks()] == ["203.0.113.2"]


def test_expiry_record_of_another_ip_is_not_used(manager):
    manager.custom_rules_file.write_text(build_drop_rule("203.0.113.1", "restored", 9000001) + "\n")
    record = {"ip": "203.0.113.2", "created": None, "expires": "2026-01-01T00:00:00+00:00"}
    manager.blocks_file.write_text(json.dumps({"9000001": record}))
    assert manager.list_blocks()[0]["damaged"]
    assert manager.expire_blocks() == 0
    manager.blocks_file.write_text(json.dumps({"9000001": {**record, "ip": "203.0.113.1"}}))
    assert manager.expire_blocks() == 1  # Control


def test_unblocking_removes_every_rule_for_the_ip(manager):
    manager.custom_rules_file.write_text("".join(
        build_drop_rule(ip, "x", sid) + "\n" for sid, ip in enumerate(["203.0.113.1", "203.0.113.2", "203.0.113.1"], 1)))
    assert manager.unblock_ip("203.0.113.1")
    assert [b["ip"] for b in manager.list_blocks()] == ["203.0.113.2"]


def test_approving_a_block_again_renews_its_time(manager):
    def expires():
        return manager.find_block("203.0.113.1")["expires"]

    rule = build_drop_rule("203.0.113.1", "x")
    manager.config.BLOCK_DURATION_HOURS = 1
    manager.add_custom_rule(rule)
    first = expires()
    manager.config.BLOCK_DURATION_HOURS = 24
    manager.config.SURICATA_DRY_RUN = True
    assert manager.add_custom_rule(rule) and expires() == first  # Dry run changes nothing
    manager.config.SURICATA_DRY_RUN = False
    assert manager.add_custom_rule(rule) and expires() > first
    longest = expires()
    manager.config.BLOCK_DURATION_HOURS = 1
    assert manager.add_custom_rule(rule) and expires() == longest  # Never shortened
    manager.config.BLOCK_DURATION_HOURS = 0
    assert manager.add_custom_rule(rule) and expires() is None
    manager.config.BLOCK_DURATION_HOURS = 1
    assert manager.add_custom_rule(rule) and expires() is None
    assert len(manager.list_blocks()) == 1


def whitelist_from_the_command_line(manager, monkeypatch, ip, **settings):
    """Run main.py --whitelist with this manager's rules folder. Returns what it printed."""
    import main
    monkeypatch.setenv("AUTODEFENDER_IP_LISTS", str(manager.ip_manager.config_path))
    values = {"SURICATA_ENABLED": True, "SURICATA_DRY_RUN": False, "SURICATA_RULES_DIR": str(manager.rules_dir)}
    for name, value in {**values, **settings}.items():
        monkeypatch.setattr(Config, name, value)
    output = io.StringIO()
    monkeypatch.setattr(main, "console", Console(file=output, width=1000))
    monkeypatch.setattr("sys.argv", ["main.py", "--whitelist", ip])
    with pytest.raises(SystemExit) as stop:
        main.main()
    assert stop.value.code == 0
    return output.getvalue()


def test_whitelisting_a_blocked_ip_removes_its_rule(manager, monkeypatch):
    for last in (1, 2):
        manager.add_custom_rule(build_drop_rule(f"203.0.113.{last}", "x"))
    output = whitelist_from_the_command_line(manager, monkeypatch, "203.0.113.1")
    assert "drop rule was removed" in output and "Reload" in output
    assert [b["ip"] for b in manager.list_blocks()] == ["203.0.113.2"]
    assert "blocked" not in whitelist_from_the_command_line(manager, monkeypatch, "203.0.113.3")  # Control


@pytest.mark.parametrize("settings, reason", [
    ({"SURICATA_DRY_RUN": True}, "dry-run mode is on"), ({"SURICATA_ENABLED": False}, "rule management is off")])
def test_whitelisting_says_when_the_block_stays(manager, monkeypatch, settings, reason):
    manager.add_custom_rule(build_drop_rule("203.0.113.1", "x"))
    output = whitelist_from_the_command_line(manager, monkeypatch, "203.0.113.1", **settings)
    assert "still blocked" in output and reason in output
    assert manager.find_block("203.0.113.1")


def test_whitelisting_does_not_create_a_rules_folder(manager, monkeypatch, tmp_path):
    whitelist_from_the_command_line(manager, monkeypatch, "203.0.113.1", SURICATA_RULES_DIR=str(tmp_path / "none"))
    assert not (tmp_path / "none").exists()


def suricatasc(monkeypatch, *results):
    """Stand in for suricatasc: each call takes the next result (the last one repeats). Returns the calls."""
    calls = []

    def run(*args, **kwargs):
        ok = results[min(len(calls), len(results) - 1)]
        calls.append(ok)
        return SimpleNamespace(stdout='{"return": "OK"}' if ok else "", stderr="", returncode=0 if ok else 1)

    monkeypatch.setattr("shutil.which", lambda name: "suricatasc")
    monkeypatch.setattr("autodefender.suricata_manager.subprocess.run", run)
    return calls


def stored_status(monitor, action):
    return next(a for a in monitor.database.get_actions() if a.id == action.id).status


@pytest.mark.parametrize("auto_reload, works, status", [
    (True, False, "RELOAD_NEEDED"), (True, True, "EXECUTED"), (False, False, "EXECUTED")])
def test_a_block_is_only_executed_once_the_reload_worked(tmp_path, monkeypatch, caplog, auto_reload, works, status):
    suricatasc(monkeypatch, works)
    monitor = rule_monitor(tmp_path, SURICATA_AUTO_RELOAD=auto_reload)
    action = drop_action(monitor, "203.0.113.5")
    with caplog.at_level("INFO"):
        assert monitor.approve_suricata_action(action)
    assert stored_status(monitor, action) == status
    assert ("not in force" in caplog.text) == (status == "RELOAD_NEEDED")


def test_approving_again_retries_a_failed_reload(tmp_path, monkeypatch):
    calls = suricatasc(monkeypatch, False, False, True)
    for expected in ("RELOAD_NEEDED", "RELOAD_NEEDED", "EXECUTED"):  # A fresh manager each time
        monitor = rule_monitor(tmp_path, SURICATA_AUTO_RELOAD=True)
        action = drop_action(monitor, "203.0.113.5")
        assert monitor.approve_suricata_action(action)
        assert stored_status(monitor, action) == expected
    assert monitor.suricata_manager.custom_rules_file.read_text().count("203.0.113.5 ") == 1
    assert monitor.approve_suricata_action(drop_action(monitor, "203.0.113.5"))
    assert calls == [False, False, True]  # Control: nothing left to reload


def test_a_failed_reload_after_unblocking_is_remembered(manager, monkeypatch):
    manager.config.SURICATA_AUTO_RELOAD = True
    suricatasc(monkeypatch, True, False, True)
    assert manager.add_custom_rule(build_drop_rule("203.0.113.5", "test")) and not manager.needs_restart()
    assert manager.unblock_ip("203.0.113.5")
    other = SuricataManager(manager.config)
    assert manager.needs_restart() and other.needs_restart()
    assert other.reload_rules()[0]
    assert not manager.needs_restart() and not other.needs_restart()


def test_a_change_made_during_a_reload_still_needs_one(manager, monkeypatch):
    """Suricata may have read the rules file before the second change."""
    manager.config.SURICATA_AUTO_RELOAD = True
    calls = suricatasc(monkeypatch, True)
    stub = suricata_manager.subprocess.run
    other = SuricataManager(copy.copy(manager.config))
    other.config.SURICATA_AUTO_RELOAD = False

    def run(*args, **kwargs):
        if not calls:
            assert other.add_custom_rule(build_drop_rule("203.0.113.6", "during"))
        return stub(*args, **kwargs)

    monkeypatch.setattr("autodefender.suricata_manager.subprocess.run", run)
    assert manager.add_custom_rule(build_drop_rule("203.0.113.5", "first"))
    assert manager.needs_restart()
    assert manager.reload_rules()[0] and not manager.needs_restart()  # Control


@pytest.mark.parametrize("dry_run", [True, False])
def test_dry_runs_are_not_logged_as_executed(tmp_path, caplog, dry_run):
    monitor = rule_monitor(tmp_path, SURICATA_DRY_RUN=dry_run, AUTO_APPROVE_SURICATA=True)
    by_hand, automatic = drop_action(monitor, "203.0.113.5"), drop_action(monitor, "203.0.113.6")
    with caplog.at_level("INFO", logger="autodefender.monitor"):
        assert monitor.approve_suricata_action(by_hand)
        monitor._process_suricata_actions(monitor.database.get_threat(automatic.threat_id), [automatic], False)
    assert {stored_status(monitor, a) for a in (by_hand, automatic)} == {"DRY_RUN" if dry_run else "EXECUTED"}
    lines = [r.getMessage() for r in caplog.records if "pproved" in r.getMessage() or "xecuted" in r.getMessage()]
    assert len(lines) == 2 and all("executed" not in line for line in lines)
    assert all(("nothing was written" in line) == dry_run for line in lines)


def test_an_automatic_rule_that_cannot_be_written_does_not_stay_in_processing(tmp_path, monkeypatch):
    monitor = rule_monitor(tmp_path, AUTO_APPROVE_SURICATA=True)
    monitor._submit_ai_task = lambda func, *args: func(*args) or True

    def unwritable(rule):
        raise PermissionError("the rules lock can't be opened")

    monkeypatch.setattr(monitor.suricata_manager, "add_custom_rule", unwritable)
    try:
        for i in range(100):  # A clear port scan
            monitor._process_event(json.dumps({
                "timestamp": (T0 + timedelta(seconds=i * 0.5)).isoformat(), "event_type": "flow", "proto": "TCP",
                "src_ip": "203.0.113.5", "src_port": 8000, "dest_ip": "10.0.0.5", "dest_port": 40000 + i,
                "tcp": {"tcp_flags": "1b", "tcp_flags_ts": "02", "syn": True, "ack": True}}))
        rules = [a.status for a in monitor.database.get_actions() if a.action_type == "SURICATA_DROP_RULE"]
        assert rules and set(rules) == {"FAILED"}
    finally:
        monitor.stop()


@pytest.mark.parametrize("text", ["probe sid:4294967295 seen", "probe (sid:9999999) seen"])
def test_sid_text_in_a_message_does_not_change_the_numbering(manager, text):
    assert manager.add_custom_rule(build_drop_rule("203.0.113.1", text))
    assert manager.add_custom_rule(build_drop_rule("203.0.113.2", "next"))
    assert [b["sid"] for b in manager.list_blocks()] == [9000001, 9000002]


@pytest.mark.parametrize("sid, expected", [(9000050, 9000051), (4294967290, 9000001), (20, 9000001)])
def test_sids_of_rules_added_by_hand_are_not_reused(manager, sid, expected):
    manager.custom_rules_file.write_text(
        f'alert tcp any any -> any any (msg:"a \\"sid:9000099"; sid: {sid}; rev:1;)\n', encoding="utf-8")
    assert manager.add_custom_rule(build_drop_rule("203.0.113.2", "next"))
    assert manager.find_block("203.0.113.2")["sid"] == expected


def test_no_rule_is_written_without_a_free_sid(manager):
    last = build_drop_rule("203.0.113.1", "old", 9999999) + "\n"
    manager.custom_rules_file.write_text(last, encoding="utf-8")
    assert not manager.add_custom_rule(build_drop_rule("203.0.113.2", "next"))
    assert manager.custom_rules_file.read_text(encoding="utf-8") == last


def test_a_rule_suricata_cannot_load_does_not_stop_a_new_one(manager):
    """Older versions could write a SID above Suricata's limit; approving the block again must work."""
    manager.custom_rules_file.write_text(build_drop_rule("203.0.113.1", "old", 4294967296) + "\n", encoding="utf-8")
    for _ in range(2):
        assert manager.add_custom_rule(build_drop_rule("203.0.113.1", "again"))
        assert [b["sid"] for b in manager.list_blocks()] == [4294967296, 9000001]
    assert manager.unblock_ip("203.0.113.1") and manager.list_blocks() == []


@pytest.mark.parametrize("ip", ["2001:db8::bad%sid:4294967290;,!any#", "2001:db8::1%eth0"])
def test_an_address_with_a_zone_is_never_blocked(manager, ip):
    rule = f'drop ip {ip} any -> any any (msg:"x"; sid:9000001; rev:1;)'
    assert parse_drop_rule(rule) is None and not manager.add_custom_rule(rule)
    with pytest.raises(ValueError):
        build_drop_rule(ip, "x")
    assert manager.custom_rules_file.read_text(encoding="utf-8") == ""


def test_whitelisting_an_address_with_its_zone_protects_it(manager):
    manager.ip_manager.add_whitelist("fe80::1%12")
    assert manager.ip_manager.get_whitelist() == ["192.0.2.7", "fe80::1"]
    assert not manager.add_custom_rule(build_drop_rule("fe80::1", "x"))


def test_approval_prompt_drops_terminal_control_codes():
    hostile = "x\x1b[2J\x1b]0;owned\x07\x9b8m\nProposed Rule: harmless"
    action = Action(1, "SURICATA_DROP_RULE", f"drop {hostile}", "RECOMMENDED", T0)
    shown = ApprovalHandler(Console(file=io.StringIO()))._build_prompt_message(action, hostile)
    assert not any(code in shown for code in "\x1b\x07\x9b")
    assert "\nProposed Rule: harmless" not in shown
