"""Suricata rule file management.

Operations:
- Add drop rules to custom rule files
- Auto-backup before modifications
- Strict single-IP drop rule validation
- Path validation for safety
- Dry-run mode
- Health monitoring
"""

import copy
import ipaddress
import json
import logging
import shutil
import re
import os
import subprocess  # nosec B404 - only runs suricatasc with fixed arguments
import threading
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional, Dict, Any, Tuple
from autodefender.config import Config
from autodefender.ip_manager import IPListError
from autodefender.parser import to_utc
from autodefender.utils.file_lock import exclusive_lock

logger = logging.getLogger(__name__)

# The only rule shape AutoDefender writes: drop all traffic from one source IP.
DROP_RULE_PATTERN = re.compile(
    r'^drop ip (?P<src>[0-9A-Fa-f:.]+) any -> any any '
    r'\(msg:"(?P<msg>[^"\\;\r\n]{1,200})"; sid:\d+; rev:\d+;\)$'
)

# The SID option itself, once quoted text is removed: an alert's text can contain "sid:5" too
SID_PATTERN = re.compile(r'[(;]\s*sid\s*:\s*(\d+)')
# SIDs AutoDefender assigns
FIRST_SID, LAST_SID = 9000001, 9999999
# Suricata refuses to load a rule with a higher SID
SURICATA_MAX_SID = 2**32 - 2

MSG_MAX_LENGTH = 150
# How long a rules writer waits for another one to finish
LOCK_TIMEOUT_SECONDS = 120


def sanitize_rule_msg(text: str) -> str:
    """Make free text safe for a Suricata msg field (one line, no quotes or separators)."""
    cleaned = re.sub(r'[\x00-\x1f\x7f-\x9f"\\;]', " ", text or "")
    cleaned = " ".join(cleaned.split())
    return cleaned[:MSG_MAX_LENGTH] or "AutoDefender block"


def normalize_block_ip(ip: Optional[str]) -> Optional[str]:
    """Return the canonical form of an IP that is safe to block, or None.

    Rejects anything that is not a single address (an IPv6 zone such as
    fe80::1%eth0 is free text after the %), plus addresses whose
    blocking would cut off this host or everything (loopback, unspecified,
    multicast).
    """
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if '%' in str(addr) or addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr)


def build_drop_rule(ip: str, msg: str, sid: int = FIRST_SID) -> str:
    """Build a single-line drop rule for one source IP."""
    safe_ip = normalize_block_ip(ip)
    if not safe_ip:
        raise ValueError(f"Refusing to build a drop rule for {ip!r}")
    return f'drop ip {safe_ip} any -> any any (msg:"{sanitize_rule_msg(msg)}"; sid:{int(sid)}; rev:1;)'


def parse_drop_rule(rule: str) -> Optional[Tuple[str, str]]:
    """Return (ip, msg) if the rule matches the exact AutoDefender drop rule shape."""
    if not rule or "\n" in rule.strip() or "\r" in rule:
        return None
    match = DROP_RULE_PATTERN.match(rule.strip())
    if not match:
        return None
    ip = normalize_block_ip(match["src"])
    if not ip:
        return None
    return ip, match["msg"]


def rule_matches_source(rule: str, source_ip: Optional[str]) -> bool:
    """True if the rule is a valid drop rule for exactly this address."""
    parsed = parse_drop_rule(rule)
    return bool(parsed) and parsed[0] == normalize_block_ip(source_ip)


class SuricataManager:
    """Manages Suricata rule files and configuration."""
    
    def __init__(self, config: Optional[Config] = None, ip_manager=None):
        """
        Initialize Suricata manager.

        Args:
            config: Configuration object
            ip_manager: Optional IPManager; whitelisted IPs are never blocked
        """
        self.config = config or Config.get_default()
        self.ip_manager = ip_manager
        self._write_lock = threading.Lock()

        # Ensure Suricata is enabled
        if not hasattr(self.config, 'SURICATA_ENABLED') or not self.config.SURICATA_ENABLED:
            logger.info("Suricata integration is disabled")
            return
        
        # Set up paths
        self.rules_dir = Path(getattr(self.config, 'SURICATA_RULES_DIR', './suricata_rules'))
        self.custom_rules_file = self.rules_dir / "autodefender_custom.rules"
        
        # Counter for rule SIDs
        self.next_sid = FIRST_SID
        
        # Create rules directory if it doesn't exist
        self._initialize_rules_directory()
        
        # Health monitoring
        self._last_health_check: Optional[datetime] = None
        self._health_status: Dict[str, Any] = {}
        self._rules_modified_since_reload = False
    
    def _initialize_rules_directory(self):
        """Initialize rules directory and custom rules file."""
        try:
            self.rules_dir.mkdir(parents=True, exist_ok=True)
            
            # Create custom rules file if it doesn't exist
            if not self.custom_rules_file.exists():
                self.custom_rules_file.touch()
                logger.info(f"Created custom rules file: {self.custom_rules_file}")
            
            # Load existing SIDs to avoid conflicts
            self._load_existing_sids()
            
        except Exception as e:
            logger.error(f"Failed to initialize rules directory: {e}")
            raise
    
    def _load_existing_sids(self):
        """Load existing rule SIDs to avoid conflicts."""
        try:
            if self.custom_rules_file.exists():
                with open(self.custom_rules_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        for sid in SID_PATTERN.findall(re.sub(r'"(?:\\.|[^"\\])*"', '""', line)):
                            if self.next_sid <= int(sid) <= LAST_SID:
                                self.next_sid = int(sid) + 1
        except Exception as e:
            logger.warning(f"Could not load existing SIDs: {e}")

    @contextmanager
    def _exclusive_rules_access(self):
        """Cross-process file lock plus per-instance thread lock around rule writes."""
        self.custom_rules_file.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_lock(self.custom_rules_file, LOCK_TIMEOUT_SECONDS), self._write_lock:
            yield
    
    def _ip_lists_held(self):
        """Keep the IP lists from changing. Always taken after the rules lock, never before it."""
        return self.ip_manager.locked() if self.ip_manager else nullcontext()

    def is_safe_path(self, path: Path) -> bool:
        """
        Check if path is safe to modify (within app directory).
        
        Args:
            path: Path to check
            
        Returns:
            True if safe, False otherwise
        """
        try:
            # Project root (this file lives in autodefender/)
            app_dir = Path(__file__).resolve().parents[1]
            path_resolved = path.resolve()
            
            # Check if path is within app directory or specified rules directory
            if path_resolved.is_relative_to(app_dir):
                return True
            
            # Also allow specified Suricata rules directory
            if hasattr(self.config, 'SURICATA_RULES_DIR'):
                rules_dir = Path(self.config.SURICATA_RULES_DIR).resolve()
                if path_resolved.is_relative_to(rules_dir):
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error checking path safety: {e}")
            return False
    
    def backup_rules_file(self) -> Optional[Path]:
        """
        Create a timestamped backup of the rules file.
        
        Returns:
            Path to backup file or None if backup failed
        """
        if not self.custom_rules_file.exists():
            logger.debug("No rules file to backup")
            return None
        
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_path = self.custom_rules_file.with_suffix(f'.rules.backup.{timestamp}')
            suffix = 1
            while backup_path.exists():
                backup_path = self.custom_rules_file.with_suffix(
                    f'.rules.backup.{timestamp}.{suffix}'
                )
                suffix += 1

            shutil.copy2(self.custom_rules_file, backup_path)
            logger.info(f"Created backup: {backup_path}")
            return backup_path
            
        except Exception as e:
            logger.error(f"Failed to create backup: {e}")
            return None
    
    def add_custom_rule(self, rule: str) -> bool:
        """
        Add a custom Suricata rule, then reload Suricata's rules if that is turned on.
        
        Args:
            rule: Complete Suricata rule string
            
        Returns:
            True if the rule is in the file (or was accepted in dry-run mode), False otherwise.
            applied_status() says whether it is in force.
        """
        if not self._write_rule(rule):
            return False
        # Also when the IP was already blocked: an earlier reload may have failed
        if self.reload_pending() and not getattr(self.config, 'SURICATA_DRY_RUN', False):
            self._maybe_reload()
        return True

    def _write_rule(self, rule: str) -> bool:
        """Check a rule and put it in the rules file."""
        if not hasattr(self.config, 'SURICATA_ENABLED') or not self.config.SURICATA_ENABLED:
            logger.warning("Suricata integration is disabled")
            return False
        
        # Only accept the exact single-IP drop rule shape; anything else
        # (extra rules on new lines, "any" sources, pass rules) is refused.
        parsed = parse_drop_rule(rule)
        if not parsed:
            logger.error(f"Refusing rule that is not a single-IP drop rule: {rule[:100]!r}")
            return False
        ip, msg = parsed

        problem = self.blocking_problem()
        if problem:
            logger.error(f"Refusing to block {ip}: {problem}")
            return False

        # Validate path safety
        if not self.is_safe_path(self.custom_rules_file):
            logger.error(f"Unsafe path: {self.custom_rules_file}")
            return False

        try:
            with self._exclusive_rules_access(), self._ip_lists_held():
                # Checked under the lock, so an address trusted a moment ago is never blocked
                if self.ip_manager and ip in self.ip_manager.whitelist:
                    logger.error(f"Refusing to block whitelisted IP {ip}")
                    return False

                # Re-read the file under the lock so another process's SID is never reused
                self._load_existing_sids()
                # One rule per IP: approving the same block again only renews its time
                # (but a rule Suricata can't load blocks nothing, so that one doesn't count)
                existing = next((b for b in self.list_blocks()
                                 if b["ip"] == ip and b["sid"] <= SURICATA_MAX_SID), None)
                if existing:
                    logger.info(f"{ip} is already blocked (sid {existing['sid']})")
                    return self._renew_block(existing)

                # Rebuild the rule ourselves so the SID is unique and the text is canonical
                sid = self.next_sid
                if sid > LAST_SID:
                    logger.error(f"Refusing to block {ip}: SID {LAST_SID} is in use, so there is no free SID after it")
                    return False
                final_rule = build_drop_rule(ip, msg, sid)

                # Check dry-run mode
                if hasattr(self.config, 'SURICATA_DRY_RUN') and self.config.SURICATA_DRY_RUN:
                    logger.info(f"[DRY RUN] Would add rule: {final_rule}")
                    return True

                try:
                    # Create backup first, keeping only the most recent ones
                    self.backup_rules_file()
                    self.cleanup_old_backups()

                    # Record the expiry first: a rule without a record would never expire
                    blocks = self._read_blocks()
                    blocks[str(sid)] = self._new_record(ip)
                    self._save_blocks(blocks)

                    # A file edited by hand may not end with a line break; don't join two rules
                    current = self.custom_rules_file.read_bytes() if self.custom_rules_file.exists() else b''
                    separator = '\n' if current and not current.endswith(b'\n') else ''
                    self._note_rules_changed()
                    with open(self.custom_rules_file, 'a', encoding='utf-8') as f:
                        f.write(separator + final_rule + '\n')

                    self.next_sid += 1
                    logger.info(f"Added custom Suricata rule blocking {ip}")
                except Exception as e:
                    logger.error(f"Error adding custom rule: {e}")
                    return False
        except IPListError as e:
            logger.error(f"Refusing to block {ip}: {e}")
            return False
        return True

    def _new_record(self, ip: str) -> dict:
        """Tracking record for a block that starts now."""
        hours = float(getattr(self.config, 'BLOCK_DURATION_HOURS', 0) or 0)
        now = datetime.now(timezone.utc)
        return {
            "ip": ip,
            "created": now.isoformat(),
            "expires": (now + timedelta(hours=hours)).isoformat() if hours > 0 else None,
        }

    def _renew_block(self, block: dict) -> bool:
        """Give an existing block the full duration again, never less time than it has left."""
        if getattr(self.config, 'SURICATA_DRY_RUN', False):
            return True
        if not block["expires"] and not block["damaged"]:
            return True  # Already permanent
        record = self._new_record(block["ip"])
        if block["expires"] and record["expires"]:
            old, new = (to_utc(datetime.fromisoformat(r["expires"])) for r in (block, record))
            if old >= new:
                return True
        try:
            blocks = self._read_blocks()
            blocks[str(block["sid"])] = record
            self._save_blocks(blocks)
        except (OSError, ValueError) as e:
            logger.error(f"Could not renew the block for {block['ip']}: {e}")
            return False
        return True

    def blocking_problem(self) -> Optional[str]:
        """Why no IP can be blocked safely right now, or None. Approvals wait until it is fixed."""
        problem = None
        try:
            with self._ip_lists_held():
                pass
        except IPListError as e:
            problem = str(e)
        if not problem and not getattr(self.config, 'SURICATA_DRY_RUN', False):
            try:
                self._read_blocks()
            except (OSError, ValueError):
                problem = (f"The block expiry records ({self.blocks_file.name}) are damaged or can't be read. "
                           "New blocks wait until the file is repaired.")
        return problem

    def applied_status(self) -> str:
        """Status for an action whose rule was accepted.

        A dry run changed nothing, and a failed automatic reload means the rule isn't in force yet.
        """
        if getattr(self.config, 'SURICATA_DRY_RUN', False):
            return "DRY_RUN"
        return "RELOAD_NEEDED" if self.reload_failed() else "EXECUTED"

    # ---- Active blocks, unblocking, and expiry ----

    @property
    def blocks_file(self) -> Path:
        """Sidecar file recording when each AutoDefender rule was added and when it expires."""
        return self.rules_dir / "autodefender_blocks.json"

    def _read_blocks(self) -> Dict[str, dict]:
        """Read the tracking file. Raises if it exists but can't be read, so callers don't replace it."""
        try:
            data = json.loads(self.blocks_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        if not isinstance(data, dict):
            raise ValueError(f"{self.blocks_file} is not a JSON object")
        return data

    def _load_blocks(self) -> Dict[str, dict]:
        try:
            return self._read_blocks()
        except (OSError, ValueError) as e:
            logger.error(f"Could not read block expiry records: {e}")
            return {}

    @staticmethod
    def _is_valid_record(info, ip: str) -> bool:
        """True if a tracking record is for this IP and says when its block ends (None = permanent)."""
        if not isinstance(info, dict) or 'expires' not in info:
            return False
        if info.get('ip') is not None and normalize_block_ip(info['ip']) != ip:
            return False  # Left over from another rule with the same SID, e.g. after restoring a backup
        try:
            for value in (info.get('created'), info['expires']):
                if value is not None:
                    datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return False
        return True

    def _save_blocks(self, blocks: Dict[str, dict]):
        temp = self.blocks_file.with_suffix(".json.tmp")
        temp.write_text(json.dumps(blocks, indent=2), encoding="utf-8")
        os.replace(temp, self.blocks_file)

    def list_blocks(self) -> list:
        """Return the drop rules AutoDefender wrote, oldest first.

        Each entry has sid, ip, msg, created, and expires (None = permanent).
        Rules added before block tracking existed show created/expires as None.
        damaged is True if the rule's own record is unusable, so it won't expire by itself.
        """
        if not hasattr(self, 'custom_rules_file') or not self.custom_rules_file.exists():
            return []
        blocks = self._load_blocks()
        result = []
        for line in self.custom_rules_file.read_text(encoding="utf-8").splitlines():
            block = self._parse_block(line, blocks)
            if block:
                result.append(block)
        return result

    def _parse_block(self, line: str, blocks: Dict[str, dict]) -> Optional[dict]:
        """Describe one line of the rules file, or None if it isn't a rule AutoDefender wrote."""
        parsed = parse_drop_rule(line)
        sid_match = re.search(r'sid:(\d+);', line)
        if not parsed or not sid_match:
            return None
        info = blocks.get(sid_match.group(1), {"expires": None})
        damaged = not self._is_valid_record(info, parsed[0])
        if damaged:
            info = {}
        return {
            "sid": int(sid_match.group(1)),
            "ip": parsed[0],
            "msg": parsed[1],
            "created": info.get("created"),
            "expires": info.get("expires"),
            "damaged": damaged,
        }

    def find_block(self, ip: str) -> Optional[dict]:
        """Return the active block for an IP, if any."""
        ip = normalize_block_ip(ip)
        return next((b for b in self.list_blocks() if b["ip"] == ip), None)

    def _remove_blocks(self, should_remove: Callable[[dict], bool]) -> int:
        """Remove the AutoDefender drop rules that should_remove picks. Returns how many were removed.

        It decides under the lock, from the file as it is now: another process may have
        removed a rule since the caller looked and given its SID to a different IP.
        """
        if not self.list_blocks():
            return 0
        with self._exclusive_rules_access():
            blocks = self._load_blocks()
            kept, removed = [], []
            for line in self.custom_rules_file.read_text(encoding="utf-8").splitlines():
                # Only ever remove rules in AutoDefender's own canonical format
                block = self._parse_block(line, blocks)
                if block and should_remove(block):
                    removed.append(block)
                else:
                    kept.append(line)
            if not removed:
                return 0
            if getattr(self.config, 'SURICATA_DRY_RUN', False):
                logger.info(f"[DRY RUN] Would remove the rules for {', '.join(b['ip'] for b in removed)}")
                return 0
            self.backup_rules_file()
            self.cleanup_old_backups()
            temp = self.custom_rules_file.with_suffix(".rules.tmp")
            temp.write_text("".join(line + "\n" for line in kept), encoding="utf-8")
            self._note_rules_changed()
            os.replace(temp, self.custom_rules_file)
            try:
                blocks = self._read_blocks()
                for block in removed:
                    blocks.pop(str(block["sid"]), None)
                self._save_blocks(blocks)
            except (OSError, ValueError) as e:
                # The rules are already gone; leftover records are harmless
                logger.error(f"Could not update block expiry records: {e}")
            logger.info(f"Removed {len(removed)} drop rule(s)")
        self._maybe_reload()
        return len(removed)

    def unblock_ip(self, ip: str) -> bool:
        """Remove the drop rule for an IP. Returns True if a rule was removed."""
        ip = normalize_block_ip(ip)
        return self._remove_blocks(lambda block: block["ip"] == ip) > 0

    def expire_blocks(self, now: Optional[datetime] = None) -> int:
        """Remove blocks whose expiry time has passed. Returns how many were removed."""
        now = now or datetime.now(timezone.utc)

        def expired(block: dict) -> bool:
            return bool(block["expires"]) and to_utc(datetime.fromisoformat(block["expires"])) <= now

        if not any(expired(b) for b in self.list_blocks()):
            return 0
        return self._remove_blocks(expired)

    # ---- Reloading Suricata ----

    @property
    def reload_marker(self) -> Path:
        """Exists from a rule change until Suricata confirms a reload, so a restart or another process knows."""
        return self.rules_dir / "autodefender_reload_pending"

    def _read_marker(self) -> Optional[str]:
        try:
            return self.reload_marker.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None

    def _note_rules_changed(self):
        # A new value each time, so a reload that started earlier can't clear a later change
        self.reload_marker.write_text(uuid.uuid4().hex, encoding="utf-8")
        self._rules_modified_since_reload = True

    def reload_pending(self) -> bool:
        """True if the rules file changed and no reload has been confirmed since."""
        return hasattr(self, 'rules_dir') and self.reload_marker.exists()

    def reload_failed(self) -> bool:
        """True if rules are reloaded automatically but Suricata has not confirmed the last change."""
        return (self.config.SURICATA_AUTO_RELOAD and not self.config.SURICATA_DRY_RUN
                and self.reload_pending())

    @staticmethod
    def suricatasc_available() -> bool:
        """True if the suricatasc tool is installed on this machine."""
        return shutil.which("suricatasc") is not None

    def reload_rules(self) -> Tuple[bool, str]:
        """Ask the running Suricata to reload its rules via suricatasc (no restart needed)."""
        tool = shutil.which("suricatasc")
        if not tool:
            return False, "suricatasc is not installed or not on PATH."
        command = [tool, "-c", "reload-rules"]
        socket_path = getattr(self.config, 'SURICATA_SOCKET', '')
        if socket_path:
            command.append(socket_path)
        pending = self._read_marker()
        try:
            # Fixed argument list, no shell
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)  # nosec B603
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, f"Could not run suricatasc: {e}"
        output = (result.stdout + result.stderr).strip()
        if result.returncode == 0 and '"OK"' in output.replace("'", '"'):
            self._rules_modified_since_reload = False
            if pending is not None:
                try:
                    with self._exclusive_rules_access():
                        if self._read_marker() == pending:
                            self.reload_marker.unlink()
                except OSError as e:
                    logger.warning(f"Could not record the reload: {e}")
            return True, "Suricata reloaded its rules."
        return False, f"Suricata did not confirm the reload: {output[:300]}"

    def _maybe_reload(self):
        if getattr(self.config, 'SURICATA_AUTO_RELOAD', False):
            ok, message = self.reload_rules()
            (logger.info if ok else logger.warning)(message)

    def cleanup_old_backups(self, keep_count: int = 10) -> int:
        """
        Clean up old backup files, keeping only the most recent ones.
        
        Args:
            keep_count: Number of recent backups to keep
            
        Returns:
            Number of backups deleted
        """
        try:
            # Find all backup files
            backup_pattern = f"{self.custom_rules_file.stem}.rules.backup.*"
            backups = sorted(
                self.rules_dir.glob(backup_pattern),
                key=lambda p: p.stat().st_mtime,
                reverse=True
            )
            
            # Delete old backups
            deleted = 0
            for backup in backups[keep_count:]:
                try:
                    backup.unlink()
                    deleted += 1
                    logger.debug(f"Deleted old backup: {backup}")
                except Exception as e:
                    logger.warning(f"Could not delete backup {backup}: {e}")
            
            if deleted > 0:
                logger.info(f"Cleaned up {deleted} old backup files")
            
            return deleted
            
        except Exception as e:
            logger.error(f"Error cleaning up backups: {e}")
            return 0
    
    def check_health(self) -> Dict[str, Any]:
        """
        Perform health check on Suricata rules directory.
        
        Returns:
            Dictionary with health status information:
            - status: 'healthy', 'warning', or 'error'
            - rules_file_exists: bool
            - rules_file_writable: bool
            - rules_file_size: int (bytes)
            - total_rules: int
            - backup_count: int
            - disk_space_available: int (MB)
            - last_modified: datetime
            - issues: list of issue descriptions
        """
        self._last_health_check = datetime.now()
        issues = []
        
        health = {
            'status': 'healthy',
            'rules_file_exists': False,
            'rules_file_writable': False,
            'rules_file_size': 0,
            'total_rules': 0,
            'backup_count': 0,
            'disk_space_available': 0,
            'last_modified': None,
            'issues': issues
        }
        
        try:
            # Check if rules file exists
            if self.custom_rules_file.exists():
                health['rules_file_exists'] = True
                
                # Check file size
                health['rules_file_size'] = self.custom_rules_file.stat().st_size
                health['last_modified'] = datetime.fromtimestamp(
                    self.custom_rules_file.stat().st_mtime
                )
                
                # Count rules
                try:
                    with open(self.custom_rules_file, 'r', encoding='utf-8') as f:
                        content = f.read()
                        # Count lines that look like rules (not comments or empty)
                        rules = [line for line in content.split('\n') 
                                if line.strip() and not line.strip().startswith('#')]
                        health['total_rules'] = len(rules)
                except Exception as e:
                    issues.append(f"Could not read rules file: {e}")
                    health['status'] = 'warning'
                
                # Check if writable
                health['rules_file_writable'] = os.access(self.custom_rules_file, os.W_OK)
                if not health['rules_file_writable']:
                    issues.append("Rules file is not writable")
                    health['status'] = 'error'
            else:
                issues.append("Rules file does not exist")
                health['status'] = 'warning'
            
            # Count backups
            backup_pattern = f"{self.custom_rules_file.stem}.rules.backup.*"
            backups = list(self.rules_dir.glob(backup_pattern))
            health['backup_count'] = len(backups)
            
            # Check disk space
            try:
                stat = os.statvfs(self.rules_dir) if hasattr(os, 'statvfs') else None
                if stat:
                    health['disk_space_available'] = (stat.f_bavail * stat.f_frsize) // (1024 * 1024)
                    if health['disk_space_available'] < 10:  # Less than 10MB
                        issues.append(f"Low disk space: {health['disk_space_available']}MB available")
                        health['status'] = 'warning'
                else:
                    # Windows fallback
                    import shutil as sh
                    usage = sh.disk_usage(self.rules_dir)
                    health['disk_space_available'] = usage.free // (1024 * 1024)
                    if health['disk_space_available'] < 10:
                        issues.append(f"Low disk space: {health['disk_space_available']}MB available")
                        health['status'] = 'warning'
            except Exception as e:
                logger.debug(f"Could not check disk space: {e}")
            
            # Check for excessive backups
            if health['backup_count'] > 20:
                issues.append(f"Many backup files ({health['backup_count']}). Consider cleanup.")
                if health['status'] == 'healthy':
                    health['status'] = 'warning'
            
            # Check for large rules file
            if health['rules_file_size'] > 1_000_000:  # > 1MB
                issues.append(f"Large rules file ({health['rules_file_size'] // 1024}KB). Consider review.")
                if health['status'] == 'healthy':
                    health['status'] = 'warning'
            
        except Exception as e:
            logger.error(f"Error during health check: {e}")
            health['status'] = 'error'
            issues.append(f"Health check failed: {e}")
        
        self._health_status = health
        return health
    
    def get_health_status(self) -> Dict[str, Any]:
        """
        Get cached health status.
        
        Returns:
            Most recent health check results
        """
        return self._health_status
    
    def needs_restart(self) -> bool:
        """
        Check if Suricata needs restart for rules to take effect.
        
        Returns:
            True if rules changed and Suricata has not confirmed a reload since
        """
        return self.reload_pending() if self.config.SURICATA_AUTO_RELOAD else self._rules_modified_since_reload


def unblock_trusted(config: Config, ip: str) -> Tuple[bool, str]:
    """Remove the drop rule for an IP that was just whitelisted, or say why it is still there.

    Returns (removed, message). The message is empty if the IP wasn't blocked.
    """
    if not (Path(config.SURICATA_RULES_DIR) / "autodefender_custom.rules").exists():
        return False, ""  # Don't create a rules folder just to look
    enabled = config.SURICATA_ENABLED
    config = copy.copy(config)
    config.SURICATA_ENABLED = True
    config.SURICATA_DRY_RUN = config.SURICATA_DRY_RUN or not enabled
    manager = SuricataManager(config)
    try:
        if not manager.find_block(ip):
            return False, ""
        if manager.unblock_ip(ip):
            reload_note = " Reload Suricata's rules for this to take effect." if manager.needs_restart() else ""
            return True, f"{ip} was blocked, so its drop rule was removed.{reload_note}"
    except (OSError, ValueError) as e:
        logger.error(f"Could not remove the drop rule for {ip}: {e}")
    if not enabled:
        reason = "Suricata rule management is off"
    elif config.SURICATA_DRY_RUN:
        reason = "dry-run mode is on"
    else:
        reason = "the rule could not be removed"
    return False, (f"{ip} is still blocked by a drop rule in {manager.custom_rules_file}, because {reason}. "
                   "Unblock it in Action Management, or delete the rule, then reload Suricata's rules.")
