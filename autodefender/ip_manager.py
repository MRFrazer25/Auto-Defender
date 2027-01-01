"""IP whitelist and blacklist management."""

import errno
import ipaddress
import json
import logging
import os
import shutil
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Set, Optional

from autodefender.utils.file_lock import exclusive_lock

logger = logging.getLogger(__name__)

# Where the lists are stored when no path is given (the Docker image points this at /data)
IP_LISTS_ENV = "AUTODEFENDER_IP_LISTS"
# Lookups check the file for outside changes at most this often (seconds)
RELOAD_CHECK_INTERVAL = 1.0
# How long an edit waits for another process to finish its own
LOCK_TIMEOUT_SECONDS = 10

UNREADABLE = ("The IP lists file is damaged or can't be read ({reason}). Until it is repaired, the lists "
              "can't be edited and no IP is blocked, because the whitelist can't be checked.")


def normalize_ip(ip: Optional[str]) -> Optional[str]:
    """Return the canonical form of an IPv4/IPv6 address, or None if invalid.

    An IPv6 zone (fe80::1%eth0, as ipconfig prints it) is left out: logs and rules never have one.
    """
    if not ip:
        return None
    try:
        return str(ipaddress.ip_address(str(ip).strip())).partition('%')[0]
    except ValueError:
        return None


class IPListError(Exception):
    """The IP lists could not be read or saved, so a change was not made."""


class IPManager:
    """Manages IP whitelist and blacklist."""

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize IP manager.

        Args:
            config_path: Path to JSON file storing whitelist/blacklist.
                Defaults to AUTODEFENDER_IP_LISTS, else ip_lists.json.
        """
        self.config_path = Path(config_path or os.getenv(IP_LISTS_ENV) or "ip_lists.json")
        self.whitelist: Set[str] = set()
        self.blacklist: Set[str] = set()
        self._lists_stamp: Optional[tuple[int, int]] = None
        self._last_check = 0.0
        self._unreadable: Optional[str] = None  # Why the file can't be used, if it can't
        self._load_lists()

    def _file_stamp(self) -> Optional[tuple[int, int]]:
        """Modification time in nanoseconds plus file size.

        Time alone misses a rewrite that lands in the same timestamp tick.
        Size catches an add or remove even when the timestamp does not move.
        """
        try:
            if not self.config_path.exists():
                return None
            st = self.config_path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _reload_if_stale(self, force: bool = False):
        """Reload lists when another process or page has rewritten the file.

        Lookups run once per event, so they only stat the file about once a second.
        Edits pass force=True so they start from the latest file and don't drop changes made elsewhere.
        """
        now = time.monotonic()
        if not force and now - self._last_check < RELOAD_CHECK_INTERVAL:
            return
        self._last_check = now
        stamp = self._file_stamp()
        if stamp != self._lists_stamp:
            self._load_lists()

    def _load_lists(self):
        """Load whitelist and blacklist from file."""
        if self.config_path.exists():
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("not a JSON object")
                if 'whitelist' not in data:
                    raise ValueError('the "whitelist" entry is missing')
                whitelist = self._clean_list(data['whitelist'])
                blacklist = self._clean_list(data.get('blacklist', []))
            except (ValueError, IOError) as e:
                # Keep the last good lists, and try the file again on the next check
                if self._unreadable != str(e):
                    logger.error(f"Error loading IP lists: {e}. Using the last lists that loaded (empty at startup).")
                self._unreadable = str(e)
                self._lists_stamp = None
                return
            self.whitelist, self.blacklist = whitelist, blacklist
            logger.info(f"Loaded {len(self.whitelist)} whitelisted and {len(self.blacklist)} blacklisted IPs")
        else:
            # Create the file, unless another process just did
            try:
                with exclusive_lock(self.config_path, LOCK_TIMEOUT_SECONDS):
                    if not self.config_path.exists():
                        self._save_lists(self.whitelist, self.blacklist)
            except (OSError, IPListError) as e:
                logger.error(f"Could not create the IP lists file: {e}")  # Lookups still work without it
        self._unreadable = None
        self._lists_stamp = self._file_stamp()

    @staticmethod
    def _clean_list(values) -> Set[str]:
        """Return a loaded list in canonical form. Raises ValueError for anything but IP addresses.

        Skipping a bad entry would leave an address someone meant to trust unprotected,
        and the next edit would erase it.
        """
        if not isinstance(values, list):
            raise ValueError(f"expected a list of IPs, found {type(values).__name__}")
        cleaned = set()
        for value in values:
            ip = normalize_ip(value)
            if not ip:
                raise ValueError(f"not a single IP address: {str(value)[:50]!r}")
            cleaned.add(ip)
        return cleaned

    def problem(self) -> Optional[str]:
        """Say why the lists can't be trusted right now, or None if the file is fine."""
        self._reload_if_stale(force=True)
        return UNREADABLE.format(reason=self._unreadable) if self._unreadable else None

    @contextmanager
    def locked(self):
        """Load the latest lists and keep every other process from changing them meanwhile."""
        try:
            with exclusive_lock(self.config_path, LOCK_TIMEOUT_SECONDS):
                if self.config_path.exists():
                    self._load_lists()
                if self._unreadable:
                    raise IPListError(UNREADABLE.format(reason=self._unreadable))
                yield
        except OSError as e:
            logger.error(f"Could not lock the IP lists: {e}")
            raise IPListError("The IP lists could not be locked. Another change may be in progress, "
                              "or their folder is not writable.") from e

    def _save_lists(self, whitelist: Set[str], blacklist: Set[str]):
        """Save both lists to file, then start using them. Raises IPListError if saving fails."""
        text = json.dumps({'whitelist': sorted(whitelist), 'blacklist': sorted(blacklist)}, indent=2)
        try:
            self._write_file(text)
        except OSError as e:
            logger.error(f"Error saving IP lists: {e}")
            if e.errno == errno.EBUSY:
                raise IPListError("The IP lists could not be saved because the file itself is a mount point. "
                                  "Mount the folder that contains it instead.") from e
            raise IPListError("The IP lists could not be saved. Check the file's permissions and free space.") from e
        logger.debug(f"Saved IP lists to {self.config_path}")
        self.whitelist, self.blacklist = whitelist, blacklist
        self._lists_stamp = self._file_stamp()

    def _write_file(self, text: str):
        """Write a temporary file and swap it in, so a crash or full disk can't leave a half-written list."""
        path = Path(os.path.realpath(self.config_path))  # Keep a symlink pointing at its file
        exists = path.exists()
        if exists and not os.access(path, os.W_OK):
            raise PermissionError(f"{path} is read-only")
        temp = path.with_name(path.name + ".tmp")
        try:
            temp.unlink(missing_ok=True)
            # Private from the start when it replaces a file that may be: the real permissions are copied below
            mode = 0o600 if exists else 0o666
            with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), 'w', encoding='utf-8') as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            if exists:
                shutil.copymode(path, temp)
            for attempt in range(20):
                try:
                    os.replace(temp, path)
                    return
                except PermissionError:
                    # Windows refuses while another process is reading the file
                    if attempt == 19:
                        raise
                    time.sleep(0.05)
        finally:
            temp.unlink(missing_ok=True)

    def add_whitelist(self, ip: str) -> bool:
        """
        Add IP to whitelist.

        Args:
            ip: IP address to whitelist

        Returns:
            True if added, False if already exists

        Raises:
            ValueError: If ip is not a valid IP address
            IPListError: If the lists can't be read or saved
        """
        ip = self._require_ip(ip)
        with self.locked():
            if ip in self.whitelist:
                return False
            # Remove from blacklist if present
            self._save_lists(self.whitelist | {ip}, self.blacklist - {ip})
        logger.info(f"Added {ip} to whitelist")
        return True

    def add_blacklist(self, ip: str) -> bool:
        """
        Add IP to blacklist.

        Args:
            ip: IP address to blacklist

        Returns:
            True if added, False if already exists

        Raises:
            ValueError: If ip is not a valid IP address
            IPListError: If the lists can't be read or saved
        """
        ip = self._require_ip(ip)
        with self.locked():
            if ip in self.blacklist:
                return False
            # Remove from whitelist if present
            self._save_lists(self.whitelist - {ip}, self.blacklist | {ip})
        logger.info(f"Added {ip} to blacklist")
        return True

    def remove_whitelist(self, ip: str) -> bool:
        """
        Remove IP from whitelist.

        Args:
            ip: IP address to remove

        Returns:
            True if removed, False if not found

        Raises:
            IPListError: If the lists can't be read or saved
        """
        ip = normalize_ip(ip)
        with self.locked():
            if ip not in self.whitelist:
                return False
            self._save_lists(self.whitelist - {ip}, self.blacklist)
        logger.info(f"Removed {ip} from whitelist")
        return True

    def remove_blacklist(self, ip: str) -> bool:
        """
        Remove IP from blacklist.

        Args:
            ip: IP address to remove

        Returns:
            True if removed, False if not found

        Raises:
            IPListError: If the lists can't be read or saved
        """
        ip = normalize_ip(ip)
        with self.locked():
            if ip not in self.blacklist:
                return False
            self._save_lists(self.whitelist, self.blacklist - {ip})
        logger.info(f"Removed {ip} from blacklist")
        return True

    @staticmethod
    def _require_ip(ip: str) -> str:
        """Return the canonical IP or raise ValueError."""
        normalized = normalize_ip(ip)
        if not normalized:
            raise ValueError(f"Invalid IP address: {ip!r}")
        return normalized

    def is_whitelisted(self, ip: Optional[str]) -> bool:
        """
        Check if IP is whitelisted.

        Args:
            ip: IP address to check

        Returns:
            True if whitelisted, False otherwise
        """
        self._reload_if_stale()
        return normalize_ip(ip) in self.whitelist

    def is_blacklisted(self, ip: Optional[str]) -> bool:
        """
        Check if IP is blacklisted.

        Args:
            ip: IP address to check

        Returns:
            True if blacklisted, False otherwise
        """
        self._reload_if_stale()
        return normalize_ip(ip) in self.blacklist

    def should_ignore(self, ip: Optional[str]) -> bool:
        """
        Check if IP should be ignored (whitelisted).

        Args:
            ip: IP address to check

        Returns:
            True if should be ignored, False otherwise
        """
        return self.is_whitelisted(ip)

    def should_block(self, ip: Optional[str]) -> bool:
        """
        Check if IP should be blocked (blacklisted).

        Args:
            ip: IP address to check

        Returns:
            True if should be blocked, False otherwise
        """
        return self.is_blacklisted(ip)

    def get_whitelist(self) -> list:
        """Get list of whitelisted IPs."""
        return sorted(list(self.whitelist))

    def get_blacklist(self) -> list:
        """Get list of blacklisted IPs."""
        return sorted(list(self.blacklist))
