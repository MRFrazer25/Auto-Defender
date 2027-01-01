"""Rule-based threat detection.

Detection patterns:
- Suricata alerts (severity taken from the alert itself)
- Traffic from blacklisted IPs
- Port scans (distinct ports from one source within a time window)
- Access to commonly attacked service ports
- Unusually high connection rates

Time windows use the event's own timestamp, so replaying old logs behaves
the same as live monitoring. Repeat detections for the same source are
suppressed for a cooldown period to avoid alert floods.
"""

import ipaddress
import logging
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional
from autodefender.config import Config
from autodefender.ip_manager import normalize_ip
from autodefender.models import Threat
from autodefender.parser import minimal_event, to_utc
from autodefender.utils.display import plain

logger = logging.getLogger(__name__)

TCP_SYN = 0x02

# Private, carrier-grade NAT, link-local, and loopback ranges: never someone else's machine
PRIVATE_NETWORKS = ("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8, "
                    "fc00::/7, fe80::/10, ::1")


def parse_networks(text: Optional[str]) -> list:
    """Parse comma-separated addresses or networks. Raises ValueError if one is invalid."""
    return [ipaddress.ip_network(part.strip(), strict=False) for part in (text or '').split(',') if part.strip()]


class ThreatDetector:
    """Detects security threats from Suricata events."""

    # Commonly attacked service ports and their names
    SUSPICIOUS_PORTS = {
        22: 'SSH', 23: 'Telnet', 135: 'RPC', 139: 'NetBIOS',
        445: 'SMB', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
        5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt'
    }
    # Remote-administration ports get a higher severity
    ADMIN_PORTS = {22, 23, 3389, 5900}

    # Signature keywords that raise a low/medium alert to HIGH
    ATTACK_SIGNATURES = [
        'sql injection',
        'xss',
        'command injection',
        'buffer overflow',
        'privilege escalation',
        'malware',
        'trojan',
        'backdoor',
        'exploit'
    ]

    # Suricata alert severity: 1 is the highest priority
    SURICATA_SEVERITY = {1: 'HIGH', 2: 'MEDIUM', 3: 'LOW', 4: 'LOW'}

    # High connection rate: this many connections within RATE_WINDOW
    RATE_THRESHOLD = 100
    RATE_WINDOW = timedelta(seconds=10)

    # Connection attempts to this many distinct ports on one host are a HIGH port scan
    LARGE_SCAN_PORTS = 50

    # Limits on per-IP tracking state
    MAX_TRACKED_IPS = 10000
    MIN_TRIM_SIZE = 16  # Connections kept per source before old ones are looked for
    MAX_SCAN_TARGETS = 100  # Hosts tracked per source, most recent first
    ACTIVITY_TTL = timedelta(minutes=10)

    def __init__(self, config: Optional[Config] = None, ip_manager=None):
        """
        Initialize the threat detector.

        Args:
            config: Configuration object
            ip_manager: Optional IPManager instance for whitelist/blacklist checking
        """
        self.config = config or Config.get_default()
        self.ip_manager = ip_manager  # For whitelist/blacklist support
        self.home_networks = parse_networks(PRIVATE_NETWORKS) + parse_networks(self.config.HOME_NET)
        self.scan_window = timedelta(seconds=self.config.PORT_SCAN_WINDOW_SECONDS)
        self.cooldown = timedelta(seconds=self.config.ALERT_COOLDOWN_SECONDS)
        # Per source IP: {'ports': {port: last_seen}, 'targets': {dest_ip: {port: last_seen}},
        #                 'connections': {flow_id: last_seen}, 'trim_at': size, 'last_seen': time}
        self.ip_activity: Dict[str, dict] = {}
        # (source IP, detection kind) -> time of the last threat raised
        self._last_alerted: Dict[tuple, datetime] = {}

    def detect(self, event: Dict) -> Optional[Threat]:
        """
        Detect threats from a Suricata event.

        Args:
            event: Parsed Suricata event dictionary

        Returns:
            Threat object if threat detected, None otherwise
        """
        event_type = event.get('event_type', '')
        alert = event.get('alert') if isinstance(event.get('alert'), dict) else {}
        unclear = None
        if event_type == 'alert':
            event, unclear = self._identify_attacker(event, alert)
        src_ip = event.get('src_ip')
        dest_port = self._port(event.get('dest_port'))
        now = self._event_time(event)

        # Check whitelist - ignore threats from whitelisted IPs
        if self.ip_manager and src_ip and self.ip_manager.should_ignore(src_ip):
            logger.debug(f"Ignoring event from whitelisted IP: {src_ip}")
            return None

        # Check for alert events (Suricata already detected something)
        if event_type == 'alert':
            return self._detect_alert_threat(event, alert, now, unclear)

        # Statistics and other non-traffic events carry no source
        if not src_ip:
            return None

        self._track(src_ip, dest_port, event, now)
        # Only connection attempts to a real address count towards a HIGH scan, and not your own
        # machine's outgoing ones: a client can use many ports on one server
        target = normalize_ip(event.get('dest_ip')) if self._opened_connection(event) else None
        if target and self._is_outgoing(src_ip, target):
            target = None
        if target and dest_port is not None:
            self._track_target(src_ip, target, dest_port, now)

        # Known-bad sources
        if self.ip_manager and self.ip_manager.should_block(src_ip):
            threat = self._detect_blacklisted(event, src_ip, dest_port, now)
            if threat:
                return threat

        # Check for port scans
        if dest_port is not None:
            threat = self._detect_port_scan(event, src_ip, dest_port, target, now)
            if threat:
                return threat

        # Check for suspicious port access
        if dest_port in self.SUSPICIOUS_PORTS:
            threat = self._detect_suspicious_port(event, src_ip, dest_port, now)
            if threat:
                return threat

        # Check for unusual traffic patterns
        return self._detect_unusual_traffic(event, src_ip, dest_port, now)

    @staticmethod
    def _port(value) -> Optional[int]:
        """Return a valid TCP/UDP port number, or None."""
        try:
            port = int(value)
        except (TypeError, ValueError):
            return None
        return port if 0 <= port <= 65535 else None

    @staticmethod
    def _event_time(event: Dict) -> datetime:
        """Use the event's own timestamp so replayed logs keep their timing."""
        timestamp = event.get('timestamp')
        if isinstance(timestamp, datetime):
            return to_utc(timestamp)
        return datetime.now(timezone.utc)

    def _is_own_address(self, ip: str) -> bool:
        """True for private addresses and the networks in HOME_NET."""
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.home_networks)

    def _is_outgoing(self, sender: Optional[str], receiver: Optional[str]) -> bool:
        """True if traffic goes from one of your own addresses to someone else's."""
        sender, receiver = normalize_ip(sender), normalize_ip(receiver)
        return bool(sender and receiver) and self._is_own_address(sender) and not self._is_own_address(receiver)

    def _identify_attacker(self, event: Dict, alert: Dict) -> tuple:
        """Return (event with the attacker as src_ip, why the attacker is unclear or None).

        An alert's src_ip only says who sent the packet that matched. That is the victim when
        the rule matched a reply, or one of your own machines when it matched outgoing traffic.
        Suricata names both sides if the rule has the "target" keyword (alert.source and
        alert.target). Otherwise its "direction" field says whether the client sent the packet.
        """
        raw = event.get('raw_event') or event
        sender, receiver = normalize_ip(event.get('src_ip')), normalize_ip(event.get('dest_ip'))
        named = [normalize_ip(side.get('ip')) if isinstance(side, dict) else None
                 for side in (alert.get('source'), alert.get('target'))]
        attacker_named = bool(sender) and named in ([sender, receiver], [receiver, sender])
        if attacker_named and named[0] == receiver:
            sender, receiver = receiver, sender
            event = {**event, 'src_ip': event.get('dest_ip'), 'dest_ip': event.get('src_ip'),
                     'src_port': event.get('dest_port'), 'dest_port': event.get('src_port')}

        if not sender or (self.ip_manager and self.ip_manager.should_block(sender)):
            return event, None  # No address to block, or one you already marked as hostile
        if self._is_outgoing(sender, receiver):
            return event, f"{sender} is on your own network and the traffic was outgoing"
        if attacker_named or raw.get('direction') == 'to_server':
            return event, None
        if raw.get('direction') == 'to_client':
            return event, f"{sender} was answering a connection, so it may be the victim or an ordinary server"
        return event, f"the log doesn't say whether {sender} opened the connection"

    @staticmethod
    def _opened_connection(event: Dict) -> bool:
        """True if a flow record shows that the source sent a SYN, so it opened the connection.

        tcp_flags_ts holds the flags the source sent. The combined flags (tcp_flags, syn)
        can come from either side, so they, UDP, and other events don't prove who started it.
        """
        tcp = (event.get('raw_event') or event).get('tcp')
        if event.get('event_type') != 'flow' or not isinstance(tcp, dict):
            return False
        try:
            return bool(int(tcp.get('tcp_flags_ts'), 16) & TCP_SYN)
        except (TypeError, ValueError):
            return False

    def _track(self, src_ip: str, dest_port: Optional[int], event: Dict, now: datetime):
        """Record a connection from src_ip for scan and rate detection."""
        if src_ip not in self.ip_activity:
            self._prune_activity(now)
            self.ip_activity[src_ip] = {'ports': {}, 'targets': {}, 'connections': {},
                                        'trim_at': self.MIN_TRIM_SIZE, 'last_seen': now}
        activity = self.ip_activity[src_ip]
        activity['last_seen'] = max(activity['last_seen'], now)
        if dest_port is not None:
            self._seen(activity['ports'], dest_port, now, self.scan_window)
        # One connection can log many events (each HTTP request, file, ...), all with its flow_id
        flow_id = (event.get('raw_event') or event).get('flow_id')
        flow_id = flow_id if isinstance(flow_id, (int, str)) else object()
        activity['connections'][flow_id] = max(now, activity['connections'].get(flow_id, now))
        # Forget what is too old, but keep newer entries: logs can be read out of order,
        # and one late event must not erase what came before it. Only done each time the table
        # has doubled, because checking every entry for every event can't keep up with a flood.
        if len(activity['connections']) > activity['trim_at']:
            activity['connections'] = self._not_older(activity['connections'], now - self.RATE_WINDOW)
            activity['trim_at'] = max(self.MIN_TRIM_SIZE, 2 * len(activity['connections']))

    @staticmethod
    def _seen(entries: Dict, key, now: datetime, window: timedelta):
        """Record the time of an event, unless a newer one in the same window is already there."""
        if not timedelta(0) < entries.get(key, now) - now <= window:
            entries[key] = now

    @staticmethod
    def _not_older(entries: Dict, cutoff: datetime) -> Dict:
        return {key: t for key, t in entries.items() if t >= cutoff}

    @staticmethod
    def _around(entries: Dict, now: datetime, window: timedelta) -> Dict:
        """The most entries that fit in one window with this event in it, which is what counts."""
        near = {key: t for key, t in entries.items() if abs(now - t) <= window}
        later = sorted(t for t in near.values() if t > now)
        if not later:
            return near
        times = sorted(near.values())
        ends = [now] + later
        end = max(ends, key=lambda e: bisect_right(times, e) - bisect_left(times, e - window))
        return {key: t for key, t in near.items() if end - window <= t <= end}

    def _track_target(self, src_ip: str, target: str, dest_port: int, now: datetime):
        """Record a connection attempt from src_ip to one host."""
        targets = self.ip_activity[src_ip]['targets']
        ports = targets.pop(target, {})  # Put back last, so the first entry is the least recent
        self._seen(ports, dest_port, now, self.scan_window)
        targets[target] = self._not_older(ports, now - self.scan_window)
        if len(targets) > self.MAX_SCAN_TARGETS:
            del targets[next(iter(targets))]

    def _prune_activity(self, now: datetime):
        """Drop stale tracking entries so spoofed source IPs can't grow memory without bound."""
        if len(self.ip_activity) < self.MAX_TRACKED_IPS:
            return
        cutoff = now - self.ACTIVITY_TTL
        for ip in [ip for ip, a in self.ip_activity.items() if a['last_seen'] < cutoff]:
            del self.ip_activity[ip]
        # Still too many: forget the oldest half
        if len(self.ip_activity) >= self.MAX_TRACKED_IPS:
            oldest = sorted(self.ip_activity, key=lambda ip: self.ip_activity[ip]['last_seen'])
            for ip in oldest[: len(oldest) // 2]:
                del self.ip_activity[ip]

    def _fired_recently(self, key: tuple, now: datetime) -> bool:
        last = self._last_alerted.get(key)
        return last is not None and abs(now - last) < self.cooldown

    def _in_cooldown(self, key: tuple, now: datetime) -> bool:
        """Return True if this detection fired recently; otherwise record it."""
        if self._fired_recently(key, now):
            return True
        if key not in self._last_alerted and len(self._last_alerted) >= self.MAX_TRACKED_IPS:
            # Alerts from spoofed sources must not grow this without bound
            self._last_alerted = {
                k: when for k, when in self._last_alerted.items() if abs(now - when) < self.cooldown
            }
            if len(self._last_alerted) >= self.MAX_TRACKED_IPS:
                oldest = sorted(self._last_alerted, key=self._last_alerted.get)
                for k in oldest[: len(oldest) // 2]:
                    del self._last_alerted[k]
        self._last_alerted[key] = now
        return False

    def _make_threat(self, event: Dict, now: datetime, event_type: str, severity: str,
                     description: str, dest_port: Optional[int] = None) -> Threat:
        return Threat(
            timestamp=now,
            source_ip=event.get('src_ip'),
            dest_ip=event.get('dest_ip'),
            dest_port=dest_port if dest_port is not None else self._port(event.get('dest_port')),
            event_type=event_type,
            severity=severity,
            description=plain(description),  # It is also logged to the terminal
            raw_event=minimal_event(event.get('raw_event', event))
        )

    def _detect_alert_threat(self, event: Dict, alert: Dict, now: datetime,
                             unclear: Optional[str] = None) -> Optional[Threat]:
        """Detect threat from Suricata alert. `unclear` says why its source may not be the attacker."""
        signature_text = str(alert.get('signature') or 'Unknown signature')
        signature_key = alert.get('signature_id') or signature_text
        action = str(alert.get('action') or '')
        # Start from Suricata's own priority (1 = highest)
        severity = self.SURICATA_SEVERITY.get(alert.get('severity'), 'MEDIUM')
        signature = signature_text.lower()
        category = str(alert.get('category') or '').lower()

        if severity in ('LOW', 'MEDIUM') and any(sig in signature for sig in self.ATTACK_SIGNATURES):
            severity = 'HIGH'
        if 'critical' in category or 'critical' in signature:
            severity = 'CRITICAL'
        if self.ip_manager and self.ip_manager.should_block(event.get('src_ip')):
            severity = 'CRITICAL' if severity in ('HIGH', 'CRITICAL') else 'HIGH'
        if action == 'blocked':
            severity = 'LOW'  # Suricata already dropped it (IPS mode)

        # A repeat is only suppressed if nothing important changed: a blocked alert must not hide one
        # that got through, and a source you just blacklisted is raised again at its new severity
        key = (event.get('src_ip'), 'alert', signature_key, action == 'blocked', severity, bool(unclear))
        if self._in_cooldown(key, now):
            return None

        description = f"Suricata Alert: {signature_text}"
        if category:
            description += f" (Category: {category})"

        threat = self._make_threat(event, now, 'alert', severity, description)
        if unclear:
            threat.metadata = {'attacker_unclear': unclear}
        return threat

    def _detect_blacklisted(self, event: Dict, src_ip: str, dest_port: Optional[int],
                            now: datetime) -> Optional[Threat]:
        """Raise a HIGH threat for traffic from a blacklisted IP (once per cooldown)."""
        if self._in_cooldown((src_ip, 'blacklisted'), now):
            return None
        target = f" to port {dest_port}" if dest_port is not None else ""
        return self._make_threat(
            event, now, 'blacklisted_ip', 'HIGH',
            f"Traffic from blacklisted IP {src_ip}{target}", dest_port
        )

    def _detect_port_scan(self, event: Dict, src_ip: str, dest_port: int,
                          target: Optional[str], now: datetime) -> Optional[Threat]:
        """Detect many distinct destination ports from one source within the scan window.

        Any traffic to many ports is reported as MEDIUM, for a person to judge: a server's
        answers look the same. HIGH, which can lead to an automatic block, needs connection
        attempts to many ports on one host (`target`, set only when this event is one).
        """
        activity = self.ip_activity[src_ip]
        activity['ports'] = self._not_older(activity['ports'], now - self.scan_window)
        ports, severity = self._around(activity['ports'], now, self.scan_window), 'MEDIUM'
        on_host = self._around(activity['targets'].get(target, {}), now, self.scan_window)
        if len(on_host) >= max(self.LARGE_SCAN_PORTS, self.config.PORT_SCAN_THRESHOLD):
            ports, severity = on_host, 'HIGH'
            activity['targets'] = {}
        elif len(ports) < self.config.PORT_SCAN_THRESHOLD:
            return None

        port_count = len(ports)
        span = (max(ports.values()) - min(ports.values())).total_seconds()
        activity['ports'] = {}  # Start counting again after a detection
        if self._in_cooldown((src_ip, 'port_scan', severity), now):
            return None

        description = (
            f"Port scan detected from {src_ip}: "
            f"{port_count} different ports accessed in {span:.1f} seconds"
        )
        return self._make_threat(event, now, 'port_scan', severity, description, dest_port)

    def _detect_suspicious_port(self, event: Dict, src_ip: str, dest_port: int,
                                now: datetime) -> Optional[Threat]:
        """Detect access to commonly attacked service ports (once per source and port per cooldown)."""
        if self._in_cooldown((src_ip, 'suspicious_port', dest_port), now):
            return None
        port_name = self.SUSPICIOUS_PORTS[dest_port]
        severity = 'MEDIUM' if dest_port in self.ADMIN_PORTS else 'LOW'
        description = f"Suspicious port access: {port_name} ({dest_port}) from {src_ip}"
        return self._make_threat(event, now, 'suspicious_port', severity, description, dest_port)

    def _detect_unusual_traffic(self, event: Dict, src_ip: str, dest_port: Optional[int],
                                now: datetime) -> Optional[Threat]:
        """Detect a burst of connections from one source."""
        connections = self.ip_activity[src_ip]['connections']
        # Counting is slow during a flood, so skip it when its result can't matter
        if len(connections) < self.RATE_THRESHOLD or self._fired_recently((src_ip, 'unusual_traffic'), now):
            return None
        connections = self._around(connections, now, self.RATE_WINDOW)
        if len(connections) < self.RATE_THRESHOLD:
            return None
        if self._in_cooldown((src_ip, 'unusual_traffic'), now):
            return None
        span = max((max(connections.values()) - min(connections.values())).total_seconds(), 1.0)
        rate = len(connections) / span
        return self._make_threat(
            event, now, 'unusual_traffic', 'MEDIUM',
            f"High connection rate from {src_ip}: {len(connections)} connections in {span:.0f} seconds "
            f"({rate:.1f}/sec)",
            dest_port
        )
