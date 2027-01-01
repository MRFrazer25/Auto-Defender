"""Suricata eve.json parser.

Parses JSON log files and extracts IPs, ports, protocols, and alerts.
Handles malformed JSON gracefully.
"""

import codecs
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Iterator
from dateutil import parser as date_parser

logger = logging.getLogger(__name__)

# Longest log line we will parse; real eve.json events are far smaller
MAX_EVENT_LENGTH = 1_000_000
# Real timestamps have 31 characters, and dateutil is very slow on long text
MAX_TIMESTAMP_LENGTH = 64


# Event fields kept with each stored threat. Everything else (HTTP URLs and user
# agents, DNS queries, TLS names, payloads) is dropped: AutoDefender doesn't use it,
# and it can describe the browsing of people on the monitored network.
STORED_EVENT_FIELDS = (
    "timestamp", "flow_id", "event_type", "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "app_proto", "in_iface", "direction",
)
STORED_ALERT_FIELDS = ("action", "gid", "signature_id", "rev", "signature", "category", "severity", "source", "target")


def minimal_event(event: Dict) -> Dict:
    """Return only the event fields AutoDefender stores (data minimization)."""
    if not isinstance(event, dict):
        return {}
    kept = {key: event[key] for key in STORED_EVENT_FIELDS if key in event}
    alert = event.get("alert")
    if isinstance(alert, dict):
        kept["alert"] = {key: alert[key] for key in STORED_ALERT_FIELDS if key in alert}
    return kept


def to_utc(value: datetime) -> datetime:
    """Return a timezone-aware UTC datetime (naive values are assumed to be UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SuricataParser:
    """Parser for Suricata eve.json log files."""
    
    def __init__(self):
        """Initialize the parser."""
        self.processed_count = 0
        self.error_count = 0
    
    def parse_event(self, event_str: str) -> Optional[Dict]:
        """
        Parse a single JSON event from Suricata log.
        
        Args:
            event_str: JSON string from log file
            
        Returns:
            Parsed event dictionary or None if parsing fails
        """
        if len(event_str) > MAX_EVENT_LENGTH:
            self.error_count += 1
            logger.warning(f"Skipping oversized log line ({len(event_str)} characters)")
            return None
        try:
            event = json.loads(event_str.strip())
            if not isinstance(event, dict):
                self.error_count += 1
                logger.warning("Skipping log line that is not a JSON object")
                return None
            self.processed_count += 1
            return event
        except json.JSONDecodeError as e:
            self.error_count += 1
            logger.warning(f"Failed to parse JSON event: {e}")
            return None
        except Exception as e:
            self.error_count += 1
            logger.error(f"Unexpected error parsing event: {e}")
            return None
    
    def extract_event_data(self, event: Dict) -> Dict:
        """
        Extract relevant data from a Suricata event.
        
        Args:
            event: Parsed Suricata event dictionary
            
        Returns:
            Dictionary with extracted fields
        """
        extracted = {
            'event_type': event.get('event_type', 'unknown'),
            'timestamp': self._parse_timestamp(event.get('timestamp')),
            'src_ip': self._text_or_none(event.get('src_ip')),
            'dest_ip': self._text_or_none(event.get('dest_ip')),
            'dest_port': event.get('dest_port'),
            'src_port': event.get('src_port'),
            # Suricata eve.json calls this field "proto"
            'protocol': event.get('proto') or event.get('protocol'),
            'alert': event.get('alert', {}),
            'flow': event.get('flow', {}),
            'http': event.get('http', {}),
            'dns': event.get('dns', {}),
            'tls': event.get('tls', {}),
            'raw_event': event
        }
        
        return extracted
    
    @staticmethod
    def _text_or_none(value) -> Optional[str]:
        """Drop an address that isn't text (a malformed event), so the rest of the event is still used."""
        return value if isinstance(value, str) else None

    def _parse_timestamp(self, timestamp_str: Optional[str]) -> Optional[datetime]:
        """
        Parse Suricata timestamp string to datetime object.
        
        Args:
            timestamp_str: Timestamp string or datetime object
            
        Returns:
            datetime object or None if parsing fails
        """
        if not timestamp_str:
            return None
        
        # If already a datetime object, return it
        if isinstance(timestamp_str, datetime):
            return to_utc(timestamp_str)
        
        # If it's not a string, try to convert
        if not isinstance(timestamp_str, str):
            try:
                timestamp_str = str(timestamp_str)
            except Exception:
                logger.warning(f"Could not convert timestamp to string: {timestamp_str}")
                return None
        
        if len(timestamp_str) > MAX_TIMESTAMP_LENGTH:
            logger.warning(f"Ignoring an oversized timestamp ({len(timestamp_str)} characters)")
            return None
        
        try:
            return to_utc(date_parser.parse(timestamp_str))
        except (ValueError, TypeError, OverflowError) as e:
            logger.warning(f"Failed to parse timestamp {timestamp_str!r}: {type(e).__name__}")
            return None
    
    def parse_file(self, file_path: str) -> Iterator[Dict]:
        """
        Parse a Suricata log file and yield events.
        
        Args:
            file_path: Path to Suricata eve.json file
            
        Yields:
            Extracted event dictionaries
        
        Lines and files that can't be read are counted in error_count.
        """
        path = Path(file_path)
        if not path.exists():
            self.error_count += 1
            logger.error(f"Log file not found: {file_path}")
            return
        
        try:
            # Windows PowerShell's > writes UTF-16, and some editors add a byte order mark to UTF-8
            with open(path, 'rb') as f:
                utf16 = f.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
            # Like the live monitor, replace invalid bytes instead of giving up on the rest of the file
            with open(path, 'r', encoding='utf-16' if utf16 else 'utf-8-sig', errors='replace') as f:
                for line_num, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    
                    event = self.parse_event(line)
                    if event:
                        try:
                            extracted = self.extract_event_data(event)
                            yield extracted
                        except Exception as e:
                            self.error_count += 1
                            logger.error(f"Error extracting data from event at line {line_num}: {e}")
                            continue
        
        except Exception as e:
            self.error_count += 1
            logger.error(f"Error reading file {file_path}: {e}")
    
    
    
    def get_stats(self) -> Dict:
        """Get parsing statistics."""
        return {
            'processed': self.processed_count,
            'errors': self.error_count,
            'success_rate': (self.processed_count / (self.processed_count + self.error_count) * 100) 
                           if (self.processed_count + self.error_count) > 0 else 0
        }

