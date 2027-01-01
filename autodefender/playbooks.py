"""Playbook manager for bundling recommended actions."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import List

from autodefender.models import Action, Threat

from autodefender.utils.path_utils import sanitize_path

logger = logging.getLogger(__name__)

# Step types a playbook may produce; anything else in the file is skipped
ALLOWED_STEP_TYPES = {"SURICATA_DROP_RULE", "LOG", "WEBHOOK_NOTIFY"}

# Where edited playbooks are stored when set (the Docker image points this at /data)
PLAYBOOKS_ENV = "AUTODEFENDER_PLAYBOOKS"
SHIPPED_PLAYBOOKS = Path("playbooks/playbooks.json")


def playbook_save_path() -> Path:
    """The file the Playbook Editor writes."""
    return Path(os.getenv(PLAYBOOKS_ENV) or SHIPPED_PLAYBOOKS)


def playbook_load_path() -> Path:
    """The saved playbooks, or the ones shipped with AutoDefender until something is saved."""
    saved = playbook_save_path()
    return saved if saved.exists() else SHIPPED_PLAYBOOKS


class PlaybookManager:
    """Load playbooks and generate suggested actions."""

    def __init__(self, playbook_path: str | None = None):
        default_path = playbook_load_path()
        if playbook_path:
            try:
                default_path = Path(sanitize_path(playbook_path))
            except ValueError as exc:
                logger.warning(f"Invalid playbook path provided: {exc}")
        self.playbook_file = default_path
        self.playbooks = self._load_playbooks()

    def _load_playbooks(self) -> list:
        if not self.playbook_file.exists():
            logger.info("Playbook file not found. Continuing without playbooks.")
            return []
        try:
            with self.playbook_file.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
                if isinstance(data, list):
                    return data
        except Exception as exc:
            logger.error(f"Failed to load playbooks: {exc}")
        return []

    def generate_actions(self, threat: Threat) -> List[Action]:
        """Return Action objects for matching playbooks."""
        matches = []
        for playbook in self.playbooks:
            try:
                if self._matches(playbook, threat):
                    matches.extend(self._actions_from_playbook(playbook, threat))
            except (AttributeError, TypeError) as exc:
                # A mistake in a hand-edited file must not cost the threat its other actions
                logger.warning(f"Skipping a malformed playbook in {self.playbook_file}: {exc}")
        return matches

    def _matches(self, playbook: dict, threat: Threat) -> bool:
        conditions = playbook.get("conditions") or {}
        severities = conditions.get("severity") or []
        keywords = [kw.lower() for kw in conditions.get("keywords") or []]
        if severities and threat.severity not in severities:
            return False
        if keywords:
            text = f"{threat.description} {threat.event_type}".lower()
            if not any(kw in text for kw in keywords):
                return False
        return True

    def _actions_from_playbook(self, playbook: dict, threat: Threat) -> List[Action]:
        steps = playbook.get("steps", [])
        actions: List[Action] = []
        for step in steps:
            action_type = step.get("type", "LOG")
            if action_type not in ALLOWED_STEP_TYPES:
                logger.warning(f"Skipping playbook step with unknown type {action_type!r}")
                continue
            description = step.get("description", playbook.get("name", "Playbook step"))
            actions.append(
                Action(
                    threat_id=threat.id or 0,
                    action_type=action_type,
                    description=f"[{playbook.get('name','Playbook')}] {description}",
                    status="RECOMMENDED",
                    timestamp=datetime.now(),
                    executed_at=None,
                )
            )
        return actions

