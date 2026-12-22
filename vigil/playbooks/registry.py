"""Declarative playbook registry for framework-driven incident investigation.

Loads JSON playbook definitions from `vigil/playbooks/*.json`, covering all 9
official failure classes plus `generic_fallback` for unseen/unknown classes.
Adding a new failure class requires only adding a JSON entry — zero agent code
rewrites.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PLAYBOOKS_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Playbook:
    id: str
    display_name: str
    aliases: tuple[str, ...] = field(default_factory=tuple)
    priority_tools: tuple[str, ...] = field(default_factory=tuple)
    investigation_checklist: tuple[str, ...] = field(default_factory=tuple)
    symptom_vs_cause_pitfalls: tuple[str, ...] = field(default_factory=tuple)
    validation_hints: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def render_prompt_guidance(self) -> str:
        """Render concise, token-efficient guidance for Stage 2 synthesis (~120 tokens)."""
        checks = "; ".join(self.investigation_checklist[:3])
        pitfalls = "; ".join(self.symptom_vs_cause_pitfalls[:2])
        hints = "; ".join(self.validation_hints[:2])
        return (
            f"Active Playbook: {self.id} ({self.display_name})\n"
            f"- Checklist: {checks}\n"
            f"- Symptom vs Cause Pitfalls: {pitfalls}\n"
            f"- Validation Hints: {hints}"
        )


class PlaybookRegistry:
    """Loads and resolves declarative failure-class playbooks."""

    def __init__(self, playbooks_dir: Path | str | None = None) -> None:
        self._dir = Path(playbooks_dir) if playbooks_dir is not None else DEFAULT_PLAYBOOKS_DIR
        self._by_id: dict[str, Playbook] = {}
        self._alias_map: dict[str, str] = {}
        self._load_all()

    def _load_all(self) -> None:
        if not self._dir.is_dir():
            return
        for path in sorted(self._dir.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            entries = raw.get("playbooks", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            for item in entries:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                pb = Playbook(
                    id=str(item["id"]).strip().lower(),
                    display_name=str(item.get("display_name", item["id"])),
                    aliases=tuple(str(a).strip().lower() for a in (item.get("aliases") or []) if str(a).strip()),
                    priority_tools=tuple(str(t).strip() for t in (item.get("priority_tools") or []) if str(t).strip()),
                    investigation_checklist=tuple(str(c).strip() for c in (item.get("investigation_checklist") or []) if str(c).strip()),
                    symptom_vs_cause_pitfalls=tuple(str(p).strip() for p in (item.get("symptom_vs_cause_pitfalls") or []) if str(p).strip()),
                    validation_hints=tuple(str(h).strip() for h in (item.get("validation_hints") or []) if str(h).strip()),
                )
                self._by_id[pb.id] = pb
                self._alias_map[pb.id] = pb.id
                for alias in pb.aliases:
                    self._alias_map[alias] = pb.id

    def list_playbooks(self) -> list[Playbook]:
        return list(self._by_id.values())

    def get(self, playbook_id: str) -> Playbook | None:
        return self._by_id.get((playbook_id or "").strip().lower())

    def resolve(self, failure_domain: str | None) -> Playbook:
        """Resolve a Stage 1 failure_domain to a matching playbook, defaulting to generic_fallback."""
        key = (failure_domain or "").strip().lower()
        if key in self._alias_map:
            return self._by_id[self._alias_map[key]]
        # Substring token match on aliases/IDs for minor LLM naming variations
        for alias, target_id in self._alias_map.items():
            if alias and alias != "generic_fallback" and (alias in key or key in alias) and len(key) >= 4:
                return self._by_id[target_id]
        if "generic_fallback" in self._by_id:
            return self._by_id["generic_fallback"]
        return Playbook(
            id="generic_fallback",
            display_name="Generic Incident Investigation Fallback",
            priority_tools=("read_logs", "read_metrics", "read_deployments", "read_config", "read_runbook"),
        )


_DEFAULT_REGISTRY: PlaybookRegistry | None = None


def get_default_registry() -> PlaybookRegistry:
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = PlaybookRegistry()
    return _DEFAULT_REGISTRY
