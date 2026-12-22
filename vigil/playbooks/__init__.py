"""Declarative framework-driven playbook registry for Vigil."""

from vigil.playbooks.registry import Playbook, PlaybookRegistry, get_default_registry

__all__ = ["Playbook", "PlaybookRegistry", "get_default_registry"]
