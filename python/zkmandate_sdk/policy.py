"""YAML-based policy engine for intent approval."""

from enum import Enum
from typing import Any, Dict, List, Optional
from pathlib import Path


class Decision(Enum):
    AUTO_APPROVE = "auto_approve"
    REQUIRE_USER_CONFIRMATION = "require_user_confirmation"
    REJECT = "reject"


class PolicyEngine:
    def __init__(self, rules: Optional[List[Dict[str, Any]]] = None, default: str = "require_user_confirmation"):
        self.default = Decision(default)
        self.rules = rules or []

    @classmethod
    def from_yaml(cls, path: str) -> "PolicyEngine":
        import yaml
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(
            rules=data.get("rules", []),
            default=data.get("default", "require_user_confirmation"),
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyEngine":
        return cls(
            rules=data.get("rules", []),
            default=data.get("default", "require_user_confirmation"),
        )

    def evaluate(self, intent: Dict[str, Any]) -> Decision:
        for rule in self.rules:
            condition = rule.get("if", "")
            if self._match(condition, intent):
                return Decision(rule.get("action", self.default.value))
        return self.default

    def _match(self, condition: str, intent: Dict[str, Any]) -> bool:
        if not condition:
            return False
        try:
            parts = condition.split("==")
            if len(parts) == 2:
                key_path = parts[0].strip()
                expected = parts[1].strip().strip("'\"")
                value = self._resolve(key_path, intent)
                return str(value) == expected
        except (KeyError, IndexError, TypeError):
            return False
        return False

    def _resolve(self, path: str, obj: Dict[str, Any]) -> Any:
        parts = path.split(".")
        current = obj
        for part in parts:
            if part == "intent":
                continue
            current = current[part]
        return current
