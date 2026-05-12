"""Wallet: manages user keys, credentials, and mandate generation."""

import json
import hashlib
from pathlib import Path
from typing import Any, Dict, Optional

from .cli_bridge import CLIBridge
from .policy import PolicyEngine, Decision


class Wallet:
    def __init__(self, db_path: str = "~/.zkmandate/wallet.json", cli_bridge: Optional[CLIBridge] = None):
        self.db_path = Path(db_path).expanduser()
        self.bridge = cli_bridge or CLIBridge()
        self._state: Dict[str, Any] = {}
        self._policy: Optional[PolicyEngine] = None
        self._load()

    def _load(self):
        if self.db_path.exists():
            with open(self.db_path) as f:
                self._state = json.load(f)

    def _save(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.db_path, "w") as f:
            json.dump(self._state, f, indent=2)

    def register_user(self) -> str:
        result = self.bridge.user_keygen()
        did = f"did:zkm:{hashlib.sha256(result['user_pk'].encode()).hexdigest()[:16]}"
        self._state["did"] = did
        self._state["user_pk"] = result["user_pk"]
        self._state["user_sk"] = result["user_sk"]
        self._save()
        return did

    def setup_system(self, num_attrs: int = 20) -> dict:
        params = self.bridge.setup(num_attrs=num_attrs)
        self._state["system_params"] = params
        self._save()
        return params

    def set_policy(self, policy: PolicyEngine):
        self._policy = policy

    def get_policy_engine(self) -> Optional[PolicyEngine]:
        return self._policy

    def approve_intent(self, intent: Dict[str, Any]) -> Decision:
        if self._policy is None:
            return Decision.REQUIRE_USER_CONFIRMATION
        return self._policy.evaluate(intent)

    @property
    def did(self) -> Optional[str]:
        return self._state.get("did")

    @property
    def user_pk(self) -> Optional[str]:
        return self._state.get("user_pk")

    @property
    def system_params(self) -> Optional[dict]:
        return self._state.get("system_params")
