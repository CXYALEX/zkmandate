"""Wallet: manages user keys, credentials, and mandate generation."""

import json
import hashlib
import os
import tempfile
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
        fd, temporary = tempfile.mkstemp(prefix="wallet-", dir=self.db_path.parent)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self._state, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, self.db_path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def register_user(self) -> str:
        result = self.bridge.user_keygen()
        did = f"did:zkm:{hashlib.sha256(result['user_pk'].encode()).hexdigest()[:16]}"
        self._state["did"] = did
        self._state["user_pk"] = result["user_pk"]
        self._state["user_sk"] = result["user_sk"]
        self._save()
        return did

    def setup_system(self, num_attrs: int = 20, *, output: str, policy: dict) -> dict:
        params = self.bridge.setup(num_attrs=num_attrs, output=output, policy=policy)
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

    def prepare_enrollment(self, registry: str, attributes: list) -> dict:
        result = self.bridge.call("prepare_issuance", registry=registry,
                                  attributes=attributes, **({"user_sk": self._state["user_sk"]}
                                  if "user_sk" in self._state else {}))
        if result.get("status") != "ok":
            raise RuntimeError(f"Enrollment preparation failed: {result}")
        self._state["pending_user_state"] = result["user_state"]
        self._state["user_pk"] = result["user_pk"]
        self._save()
        return {"issuance_request": result["issuance_request"], "user_pk": result["user_pk"]}

    def finalize_enrollment(self, registry: str, issuance_response: str, witness: str):
        result = self.bridge.call("finalize_credential", registry=registry,
                                  user_state=self._state["pending_user_state"],
                                  issuance_response=issuance_response, witness=witness)
        if result.get("status") != "ok":
            raise RuntimeError(f"Enrollment finalization failed: {result}")
        self._state["credential_state"] = result["wallet_state"]
        self._state.pop("pending_user_state", None)
        self._save()

    def refresh_witness(self, registry: str, revocation_updates: list):
        result = self.bridge.call("refresh_witness", registry=registry,
                                  wallet_state=self.credential_state,
                                  revocation_updates=revocation_updates)
        if result.get("status") != "ok":
            raise RuntimeError(f"Witness refresh failed: {result}")
        self._state["credential_state"] = result["wallet_state"]
        self._save()

    def reserve_slot(self, scope: str) -> int:
        # The software prototype is single-process. Hardware wallets must protect this state from rollback.
        slots = self._state.setdefault("next_slots", {})
        value = slots.get(scope, 1)
        slots[scope] = value + 1
        self._save()
        return value

    @property
    def credential_state(self) -> str:
        if "credential_state" not in self._state:
            raise RuntimeError("Wallet has no issued credential")
        return self._state["credential_state"]

    @property
    def disclosed_attributes(self) -> list:
        return self._state.get("disclosed_attributes", [])

    def set_disclosed_attributes(self, indices: list):
        self._state["disclosed_attributes"] = sorted(set(indices))
        self._save()
