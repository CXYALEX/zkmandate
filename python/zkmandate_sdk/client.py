"""MandateMCPClient: wraps MCP client session with zk-mandate proof injection."""

import json
import hashlib
from typing import Any, Dict, Optional

from .wallet import Wallet
from .policy import Decision


class MandateMCPClient:
    def __init__(self, wallet: Wallet):
        self.wallet = wallet

    def call_tool(self, name: str, arguments: Dict[str, Any], intent: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if intent is None:
            intent = {"tool": name, "arguments": arguments}

        decision = self.wallet.approve_intent(intent)
        if decision == Decision.REJECT:
            return {"error": "Policy rejected this intent", "intent": intent}

        mandate_block = self._generate_mandate_block(intent)

        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
                "_meta": {
                    "zkmandate": mandate_block,
                },
            },
            "id": hashlib.sha256(json.dumps(intent).encode()).hexdigest()[:8],
        }

        return request

    def _generate_mandate_block(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        intent_json = json.dumps(intent, sort_keys=True)
        intent_hash = hashlib.sha256(intent_json.encode()).hexdigest()

        return {
            "version": "0.1",
            "proof": "",
            "randomized_sig": "",
            "disclosed_attrs": [],
            "accumulator_state": "",
            "nullifier": hashlib.sha256(f"nullifier:{intent_hash}".encode()).hexdigest(),
            "slashing_tag": "",
            "audit_ciphertext": "",
            "ephemeral_pk": "",
            "action_sig": "",
            "intent": intent,
            "scope": intent.get("tool", "default"),
        }
