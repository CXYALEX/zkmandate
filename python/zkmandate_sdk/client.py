"""MandateMCPClient: wraps MCP client session with zk-mandate proof injection."""

import json
import hashlib
import subprocess
import sys
import shlex
from typing import Any, Callable, Dict, List, Optional, Union

from .wallet import Wallet
from .policy import Decision
from .cli_bridge import CLIBridge


class MandateMCPClient:
    def __init__(self, wallet: Wallet, proxy_cmd: Optional[Union[str, List[str]]] = None,
                 registry: Optional[str] = None,
                 confirm_intent: Optional[Callable[[dict], bool]] = None):
        self.wallet = wallet
        self.bridge = wallet.bridge
        self.registry = registry
        self.confirm_intent = confirm_intent
        self._proxy_proc: Optional[subprocess.Popen] = None
        self._request_id = 0
        self._initialized = False

        if proxy_cmd:
            self._start_proxy(proxy_cmd)

    def _start_proxy(self, cmd: Union[str, List[str]]):
        if isinstance(cmd, str):
            args = shlex.split(cmd)
        else:
            args = cmd
        self._proxy_proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
        )

    def _send_to_proxy(self, request: dict) -> dict:
        if self._proxy_proc is None:
            raise RuntimeError("No proxy connection. Pass proxy_cmd to constructor.")
        line = json.dumps(request)
        self._proxy_proc.stdin.write(line + "\n")
        self._proxy_proc.stdin.flush()
        if request.get("id") is None:
            return {}
        response_line = self._proxy_proc.stdout.readline()
        if not response_line:
            raise RuntimeError("Proxy closed connection")
        return json.loads(response_line)

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def initialize(self) -> dict:
        resp = self._send_to_proxy({
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": self._next_id(),
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "zkmandate-python-sdk", "version": "0.1"},
            },
        })
        self._send_to_proxy({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        })
        self._initialized = True
        return resp

    def list_tools(self) -> dict:
        if not self._initialized:
            self.initialize()
        return self._send_to_proxy({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "id": self._next_id(),
        })

    def call_tool(self, name: str, arguments: Dict[str, Any], intent: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if intent is None:
            intent = {"tool": name, "arguments": arguments}

        decision = self.wallet.approve_intent(intent)
        if decision == Decision.REJECT:
            return {"error": "Policy rejected this intent", "intent": intent}

        if decision == Decision.REQUIRE_USER_CONFIRMATION:
            if self.confirm_intent is None or self.confirm_intent(intent) is not True:
                return {"error": "Intent requires user confirmation", "intent": intent}

        if not self.registry:
            raise RuntimeError("A trusted registry is required")
        # The server chooses the active scope/epoch. Do not derive it from user input.
        with open(self.registry) as source:
            registry = json.load(source)
        scope = registry["policy"]["scope"]
        slot = self.wallet.reserve_slot(scope)
        action = {"name": name, "arguments": arguments}
        mandate_block = self.bridge.full_mandate(
            scope=scope, intent=intent, registry=self.registry,
            wallet_state=self.wallet.credential_state, action=action, k_index=slot,
            disclosed=self.wallet.disclosed_attributes,
        )
        if not self._initialized:
            self.initialize()

        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "id": self._next_id(),
            "params": {
                "name": name,
                "arguments": arguments,
                "_meta": {
                    "zkmandate": mandate_block,
                },
            },
        }

        return self._send_to_proxy(request)

    def close(self):
        if self._proxy_proc:
            self._proxy_proc.stdin.close()
            self._proxy_proc.wait()
            self._proxy_proc = None
