"""Thin wrapper that calls zkmandate-cli via subprocess."""

import json
import subprocess
from pathlib import Path
from typing import Any, Optional


class CLIBridge:
    def __init__(self, cli_path: Optional[str] = None):
        if cli_path:
            self._cli = cli_path
        else:
            workspace_root = Path(__file__).parent.parent.parent
            release_path = workspace_root / "target" / "release" / "zkmandate-cli"
            debug_path = workspace_root / "target" / "debug" / "zkmandate-cli"
            if release_path.exists():
                self._cli = str(release_path)
            elif debug_path.exists():
                self._cli = str(debug_path)
            else:
                self._cli = "zkmandate-cli"

        self._system_params_cache: Optional[dict] = None

    def call(self, command: str, **kwargs) -> dict:
        request = {"command": command, **kwargs}
        result = subprocess.run(
            [self._cli],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(f"zkmandate-cli failed: {result.stderr}")
        return json.loads(result.stdout)

    def setup(self, num_attrs: int = 20, threshold_t: int = 2, threshold_n: int = 3,
              *, output: str, policy: dict) -> dict:
        if self._system_params_cache is not None:
            return self._system_params_cache
        params = self.call(
            "setup",
            num_attrs=num_attrs,
            threshold_t=threshold_t,
            threshold_n=threshold_n,
            output=output, policy=policy,
        )
        self._system_params_cache = params
        return params

    def issuer_keygen(self, num_attrs: int = 20) -> dict:
        return self.call("issuer_keygen", num_attrs=num_attrs)

    def user_keygen(self) -> dict:
        return self.call("user_keygen")

    def full_mandate(self, scope: str, intent: dict, *, registry: str,
                     wallet_state: str, action: dict, k_index: int,
                     disclosed: Optional[list] = None) -> dict:
        agent = self.call("agent_keygen")
        if agent.get("status") != "ok":
            raise RuntimeError(f"Agent key generation failed: {agent}")
        result = self.call("create_mandate", scope=scope, intent=intent, registry=registry,
                           wallet_state=wallet_state, action=action, k_index=k_index,
                           disclosed=disclosed or [], agent_pk=agent["agent_pk"])
        if result.get("status") != "ok":
            raise RuntimeError(f"Mandate creation failed: {result}")
        signed = self.call("sign_request", mandate_block=result["mandate_block"],
                           action=action, agent_seed=agent["agent_seed"])
        if signed.get("status") != "ok":
            raise RuntimeError(f"Agent signing failed: {signed}")
        return signed["mandate_block"]
