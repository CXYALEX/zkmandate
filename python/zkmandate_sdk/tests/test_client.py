"""Tests for the MandateMCPClient."""

from zkmandate_sdk.wallet import Wallet
from zkmandate_sdk.client import MandateMCPClient
from zkmandate_sdk.cli_bridge import CLIBridge
from zkmandate_sdk.policy import PolicyEngine, Decision
import tempfile
import os
import pytest


def test_no_proxy_raises():
    with tempfile.TemporaryDirectory() as tmpdir:
        wallet = Wallet(db_path=os.path.join(tmpdir, "wallet.json"))
        client = MandateMCPClient(wallet)
        with pytest.raises(RuntimeError, match="No proxy connection"):
            client.call_tool("list_files", {"path": "/tmp"})


def test_policy_rejection():
    with tempfile.TemporaryDirectory() as tmpdir:
        wallet = Wallet(db_path=os.path.join(tmpdir, "wallet.json"))
        wallet.set_policy(PolicyEngine(default="reject"))
        client = MandateMCPClient(wallet)

        result = client.call_tool("delete_repo", {"repo": "test"})

        assert "error" in result
        assert "rejected" in result["error"].lower()


def test_cli_bridge_full_mandate():
    bridge = CLIBridge()
    mandate = bridge.full_mandate(scope="test", intent={"tool": "test"})

    assert mandate["version"] == "0.1"
    assert mandate["scope"] == "test"
    assert mandate["intent"] == {"tool": "test"}
    assert len(mandate["proof"]) > 0
    assert len(mandate["nullifier"]) > 0
    assert len(mandate["slashing_tag"]) > 0
    assert len(mandate["audit_ciphertext"]) > 0
