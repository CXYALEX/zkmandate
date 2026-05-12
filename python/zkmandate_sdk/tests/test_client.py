"""Tests for the MandateMCPClient."""

from zkmandate_sdk.wallet import Wallet
from zkmandate_sdk.client import MandateMCPClient
from zkmandate_sdk.policy import PolicyEngine, Decision
import tempfile
import os


def test_call_tool_generates_request():
    with tempfile.TemporaryDirectory() as tmpdir:
        wallet = Wallet(db_path=os.path.join(tmpdir, "wallet.json"))
        client = MandateMCPClient(wallet)

        request = client.call_tool("list_files", {"path": "/tmp"})

        assert request["method"] == "tools/call"
        assert request["params"]["name"] == "list_files"
        assert request["params"]["arguments"]["path"] == "/tmp"
        assert "zkmandate" in request["params"]["_meta"]
        mandate = request["params"]["_meta"]["zkmandate"]
        assert mandate["version"] == "0.1"
        assert mandate["scope"] == "list_files"
        assert mandate["intent"]["tool"] == "list_files"


def test_policy_rejection():
    with tempfile.TemporaryDirectory() as tmpdir:
        wallet = Wallet(db_path=os.path.join(tmpdir, "wallet.json"))
        wallet.set_policy(PolicyEngine.from_dict({
            "default": "reject",
            "rules": [],
        }))
        client = MandateMCPClient(wallet)

        result = client.call_tool("delete_repo", {"repo": "test"})

        assert "error" in result
        assert "rejected" in result["error"].lower()
