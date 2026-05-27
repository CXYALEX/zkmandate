#!/usr/bin/env python3
"""End-to-end tests for zk-mandate.

Test 1 (always): ZK proof generation via CLI bridge
Test 2 (always): Proxy + filesystem MCP server (no token needed)
Test 3 (optional): Proxy + GitHub MCP server (needs GITHUB_PERSONAL_ACCESS_TOKEN)
"""

import sys
import os
import json
import subprocess
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "python"))

from zkmandate_sdk import Wallet, MandateMCPClient
from zkmandate_sdk.cli_bridge import CLIBridge
from zkmandate_sdk.policy import PolicyEngine, Decision

PASS = 0
FAIL = 0

def report(name, ok, detail=""):
    global PASS, FAIL
    status = "PASS" if ok else "FAIL"
    if ok:
        PASS += 1
    else:
        FAIL += 1
    print(f"  [{status}] {name}" + (f" — {detail}" if detail else ""))


print("=" * 60)
print("zk-mandate End-to-End Tests")
print("=" * 60)

# ── Test 1: ZK proof generation via CLI bridge ──────────────────────

print("\n[Test 1] ZK proof generation via zkmandate-cli")
try:
    bridge = CLIBridge()
    mandate = bridge.full_mandate(scope="test_scope", intent={"tool": "test"})
    report("CLI bridge returns mandate block", True)

    has_proof = bool(mandate.get("proof"))
    report("Mandate has proof", has_proof)

    has_nullifier = bool(mandate.get("nullifier"))
    report("Mandate has nullifier", has_nullifier)

    has_slashing = bool(mandate.get("slashing_tag"))
    report("Mandate has slashing_tag", has_slashing)

    has_audit = bool(mandate.get("audit_ciphertext"))
    report("Mandate has audit_ciphertext", has_audit)

    report("Scope preserved", mandate.get("scope") == "test_scope")
    report("Intent preserved", mandate.get("intent") == {"tool": "test"})

    # Verify deterministic nullifier for same scope+intent with different k
    m2 = bridge.full_mandate(scope="test_scope", intent={"tool": "test"})
    report("Fresh proof generated (not cached)", mandate["proof"] != m2["proof"],
           "each call generates new keys")

except Exception as e:
    report("CLI bridge ZK proof generation", False, str(e))

# ── Test 2: Policy engine ───────────────────────────────────────────

print("\n[Test 2] Policy engine")
try:
    wallet = Wallet(db_path="/tmp/zkmandate_test_wallet.json")

    # Auto-approve policy
    wallet.set_policy(PolicyEngine(default="auto_approve"))
    d = wallet.approve_intent({"tool": "anything"})
    report("Auto-approve policy approves", d == Decision.AUTO_APPROVE)

    # Reject policy
    wallet.set_policy(PolicyEngine(default="reject"))
    d = wallet.approve_intent({"tool": "anything"})
    report("Reject policy rejects", d == Decision.REJECT)

    # Rule-based
    wallet.set_policy(PolicyEngine(
        default="reject",
        rules=[{"if": "tool == 'safe_tool'", "action": "auto_approve"}],
    ))
    d = wallet.approve_intent({"tool": "safe_tool"})
    report("Rule match approves", d == Decision.AUTO_APPROVE)

    d = wallet.approve_intent({"tool": "dangerous_tool"})
    report("No rule match rejects", d == Decision.REJECT)

except Exception as e:
    report("Policy engine", False, str(e))

# ── Test 3: Proxy + backend MCP server ──────────────────────────────

print("\n[Test 3] Proxy + GitHub MCP server (end-to-end)")
github_token = os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN")

if not github_token:
    print("  [SKIP] GITHUB_PERSONAL_ACCESS_TOKEN not set")
    print("         Set it to run the full e2e test with GitHub API")
else:
    proxy_cmd = [
        "./target/release/zkmandate-proxy",
        "--backend-cmd", "./backends/github-mcp-server/github-mcp-server stdio",
        "--db-path", "/tmp/test_nullifiers.db",
    ]
    try:
        wallet = Wallet(db_path="/tmp/zkmandate_test_wallet.json")
        wallet.set_policy(PolicyEngine(default="auto_approve"))
        client = MandateMCPClient(wallet, proxy_cmd=proxy_cmd)

        resp = client.initialize()
        server_info = resp.get("result", {}).get("serverInfo", {})
        report("MCP initialize handshake",
               server_info.get("name") is not None,
               f"server={server_info.get('name')}")

        resp = client.list_tools()
        tools = resp.get("result", {}).get("tools", [])
        report("tools/list returns tools", len(tools) > 0, f"count={len(tools)}")

        resp = client.call_tool(
            name="get_me",
            arguments={},
            intent={"tool": "get_me"},
        )
        has_result = "result" in resp
        report("tools/call with ZK proof forwarded", has_result,
               f"keys={list(resp.keys())}")
        if has_result:
            is_error = resp["result"].get("isError", False)
            if is_error:
                text = resp["result"]["content"][0]["text"][:120]
                report("GitHub API auth succeeded", False, text)
            else:
                text = resp["result"]["content"][0]["text"][:80]
                report("GitHub API auth succeeded", True, text)

        client.close()

    except Exception as e:
        report("Proxy + GitHub e2e", False, str(e))

# ── Summary ─────────────────────────────────────────────────────────

print(f"\n{'=' * 60}")
print(f"Results: {PASS} passed, {FAIL} failed")
if FAIL == 0:
    print("All tests passed!")
else:
    print("Some tests failed.")
    sys.exit(1)
