"""Tests for the PolicyEngine."""

from zkmandate_sdk.policy import PolicyEngine, Decision


def test_default_policy():
    engine = PolicyEngine()
    assert engine.evaluate({"tool": "anything"}) == Decision.REQUIRE_USER_CONFIRMATION


def test_auto_approve_rule():
    engine = PolicyEngine.from_dict({
        "default": "reject",
        "rules": [
            {"if": "intent.tool == 'list_files'", "action": "auto_approve"},
        ],
    })
    assert engine.evaluate({"tool": "list_files"}) == Decision.AUTO_APPROVE
    assert engine.evaluate({"tool": "delete_repo"}) == Decision.REJECT


def test_reject_rule():
    engine = PolicyEngine.from_dict({
        "default": "auto_approve",
        "rules": [
            {"if": "intent.tool == 'delete_repository'", "action": "reject"},
            {"if": "intent.tool == 'merge_pull_request'", "action": "require_user_confirmation"},
        ],
    })
    assert engine.evaluate({"tool": "delete_repository"}) == Decision.REJECT
    assert engine.evaluate({"tool": "merge_pull_request"}) == Decision.REQUIRE_USER_CONFIRMATION
    assert engine.evaluate({"tool": "list_files"}) == Decision.AUTO_APPROVE


def test_empty_rules():
    engine = PolicyEngine.from_dict({"default": "auto_approve", "rules": []})
    assert engine.evaluate({"tool": "anything"}) == Decision.AUTO_APPROVE
