"""policy_rule_matched names the policies that decided, as docs/spec/attestation.md
defines it: each policy's @id, or Cedar's positional id when it has none; null
when no policy matched. It used to be the engine's summary ("Cedar (cedarpy):
allowed"), which named no policy. Real cedarpy throughout.
"""

from __future__ import annotations

import pytest

from cmcp_runtime.config import EnforcementMode
from cmcp_runtime.errors import PolicyDeny
from cmcp_runtime.policy.evaluator import PolicyEvaluator
from tests.unit.test_cedar_allow_with_errors import CONTEXT, _bundle
from tests.unit.test_egress_policy import _make_catalog, _make_config

POLICIES = (
    '@id("lookup-permitted")\n'
    'permit (principal, action == Action::"Lookup", resource);\n'
    "\n"
    "permit (principal, action == Action::\"Lookup\", resource);\n"  # no @id: Cedar's policy1
    "\n"
    '@id("no-wipe")\n'
    'forbid (principal, action == Action::"Wipe", resource);\n'
)


def _proxy(policy: str):
    """A proxy whose catalog holds every tool these tests call, so each call
    reaches the policy (an unknown tool stops at the catalog first)."""
    from unittest.mock import patch

    from cmcp_runtime.audit.chain import AuditChain
    from cmcp_runtime.mcp.proxy import CMCPProxy
    from cmcp_runtime.session.state import SessionState
    from tests.unit.conftest import wire_mock_gateway

    cfg = _make_config()
    chain = AuditChain("sess-rule")
    with patch("cmcp_runtime.mcp.proxy.MCPGateway"), \
         patch("cmcp_runtime.mcp.proxy.MCPResponseScanner"):
        proxy = CMCPProxy(_make_catalog("lookup", "wipe", "other"), PolicyEvaluator(_bundle(policy), cfg),
                          SessionState(session_id="sess-rule"), chain, cfg)
        wire_mock_gateway(proxy)
    return proxy, chain


def _evaluate(context: dict, mode: EnforcementMode = EnforcementMode.ENFORCING):
    return PolicyEvaluator(_bundle(POLICIES), _make_config(mode)).evaluate(context)


def test_an_allow_names_every_policy_that_permitted_it():
    decision = _evaluate(CONTEXT)
    assert decision.allowed is True
    # Both permits match: the @id where there is one, Cedar's id where not;
    # sorted, since Cedar reports them in no set order.
    assert decision.rule_matched == "lookup-permitted+policy1"
    assert all(_evaluate(CONTEXT).rule_matched == "lookup-permitted+policy1" for _ in range(20))


def test_a_forbid_names_the_forbidding_policy():
    with pytest.raises(PolicyDeny) as denied:
        _evaluate({**CONTEXT, "tool_name": "wipe"})
    assert denied.value.from_cedar is True
    assert denied.value.rule == "no-wipe"
    assert "rule=no-wipe" in str(denied.value.detail)


def test_a_default_deny_names_no_policy():
    with pytest.raises(PolicyDeny) as denied:
        _evaluate({**CONTEXT, "tool_name": "other"})
    assert denied.value.from_cedar is True
    assert denied.value.rule is None


def test_advisory_mode_records_the_forbid_too():
    decision = _evaluate({**CONTEXT, "tool_name": "wipe"}, EnforcementMode.ADVISORY)
    assert decision.allowed is True and decision.would_have_denied is True
    assert decision.rule_matched == "no-wipe"


@pytest.mark.asyncio
async def test_the_audit_chain_records_the_deciding_policies():
    proxy, chain = _proxy(POLICIES)
    await proxy.call_tool("c1", "lookup", {})
    allowed = [e for e in chain.entries if e.entry_type == "tool_call"][-1]
    assert allowed.policy_decision == "allow"
    assert allowed.policy_rule_matched == "lookup-permitted+policy1"


@pytest.mark.asyncio
@pytest.mark.parametrize("tool, rule", [("wipe", "no-wipe"), ("other", None)])
async def test_the_audit_chain_records_a_deny_by_policy_not_by_message(tool, rule):
    proxy, chain = _proxy(POLICIES)
    result = await proxy.call_tool("c1", tool, {})
    assert result.allowed is False
    denied = [e for e in chain.entries if e.policy_decision == "deny"][-1]
    assert denied.policy_rule_matched == rule  # not "Policy denied tool call: ..."
