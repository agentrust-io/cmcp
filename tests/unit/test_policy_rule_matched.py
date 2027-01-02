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


def _proxy(policy: str, mode: EnforcementMode = EnforcementMode.ENFORCING):
    """A proxy whose catalog holds every tool these tests call, so each call
    reaches the policy (an unknown tool stops at the catalog first)."""
    from unittest.mock import patch

    from cmcp_runtime.audit.chain import AuditChain
    from cmcp_runtime.mcp.proxy import CMCPProxy
    from cmcp_runtime.session.state import SessionState
    from tests.unit.conftest import wire_mock_gateway

    cfg = _make_config(mode)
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


EGRESS_ONLY = (
    '@id("allow-lookup")\n'
    'permit (principal, action == Action::"Lookup", resource);\n'
    "\n"
    '@id("egress-stop")\n'
    'forbid (principal, action == Action::"Lookup", resource) when { context.egress };\n'
)
BOTH = EGRESS_ONLY + (
    "\n"
    '@id("ingress-stop")\n'
    'forbid (principal, action == Action::"Lookup", resource) unless { context.egress };\n'
)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", [EnforcementMode.ADVISORY, EnforcementMode.SILENT])
@pytest.mark.parametrize("policy, rule", [
    (EGRESS_ONLY, "egress-stop"),  # the egress forbid, not the ingress permit
    (BOTH, "egress-stop+ingress-stop"),  # both phases would deny: both
])
async def test_an_advisory_deny_names_the_policies_that_would_have_denied(mode, policy, rule):
    proxy, chain = _proxy(policy, mode)
    result = await proxy.call_tool("c1", "lookup", {})
    assert result.allowed is True and result.would_have_denied is True
    [entry] = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert entry.policy_decision == "advisory_deny"
    assert entry.policy_rule_matched == rule


@pytest.mark.asyncio
async def test_an_egress_deny_names_the_egress_policy_when_enforcing():
    proxy, chain = _proxy(EGRESS_ONLY)
    result = await proxy.call_tool("c1", "lookup", {})
    assert result.allowed is False
    [denied] = [e for e in chain.entries if e.policy_decision == "deny"]
    assert denied.policy_rule_matched == "egress-stop"


def test_rule_names_are_unambiguous():
    from cmcp_runtime.policy.evaluator import joined_rules, rule_name

    one = (
        '@id("a+b")\n'
        'permit (principal, action == Action::"Lookup", resource);\n'
    )
    two = (
        '@id("a")\npermit (principal, action == Action::"Lookup", resource);\n\n'
        '@id("b")\npermit (principal, action == Action::"Lookup", resource);\n'
    )
    config = _make_config()
    assert PolicyEvaluator(_bundle(one), config).evaluate(CONTEXT).rule_matched == "a%2Bb"
    assert PolicyEvaluator(_bundle(two), config).evaluate(CONTEXT).rule_matched == "a+b"
    assert rule_name("100%+x") == "100%25%2Bx"
    assert joined_rules("b+a", None, "a", "c") == "a+b+c"
    assert joined_rules(None, None) is None


LOOKUP = 'permit (principal, action == Action::"Lookup", resource);\n'


@pytest.mark.parametrize("policy, clash", [
    ('@id("lookup")\n' + LOOKUP + '\n@id("lookup")\n' + LOOKUP, "'lookup' names policy0, policy1"),
    ('@id("policy1")\n' + LOOKUP + "\n" + LOOKUP, "'policy1' names policy0, policy1"),  # no @id
], ids=["one-id-twice", "id-is-another-policys-position"])
def test_a_bundle_in_which_two_policies_share_a_name_is_refused(policy, clash, tmp_path):
    """Both would decide this call, and the record could name only one of them."""
    import json
    import re

    from cmcp_runtime.errors import ConfigError
    from cmcp_runtime.policy.bundle import load_policy_bundle
    from tests.unit.test_policy_bundle import MANIFEST, SCHEMA

    with pytest.raises(ConfigError, match=re.escape(clash)):
        PolicyEvaluator(_bundle(policy), _make_config())
    (tmp_path / "manifest.json").write_text(json.dumps(MANIFEST))
    (tmp_path / "schema.cedarschema").write_text(SCHEMA)
    (tmp_path / "policies.cedar").write_text(policy)
    with pytest.raises(ConfigError, match=re.escape(clash)):
        load_policy_bundle(str(tmp_path))


@pytest.mark.parametrize("policy, rule", [
    ('@id("lookup")\n' + LOOKUP + '\n@id("lookup-too")\n' + LOOKUP, "lookup+lookup-too"),
    ('@id("policy7")\n' + LOOKUP + "\n" + LOOKUP, "policy1+policy7"),  # no policy7 to clash with
], ids=["distinct-ids", "positional-looking-id"])
def test_policies_with_distinct_names_are_each_recorded(policy, rule):
    assert PolicyEvaluator(_bundle(policy), _make_config()).evaluate(CONTEXT).rule_matched == rule


def test_a_reload_to_a_bundle_whose_policies_share_a_name_keeps_the_current_one(tmp_path):
    import json
    from unittest.mock import patch

    from cmcp_runtime.policy.bundle import PolicyStore, load_policy_bundle
    from tests.unit.test_policy_bundle import MANIFEST, SCHEMA

    (tmp_path / "manifest.json").write_text(json.dumps(MANIFEST))
    (tmp_path / "schema.cedarschema").write_text(SCHEMA)
    (tmp_path / "policies.cedar").write_text('@id("lookup")\n' + LOOKUP)
    current = load_policy_bundle(str(tmp_path))
    store = PolicyStore(bundle=current, bundle_path=str(tmp_path), reload_interval_seconds=30)
    (tmp_path / "policies.cedar").write_text('@id("lookup")\n' + LOOKUP + '\n@id("lookup")\n' + LOOKUP)
    with patch("cmcp_runtime.policy.bundle.time") as clock:
        clock.monotonic.return_value = store._last_reload_at + 31
        assert store.reload_if_stale() is False  # refused, logged, retried next interval
    assert store.bundle is current


# Cedar accepts an annotation with no value (``@advisory``); the @id beside it
# must still name the policy, for a permit and a forbid alike.
VALUELESS = (
    '@advisory\n'
    '@id("lookup-permitted") @logged\n'
    'permit (principal, action == Action::"Lookup", resource);\n'
    "\n"
    '@id("no-wipe") @audited\n'
    'forbid (principal, action == Action::"Wipe", resource);\n'
)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool, decision, rule", [
    ("lookup", "allow", "lookup-permitted"),
    ("wipe", "deny", "no-wipe"),
])
async def test_a_valueless_annotation_keeps_the_declared_id(tool, decision, rule):
    proxy, chain = _proxy(VALUELESS)
    await proxy.call_tool("c1", tool, {})
    [entry] = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert entry.policy_decision == decision
    assert entry.policy_rule_matched == rule


@pytest.mark.asyncio
async def test_an_evaluation_error_joined_with_egress_policies_stays_one_part():
    """An ingress evaluation error (it names the attribute "a+b") and an egress
    forbid, in advisory mode: the error is escaped like a name, so "+" still only
    separates the parts."""
    policy = (
        '@id("allow-lookup")\npermit (principal, action == Action::"Lookup", resource);\n\n'
        '@id("needs-flag")\nforbid (principal, action == Action::"Lookup", resource)'
        ' when { !context.egress && context["a+b"] == 1 };\n\n'
        + EGRESS_ONLY.split("\n\n")[1]
    )
    proxy, chain = _proxy(policy, EnforcementMode.ADVISORY)
    await proxy.call_tool("c1", "lookup", {})
    [entry] = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert entry.policy_decision == "advisory_deny"
    error, egress = entry.policy_rule_matched.split("+")
    assert error.startswith("Cedar evaluation error:") and "`a%2Bb`" in error
    assert egress == "egress-stop"


def test_a_forbid_that_matched_beside_an_evaluation_error_is_recorded_with_it():
    """Cedar skips a policy whose condition errors and decides on the rest: the
    forbid that matched decided the deny, and the error says the evaluation was
    incomplete. Both are recorded, the error escaped like a name."""
    policy = (
        '@id("no-wipe")\nforbid (principal, action == Action::"Wipe", resource);\n\n'
        '@id("needs-flag")\npermit (principal, action, resource) when { context["a+b"] == 1 };\n'
    )
    for mode in (EnforcementMode.ADVISORY, EnforcementMode.ENFORCING):
        evaluator = PolicyEvaluator(_bundle(policy), _make_config(mode))
        context = {**CONTEXT, "tool_name": "wipe"}
        if mode is EnforcementMode.ENFORCING:
            with pytest.raises(PolicyDeny) as caught:
                evaluator.evaluate(context)
            rule = caught.value.rule
        else:
            rule = evaluator.evaluate(context).rule_matched
        error, forbid = rule.split("+")
        assert error.startswith("Cedar evaluation error:") and "`a%2Bb`" in error
        assert forbid == "no-wipe"


def test_an_evaluation_error_alone_and_beside_a_forbid_are_recorded_apart():
    """The same erroring condition, with and without a forbid that matched: the
    error alone (a fail-closed deny no policy decided), then the error and the
    forbid. No policy can be named like the error (the next test), so the two
    records never read alike."""
    erroring = '@id("needs-flag")\npermit (principal, action, resource) when { context["a+b"] == 1 };\n'
    forbid = '\n@id("no-wipe")\nforbid (principal, action == Action::"Wipe", resource);\n'
    context = {**CONTEXT, "tool_name": "wipe"}
    rules = []
    for policy in (erroring, erroring + forbid):  # the erroring policy is policy0 in both
        with pytest.raises(PolicyDeny) as caught:
            PolicyEvaluator(_bundle(policy), _make_config()).evaluate(context)
        rules.append(caught.value.rule)
    alone, beside = rules
    assert alone.startswith("Cedar evaluation error:") and "+" not in alone
    assert beside == alone + "+no-wipe"


@pytest.mark.parametrize("name", ["Cedar evaluation error:", "Cedar evaluation error: no attribute `a+b`"])
def test_a_policy_named_like_an_evaluation_error_is_refused(name, tmp_path):
    """Such a policy, matching beside an error with the same text, would be
    recorded exactly as the error alone."""
    import re

    from click.testing import CliRunner

    from cmcp_runtime.cli import main
    from cmcp_runtime.errors import ConfigError
    from cmcp_runtime.policy.bundle import load_policy_bundle

    policy = f'@id("{name}")\n' + LOOKUP
    refusal = re.escape(f"{name!r} starts with 'Cedar evaluation error:'")
    with pytest.raises(ConfigError, match=refusal):
        PolicyEvaluator(_bundle(policy), _make_config())
    path = _bundle_dir(tmp_path, {"policies.cedar": policy})
    with pytest.raises(ConfigError, match=refusal):
        load_policy_bundle(path)
    result = CliRunner().invoke(
        main, ["validate-bundle", "--bundle-path", path, "--expected-hash", "sha256:" + "0" * 64])
    assert result.exit_code == 1 and "reserves for evaluation errors" in result.output


def test_a_policy_merely_mentioning_evaluation_errors_is_accepted():
    policy = '@id("Cedar evaluation errors are denied")\n' + LOOKUP
    rule = PolicyEvaluator(_bundle(policy), _make_config()).evaluate(CONTEXT).rule_matched
    assert rule == "Cedar evaluation errors are denied"


def _bundle_dir(tmp_path, files: dict[str, str]):
    import json

    from tests.unit.test_policy_bundle import MANIFEST, SCHEMA

    (tmp_path / "manifest.json").write_text(json.dumps(MANIFEST))
    (tmp_path / "schema.cedarschema").write_text(SCHEMA)
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return str(tmp_path)


@pytest.mark.parametrize("files, clash", [
    ({"a.cedar": '@id("lookup")\n' + LOOKUP, "b.cedar": '@id("lookup")\n' + LOOKUP},
     "'lookup' names policy0, policy1"),
    # Positions run across the files in name order: b.cedar's policy is policy1.
    ({"a.cedar": '@id("policy1")\n' + LOOKUP, "b.cedar": LOOKUP},
     "'policy1' names policy0, policy1"),
], ids=["one-id-in-two-files", "id-is-a-position-in-another-file"])
def test_a_clash_across_two_files_is_refused_at_load_and_by_validate_bundle(files, clash, tmp_path):
    import re

    from click.testing import CliRunner

    from cmcp_runtime.cli import main
    from cmcp_runtime.errors import ConfigError
    from cmcp_runtime.policy.bundle import load_policy_bundle

    path = _bundle_dir(tmp_path, files)
    with pytest.raises(ConfigError, match=re.escape(clash)):
        load_policy_bundle(path)
    result = CliRunner().invoke(
        main, ["validate-bundle", "--bundle-path", path, "--expected-hash", "sha256:" + "0" * 64])
    assert result.exit_code == 1
    assert "Bundle load error" in result.output and clash in result.output


def test_validate_bundle_accepts_distinct_names_across_two_files(tmp_path):
    from click.testing import CliRunner

    from cmcp_runtime.cli import main
    from cmcp_runtime.policy.bundle import load_policy_bundle

    path = _bundle_dir(tmp_path, {"a.cedar": '@id("lookup")\n' + LOOKUP,
                                  "b.cedar": '@id("lookup-too")\n' + LOOKUP})
    result = CliRunner().invoke(main, ["validate-bundle", "--bundle-path", path,
                                       "--expected-hash", load_policy_bundle(path).bundle_hash])
    assert result.exit_code == 0, result.output
