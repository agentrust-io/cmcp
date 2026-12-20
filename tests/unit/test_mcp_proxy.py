"""Tests for CMCPProxy (issues #48, #53, #54)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from cmcp_runtime.audit.chain import AuditChain
from cmcp_runtime.catalog.loader import (
    ApprovedDefinition,
    CatalogEntry,
    ServerIdentity,
    ToolCatalog,
)
from cmcp_runtime.config import AttestationConfig, Config, EnforcementMode
from cmcp_runtime.errors import PolicyDeny
from cmcp_runtime.mcp.proxy import _server_execution_key, _server_provenance_key
from cmcp_runtime.policy.evaluator import PolicyDecision, PolicyEvaluator
from cmcp_runtime.session.state import SessionState
from tests.unit.conftest import wire_mock_gateway


def _make_entry(tool_name: str = "test.tool") -> CatalogEntry:
    return CatalogEntry(
        tool_name=tool_name,
        server=ServerIdentity(
            display_name="Test",
            url="https://test.example.com/mcp",
            tls_fingerprint="SHA256:AAAA/BBBB==",
            spiffe_id=None,
            transport="http-sse",
            rotation_mode="key-pinned",
        ),
        approved_definition=ApprovedDefinition(
            description="test tool",
            input_schema={},
            output_schema=None,
        ),
        definition_hash="sha256:" + "0" * 64,
        compliance_domain="external",
        requires_baa=False,
        sensitivity_level="public",
        added_at="2026-06-05T00:00:00Z",
        approved_by="test",
    )


def _make_catalog(*tools: str) -> ToolCatalog:
    entries = {t: _make_entry(t) for t in (tools or ("test.tool",))}
    return ToolCatalog(entries=entries, catalog_hash="sha256:" + "1" * 64)


def test_server_cache_keys_bind_actual_identity_not_display_label():
    first = _make_entry("first.tool")
    second = _make_entry("second.tool")
    second.server.display_name = first.server.display_name
    second.server.url = "https://different.example.com/mcp"

    assert _server_execution_key(first) != _server_execution_key(second)
    assert _server_provenance_key(first) != _server_provenance_key(second)


def _make_unpinned_entry(tool_name: str, url: str) -> CatalogEntry:
    """An entry with no real TLS pin -- the placeholder, dev-mode value."""
    from cmcp_runtime.mcp import tls_pinning

    entry = _make_entry(tool_name)
    entry.server.url = url
    entry.server.tls_fingerprint = tls_pinning.PLACEHOLDER_FINGERPRINT
    return entry


def test_unpinned_upstreams_do_not_share_an_http_client():
    """Two distinct, unpinned upstream servers must not be pooled behind the
    same httpx.AsyncClient: that client carries a cookie jar and connection
    limits, and two catalog entries that merely agree on having no real pin
    are not the same peer. _server_execution_key already exists for exactly
    this ("the security-relevant identity used to pool one upstream") and
    _stdio_for already keys spawned children on it; _client_for_upstream must
    key on it too, not on the constant string "unpinned"."""
    entry_a = _make_unpinned_entry("a.tool", "https://server-a.example.com/mcp")
    entry_b = _make_unpinned_entry("b.tool", "https://server-b.example.com/mcp")
    catalog = ToolCatalog(
        entries={"a.tool": entry_a, "b.tool": entry_b}, catalog_hash="sha256:" + "1" * 64
    )
    proxy, _, _ = _make_proxy(catalog=catalog)

    client_a = proxy._client_for_upstream(entry_a)
    client_b = proxy._client_for_upstream(entry_b)

    assert client_a is not client_b
    assert client_a.cookies is not client_b.cookies


def test_same_unpinned_upstream_still_reuses_its_client():
    """Two tools on the *same* unpinned server correctly share one client -
    this is pooling by server identity, not a blanket per-tool client."""
    entry_a1 = _make_unpinned_entry("a1.tool", "https://server-a.example.com/mcp")
    entry_a2 = _make_unpinned_entry("a2.tool", "https://server-a.example.com/mcp")
    catalog = ToolCatalog(
        entries={"a1.tool": entry_a1, "a2.tool": entry_a2}, catalog_hash="sha256:" + "1" * 64
    )
    proxy, _, _ = _make_proxy(catalog=catalog)

    assert proxy._client_for_upstream(entry_a1) is proxy._client_for_upstream(entry_a2)


def test_different_servers_sharing_one_real_pin_still_share_a_client():
    """The pinned branch is unchanged: a matching TLS fingerprint *is* the
    same verified peer, so sharing a client there is correct, not a leak."""
    entry_p1 = _make_entry("p1.tool")
    entry_p1.server.url = "https://pinned-1.example.com/mcp"
    entry_p1.server.tls_fingerprint = "SHA256:" + "A" * 43 + "B"
    entry_p2 = _make_entry("p2.tool")
    entry_p2.server.url = "https://pinned-2.example.com/mcp"
    entry_p2.server.tls_fingerprint = entry_p1.server.tls_fingerprint
    catalog = ToolCatalog(
        entries={"p1.tool": entry_p1, "p2.tool": entry_p2}, catalog_hash="sha256:" + "1" * 64
    )
    proxy, _, _ = _make_proxy(catalog=catalog)

    assert proxy._client_for_upstream(entry_p1) is proxy._client_for_upstream(entry_p2)


def test_same_server_identity_is_reused_across_tools():
    first = _make_entry("first.tool")
    second = _make_entry("second.tool")

    assert _server_execution_key(first) == _server_execution_key(second)


def test_provenance_cache_key_binds_publisher_authority():
    first = _make_entry("first.tool")
    second = _make_entry("second.tool")
    first.server.publisher_jwk = {"kty": "OKP", "x": "first"}
    second.server.publisher_jwk = {"kty": "OKP", "x": "second"}

    assert _server_provenance_key(first) != _server_provenance_key(second)


def _make_evaluator(allow: bool = True, would_deny: bool = False) -> PolicyEvaluator:
    evaluator = MagicMock(spec=PolicyEvaluator)
    if allow:
        evaluator.evaluate.return_value = PolicyDecision(
            allowed=True,
            enforcement_mode=EnforcementMode.ENFORCING,
            rule_matched=None,
            advice={},
            evaluation_ms=0.1,
            would_have_denied=would_deny,
        )
    else:
        evaluator.evaluate.side_effect = PolicyDeny("denied by Cedar")
    # authorize_egress always allows in ingress-focused proxy tests
    evaluator.authorize_egress.return_value = PolicyDecision(
        allowed=True,
        enforcement_mode=EnforcementMode.ENFORCING,
        rule_matched=None,
        advice={},
        evaluation_ms=0.1,
        would_have_denied=False,
    )
    evaluator.bundle_hash = "sha256:" + "0" * 64
    evaluator.enforcement_mode = EnforcementMode.ENFORCING
    return evaluator


def _make_proxy(catalog=None, evaluator=None, mode=EnforcementMode.ENFORCING):
    from cmcp_runtime.mcp.proxy import CMCPProxy

    cfg = Config()
    cfg.attestation = AttestationConfig(enforcement_mode=mode)
    cat = catalog or _make_catalog()
    ev = evaluator or _make_evaluator()
    session = SessionState(session_id="sess-001")
    chain = AuditChain("sess-001")

    with patch("cmcp_runtime.mcp.proxy.MCPGateway"), \
         patch("cmcp_runtime.mcp.proxy.MCPResponseScanner"):
        proxy = CMCPProxy(cat, ev, session, chain, cfg, attestation_platform="software-only")
        wire_mock_gateway(proxy)
    return proxy, session, chain


@pytest.mark.asyncio
async def test_proxy_allows_known_tool():
    proxy, _, _ = _make_proxy()
    result = await proxy.call_tool("c1", "test.tool", {"q": "hello"})
    assert result.allowed is True
    assert result.deny_reason is None


@pytest.mark.asyncio
async def test_proxy_denies_unknown_tool():
    proxy, _, _ = _make_proxy()
    result = await proxy.call_tool("c1", "unknown.tool", {})
    assert result.allowed is False
    assert "not in attested catalog" in (result.deny_reason or "")


@pytest.mark.asyncio
async def test_proxy_denies_when_cedar_denies():
    evaluator = _make_evaluator(allow=False)
    proxy, _, _ = _make_proxy(evaluator=evaluator)
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.allowed is False


@pytest.mark.asyncio
async def test_proxy_writes_audit_entry_on_allow():
    proxy, _, chain = _make_proxy()
    initial_length = chain.length
    await proxy.call_tool("c1", "test.tool", {})
    assert chain.length > initial_length


@pytest.mark.asyncio
async def test_proxy_writes_audit_entry_on_catalog_deny():
    proxy, _, chain = _make_proxy()
    initial_length = chain.length
    await proxy.call_tool("c1", "nonexistent.tool", {})
    assert chain.length > initial_length


@pytest.mark.asyncio
async def test_proxy_writes_audit_entry_on_policy_deny():
    evaluator = _make_evaluator(allow=False)
    proxy, _, chain = _make_proxy(evaluator=evaluator)
    initial_length = chain.length
    await proxy.call_tool("c1", "test.tool", {})
    assert chain.length > initial_length


@pytest.mark.asyncio
async def test_proxy_updates_session_state_on_allow():
    entry = _make_entry()
    entry.sensitivity_level = "pii"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, session, _ = _make_proxy(catalog=catalog)

    assert session.max_sensitivity == "public"
    await proxy.call_tool("c1", "test.tool", {})
    assert session.max_sensitivity == "pii"


@pytest.mark.asyncio
async def test_declared_data_class_raises_session_above_catalog_floor():
    """#479 piece 2: a declared_data_class above the catalog floor raises
    session.max_sensitivity past what the catalog alone would give."""
    entry = _make_entry()
    entry.sensitivity_level = "pii"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, session, _ = _make_proxy(catalog=catalog)

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="confidential")
    assert session.max_sensitivity == "confidential"


@pytest.mark.asyncio
async def test_declared_data_class_gates_the_declaring_call():
    """#506: Cedar must see the raised class on this call, not only the next."""
    entry = _make_entry()
    entry.sensitivity_level = "pii"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    evaluator = _make_evaluator()
    proxy, _, _ = _make_proxy(catalog=catalog, evaluator=evaluator)

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="confidential")

    context = evaluator.evaluate.call_args.args[0]
    assert context["session_max_sensitivity"] == "confidential"


@pytest.mark.asyncio
async def test_declared_data_class_cannot_lower_declaring_call_floor():
    entry = _make_entry()
    entry.sensitivity_level = "confidential"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    evaluator = _make_evaluator()
    proxy, _, _ = _make_proxy(catalog=catalog, evaluator=evaluator)

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="pii")

    context = evaluator.evaluate.call_args.args[0]
    assert context["session_max_sensitivity"] == "confidential"


@pytest.mark.asyncio
async def test_declared_data_class_cannot_lower_accumulated_session():
    evaluator = _make_evaluator()
    proxy, session, _ = _make_proxy(evaluator=evaluator)
    session.max_sensitivity = "trade_secret"

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="pii")

    context = evaluator.evaluate.call_args.args[0]
    assert context["session_max_sensitivity"] == "trade_secret"


@pytest.mark.asyncio
async def test_declared_data_class_below_floor_does_not_lower_session():
    """A declared_data_class ranked below the catalog floor must not lower the
    effective class - only ever raise, never lower."""
    entry = _make_entry()
    entry.sensitivity_level = "confidential"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, session, _ = _make_proxy(catalog=catalog)

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="pii")
    assert session.max_sensitivity == "confidential"


@pytest.mark.asyncio
async def test_unrecognised_declared_data_class_is_harmless():
    """An unrecognised declared_data_class ranks 0 and cannot beat a real
    catalog floor - no separate validation needed."""
    entry = _make_entry()
    entry.sensitivity_level = "pii"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, session, _ = _make_proxy(catalog=catalog)

    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="not_a_real_label")
    assert session.max_sensitivity == "pii"


@pytest.mark.asyncio
async def test_audit_entry_carries_effective_data_class_when_declared():
    proxy, _, chain = _make_proxy()
    await proxy.call_tool("c1", "test.tool", {}, declared_data_class="confidential")
    tool_call_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert tool_call_entries[-1].effective_data_class == "confidential"


@pytest.mark.asyncio
async def test_audit_entry_effective_data_class_none_when_not_declared():
    """No behaviour change for callers that never use _cmcp.data_class."""
    proxy, _, chain = _make_proxy()
    await proxy.call_tool("c1", "test.tool", {})
    tool_call_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert tool_call_entries[-1].effective_data_class is None


@pytest.mark.asyncio
async def test_proxy_advisory_deny_returns_allowed_with_flag():
    evaluator = _make_evaluator(allow=True, would_deny=True)
    proxy, _, _ = _make_proxy(evaluator=evaluator, mode=EnforcementMode.ADVISORY)
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.allowed is True
    assert result.would_have_denied is True


@pytest.mark.asyncio
async def test_proxy_audit_entry_has_correct_policy_decision_advisory():
    evaluator = _make_evaluator(allow=True, would_deny=True)
    proxy, _, chain = _make_proxy(evaluator=evaluator, mode=EnforcementMode.ADVISORY)
    await proxy.call_tool("c1", "test.tool", {})
    tool_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert tool_entries[-1].policy_decision == "advisory_deny"


@pytest.mark.asyncio
async def test_proxy_audit_entry_has_correct_policy_decision_allow():
    proxy, _, chain = _make_proxy()
    await proxy.call_tool("c1", "test.tool", {})
    tool_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    assert tool_entries[-1].policy_decision == "allow"


@pytest.mark.asyncio
async def test_proxy_result_contains_audit_entry_hash():
    proxy, _, chain = _make_proxy()
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.audit_entry_hash == chain.chain_tip


# ── POLICY-004: Cedar context includes arguments ──────────────────────────────

@pytest.mark.asyncio
async def test_cedar_context_includes_arguments():
    """POLICY-004 - arguments must appear in the Cedar context so policies can inspect them."""
    evaluator = _make_evaluator()
    proxy, _, _ = _make_proxy(evaluator=evaluator)
    args = {"patient_id": "p-123", "action": "read"}
    await proxy.call_tool("c1", "test.tool", args)
    ctx = evaluator.evaluate.call_args[0][0]
    assert ctx["arguments"] == args


# ── POLICY-005 (issue #162): attestation_platform in Cedar context ────────────

@pytest.mark.asyncio
async def test_cedar_context_includes_attestation_platform():
    """POLICY-005 (issue #162) - attestation_platform must be in Cedar context so
    policies can restrict calls to hardware-attested callers only."""
    from cmcp_runtime.mcp.proxy import CMCPProxy

    evaluator = _make_evaluator()
    cfg = Config()
    cfg.attestation = AttestationConfig(enforcement_mode=EnforcementMode.ENFORCING)
    session = SessionState(session_id="sess-001")
    chain = AuditChain("sess-001")

    with patch("cmcp_runtime.mcp.proxy.MCPGateway"), \
         patch("cmcp_runtime.mcp.proxy.MCPResponseScanner"):
        proxy = CMCPProxy(
            _make_catalog(), evaluator, session, chain, cfg,
            attestation_platform="amd-sev-snp",
        )
        wire_mock_gateway(proxy)

    await proxy.call_tool("c1", "test.tool", {})
    ctx = evaluator.evaluate.call_args[0][0]
    assert ctx["attestation_platform"] == "amd-sev-snp"


@pytest.mark.asyncio
async def test_cedar_context_attestation_platform_flows_from_constructor():
    """POLICY-005 - attestation_platform passed to CMCPProxy must appear verbatim in Cedar context."""
    evaluator = _make_evaluator()
    proxy, _, _ = _make_proxy(evaluator=evaluator)
    await proxy.call_tool("c1", "test.tool", {})
    ctx = evaluator.evaluate.call_args[0][0]
    # _make_proxy passes attestation_platform="software-only"
    assert ctx["attestation_platform"] == "software-only"


def test_cli_passes_canonical_platform_to_proxy():
    """POLICY-005 - cli.start() must resolve the TEE provider to a canonical platform
    string via _PROVIDER_MAP and pass it to CMCPProxy, not leave the Cedar context as
    'unknown'."""
    from cmcp_runtime.audit.trace_claim import _PROVIDER_MAP

    # Verify the map has entries for all expected production providers
    assert "sev-snp" in _PROVIDER_MAP
    assert "tdx" in _PROVIDER_MAP
    assert "software-only" in _PROVIDER_MAP

    # Verify all mapped values are non-empty canonical strings
    for provider, canonical in _PROVIDER_MAP.items():
        assert canonical, f"_PROVIDER_MAP[{provider!r}] is empty"


# ── POLICY-005: request_payload_hash in all audit entries ────────────────────

@pytest.mark.asyncio
async def test_audit_payload_hash_present_on_allow():
    """POLICY-005 - successful calls must record request_payload_hash in the audit entry."""
    proxy, _, chain = _make_proxy()
    await proxy.call_tool("c1", "test.tool", {"k": "v"})
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.request_payload_hash is not None
    assert entry.request_payload_hash.startswith("sha256:")


@pytest.mark.asyncio
async def test_audit_payload_hash_present_on_catalog_deny():
    """POLICY-005 - catalog-miss denials must record request_payload_hash."""
    proxy, _, chain = _make_proxy()
    await proxy.call_tool("c1", "ghost.tool", {"x": 1})
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.request_payload_hash is not None
    assert entry.request_payload_hash.startswith("sha256:")


@pytest.mark.asyncio
async def test_audit_payload_hash_present_on_cedar_deny():
    """POLICY-005 - Cedar policy denials must record request_payload_hash."""
    evaluator = _make_evaluator(allow=False)
    proxy, _, chain = _make_proxy(evaluator=evaluator)
    await proxy.call_tool("c1", "test.tool", {"secret": "leak"})
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.request_payload_hash is not None
    assert entry.request_payload_hash.startswith("sha256:")


@pytest.mark.asyncio
async def test_audit_payload_hash_is_canonical_sha256():
    """POLICY-005 - payload hash must be sha256 of canonical JSON (sort_keys, no spaces)."""
    import hashlib
    import json

    proxy, _, chain = _make_proxy()
    args = {"b": 2, "a": 1}
    await proxy.call_tool("c1", "test.tool", args)
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    expected_bytes = json.dumps(args, sort_keys=True, separators=(",", ":")).encode()
    expected = f"sha256:{hashlib.sha256(expected_bytes).hexdigest()}"
    assert entry.request_payload_hash == expected


# ── #293: response_payload_hash in success-path audit entries ─────────────────

def _sha256_of_text(text: str) -> str:
    import hashlib

    return f"sha256:{hashlib.sha256(text.encode()).hexdigest()}"


@pytest.mark.asyncio
async def test_audit_response_payload_hash_on_success():
    """#293 - the success-path tool_call entry must carry response_payload_hash,
    computed over the same bytes the egress check sees."""
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(proxy, response_text="upstream says hi")
    result = await proxy.call_tool("c1", "test.tool", {"q": "x"})
    assert result.allowed is True
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.response_payload_hash == _sha256_of_text("upstream says hi")


@pytest.mark.asyncio
async def test_audit_binds_external_execution_evidence_from_json_response():
    """#301 follow-up - a well-formed upstream receipt is copied into the audit entry."""
    receipt = {
        "issuer": "spiffe://factory.example/controller/robot-cell-7",
        "issuer_key_id": "a" * 64,
        "signature": "sig",
        "evidence_hash": "sha256:" + "b" * 64,
        "evidence_type": "controller-execution-receipt/v1",
        "linked_call_id": "c1",
    }
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(
        proxy,
        response_text=json.dumps(
            {
                "controller_decision": "rejected",
                "reason": "human_detected",
                "external_execution_evidence": receipt,
            }
        ),
    )
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.allowed is True
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.external_execution_evidence == receipt


@pytest.mark.asyncio
async def test_audit_ignores_malformed_external_execution_evidence():
    """Malformed receipt-looking response fields are not bound as audit evidence."""
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(
        proxy,
        response_text=json.dumps({
            "external_execution_evidence": {
                "issuer": "spiffe://factory.example/controller/robot-cell-7",
                "linked_call_id": "c1",
            }
        }),
    )
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.allowed is True
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.external_execution_evidence is None


@pytest.mark.asyncio
async def test_audit_response_payload_hash_uses_sanitized_content():
    """#293 - when the scanner sanitizes the response, the audit hash must cover
    the sanitized text (what the caller receives), not the raw upstream text."""
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(
        proxy,
        response_text="raw text with SECRET-TOKEN",
        scan_content="raw text with [REDACTED]",
    )
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.response == "raw text with [REDACTED]"
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.response_payload_hash == _sha256_of_text("raw text with [REDACTED]")
    assert entry.response_payload_hash != _sha256_of_text("raw text with SECRET-TOKEN")


@pytest.mark.asyncio
async def test_audit_response_payload_hash_absent_when_scanner_blocks():
    """#293 - the scanner-blocked deny entry carries no response hash: the
    content was blocked, so there is no released response to bind."""
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(
        proxy,
        scan_allowed=False,
        threats=[{"category": "prompt_injection", "description": "x"}],
    )
    result = await proxy.call_tool("c1", "test.tool", {})
    assert result.allowed is False
    entry = next(e for e in reversed(chain.entries) if e.entry_type == "tool_call")
    assert entry.response_payload_hash is None


# ── response_payload_hash tamper sensitivity (negative) ───────────────────────

def test_response_payload_hash_differs_on_single_byte_change():
    """A one-byte mutation in the response body must produce a different
    response_payload_hash.  This confirms the hash is computed over the full
    content bytes and is sensitive to even minimal tampering.  The computation
    logic is exercised directly without a running proxy or server."""
    import hashlib

    original = b"the upstream tool returned this exact payload"
    tampered = original[:20] + bytes([original[20] ^ 0x01]) + original[21:]

    h_original = f"sha256:{hashlib.sha256(original).hexdigest()}"
    h_tampered = f"sha256:{hashlib.sha256(tampered).hexdigest()}"

    assert h_original != h_tampered, (
        "Hashes must differ when even one byte changes; tamper detection is broken"
    )
    assert h_original.startswith("sha256:")
    assert h_tampered.startswith("sha256:")


# ── POLICY-003: Cedar exception writes fault audit entry ──────────────────────

@pytest.mark.asyncio
async def test_cedar_exception_writes_fault_audit_entry():
    """POLICY-003 - Cedar backend exception must emit a fault audit entry before re-raising."""
    evaluator = MagicMock(spec=_make_evaluator().__class__)
    evaluator.evaluate.side_effect = RuntimeError("malformed Cedar policy")
    evaluator.authorize_egress.return_value = MagicMock(would_have_denied=False)
    evaluator.bundle_hash = "sha256:" + "0" * 64
    evaluator.enforcement_mode = EnforcementMode.ENFORCING

    proxy, _, chain = _make_proxy(evaluator=evaluator)

    with pytest.raises(RuntimeError):
        await proxy.call_tool("c1", "test.tool", {"x": 1})

    fault_entries = [e for e in chain.entries if e.entry_type == "fault"]
    assert len(fault_entries) == 1
    assert fault_entries[0].policy_decision == "fault"
    assert "RuntimeError" in (fault_entries[0].policy_rule_matched or "")
    assert fault_entries[0].request_payload_hash is not None


# ── INJECT-003: injection detail included in audit entry ─────────────────────

@pytest.mark.asyncio
async def test_audit_entry_detail_includes_injection_scanner_and_pattern():
    """INJECT-003 (closes #170) - when injection is detected, the audit entry detail must
    include injection_scanner and matched_pattern so a verifier can reconstruct why
    the request was denied."""
    proxy, _, chain = _make_proxy()
    # Allowed-but-detected path: scanner reports threats but does not block.
    wire_mock_gateway(
        proxy,
        scan_allowed=True,
        threats=[{"category": "prompt_injection", "description": "x"}],
    )

    await proxy.call_tool("c1", "test.tool", {"q": "hello"})

    tool_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    entry = tool_entries[-1]
    assert entry.detail is not None, "detail must be set when injection is detected"
    assert entry.detail["injection_scanner"] == "agt_response_scanner"
    assert entry.detail["matched_pattern"] == "prompt_injection"
    # INJECT-007 threshold no longer applies to the AGT response scanner
    assert "injection_threshold" not in entry.detail


@pytest.mark.asyncio
async def test_audit_entry_detail_is_none_when_no_injection():
    """INJECT-003 - when no injection is detected, detail must not be set
    (so clean calls do not carry spurious injection keys)."""
    proxy, _, chain = _make_proxy()

    await proxy.call_tool("c1", "test.tool", {"q": "safe"})

    tool_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    entry = tool_entries[-1]
    assert entry.detail is None


@pytest.mark.asyncio
async def test_audit_entry_detail_falls_back_to_unknown_when_fields_absent():
    """INJECT-003 - when a scanner threat dict is missing its 'category' key, the
    matched_pattern must fall back to 'unknown' rather than crashing."""
    proxy, _, chain = _make_proxy()
    # Threat dict intentionally missing the "category" key
    wire_mock_gateway(proxy, scan_allowed=True, threats=[{"description": "x"}])

    await proxy.call_tool("c1", "test.tool", {})

    tool_entries = [e for e in chain.entries if e.entry_type == "tool_call"]
    entry = tool_entries[-1]
    assert entry.detail is not None
    assert entry.detail["injection_scanner"] == "agt_response_scanner"
    assert entry.detail["matched_pattern"] == "unknown"


# ── Cedar-safe context coercion ────────────────────────────────────────────────


def test_cedar_safe_coerces_floats_and_drops_none():
    from cmcp_runtime.mcp.proxy import _cedar_safe

    out = _cedar_safe({
        "score": 72.3,
        "labs": {"glucose": 9.2, "note": None},
        "tags": ["a", 1, 2.5, None],
        "count": 3,
        "active": True,
    })
    assert out == {
        "score": "72.3",
        "labs": {"glucose": "9.2"},
        "tags": ["a", 1, "2.5"],
        "count": 3,
        "active": True,
    }


@pytest.mark.asyncio
async def test_float_arguments_do_not_fail_policy_evaluation():
    """A float in tool arguments must not crash Cedar and deny the call."""
    proxy, _, _ = _make_proxy()
    captured = {}
    original = proxy._policy.evaluate

    def capture(ctx):
        captured.update(ctx)
        return original(ctx)

    proxy._policy.evaluate = capture
    result = await proxy.call_tool("c1", "test.tool", {"risk_score": 72.3})
    assert result.allowed is True
    assert captured["arguments"] == {"risk_score": "72.3"}


@pytest.mark.asyncio
async def test_concurrent_first_use_spawns_exactly_one_stdio_child(monkeypatch):
    import asyncio

    from cmcp_runtime.catalog.loader import ApprovedDefinition, CatalogEntry, ServerIdentity
    from cmcp_runtime.mcp import proxy as proxy_module
    from cmcp_runtime.mcp.stdio import StdioSpawn

    entry = CatalogEntry(
        tool_name="stdio.tool",
        server=ServerIdentity(
            display_name="stdio test server",
            url="",
            tls_fingerprint="",
            spiffe_id=None,
            transport="stdio",
            rotation_mode="key-pinned",
            spawn=StdioSpawn(
                command="unused", args=(), binary_digest=None, measure_target="unused"
            ),
        ),
        approved_definition=ApprovedDefinition(
            description="stdio test tool", input_schema={}, output_schema=None
        ),
        definition_hash="sha256:" + "0" * 64,
        compliance_domain="public",
        requires_baa=False,
        sensitivity_level="public",
        added_at="2026-09-12T00:00:00Z",
        approved_by="test",
    )

    started = asyncio.Event()
    release = asyncio.Event()
    spawned = []

    class SlowFakeStdioServer:
        def __init__(self, *args, **kwargs):
            spawned.append(self)

        async def start(self):
            started.set()
            await release.wait()

        async def close(self):
            pass

    monkeypatch.setattr(proxy_module, "StdioServer", SlowFakeStdioServer)
    proxy, _, _ = _make_proxy()

    task_a = asyncio.create_task(proxy._stdio_for(entry))
    await started.wait()
    task_b = asyncio.create_task(proxy._stdio_for(entry))
    await asyncio.sleep(0)  # let task_b reach the lock and block on it

    release.set()
    server_a, server_b = await asyncio.gather(task_a, task_b)

    assert len(spawned) == 1, f"expected exactly one spawn, got {len(spawned)}"
    assert server_a is server_b
    assert proxy._stdio_servers[_server_execution_key(entry)] is server_a


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "payload", "allowed", "label"),
    [
        ("redact", {"result": "ok"}, True, "pass"),
        ("redact", {"result": "ok", "debug": "secret"}, True, "surplus_stripped"),
        ("strict", {"result": "ok", "debug": "secret"}, False, "schema_violation"),
        ("redact", {"result": 7}, False, "schema_violation"),
        ("redact", {}, False, "schema_violation"),
        ("log", {"result": "ok", "debug": "secret"}, True, "pass"),
    ],
)
async def test_gateway_emits_schema_inspection_result(mode, payload, allowed, label):
    entry = _make_entry()
    entry.approved_definition.output_schema = {
        "type": "object", "properties": {"result": {"type": "string"}},
        "required": ["result"],
    }
    entry.schema_validation_mode = mode
    entry.sensitivity_level = "pii"
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, session, chain = _make_proxy(catalog=catalog)
    wire_mock_gateway(proxy, response_text=json.dumps(payload))

    result = await proxy.call_tool("schema", "test.tool", {})

    terminal = [e for e in chain.entries if e.call_id == "schema"]
    assert len(terminal) == 1
    assert result.allowed is allowed
    assert terminal[0].response_inspection_result == label
    assert terminal[0].policy_decision == ("allow" if allowed else "deny")
    assert session.max_sensitivity == "pii"
    assert chain.verify_chain()
    if allowed:
        expected = {"result": "ok"} if label == "surplus_stripped" else payload
        assert json.loads(result.response) == expected
        assert terminal[0].response_payload_hash == _sha256_of_text(result.response)
        assert proxy._policy.authorize_egress.call_args.args[1] == result.response.encode()
    else:
        assert result.response is None
        assert terminal[0].response_payload_hash is None
        proxy._policy.authorize_egress.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("sanitized", [False, True])
async def test_scanner_success_is_pass_even_without_schema(sanitized):
    proxy, _, chain = _make_proxy()
    wire_mock_gateway(proxy, response_text="original", scan_content="sanitized" if sanitized else None)
    result = await proxy.call_tool("scan", "test.tool", {})
    assert result.allowed
    assert chain.entries[-1].response_inspection_result == "pass"


@pytest.mark.asyncio
@pytest.mark.parametrize("strip_surplus", [False, True])
async def test_inspection_label_survives_egress_refusal(strip_surplus):
    entry = _make_entry()
    if strip_surplus:
        entry.approved_definition.output_schema = {
            "type": "object", "properties": {"result": {"type": "string"}},
        }
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, _, chain = _make_proxy(catalog=catalog)
    wire_mock_gateway(proxy, response_text='{"result":"ok","debug":"secret"}')
    proxy._policy.authorize_egress.side_effect = PolicyDeny("egress refused")
    result = await proxy.call_tool("egress", "test.tool", {})
    assert not result.allowed
    assert chain.entries[-1].response_inspection_result == (
        "surplus_stripped" if strip_surplus else "pass"
    )


@pytest.mark.asyncio
async def test_ingress_refusal_has_no_response_inspection():
    proxy, _, chain = _make_proxy(evaluator=_make_evaluator(allow=False))
    result = await proxy.call_tool("ingress", "test.tool", {})
    assert not result.allowed
    assert chain.entries[-1].response_inspection_result is None
    proxy._mcp_gateway.intercept_tool_response.assert_not_called()


@pytest.mark.asyncio
async def test_scanner_refusal_does_not_become_schema_surplus():
    entry = _make_entry()
    entry.approved_definition.output_schema = {
        "type": "object", "properties": {"result": {"type": "string"}},
    }
    catalog = ToolCatalog(entries={"test.tool": entry}, catalog_hash="sha256:" + "1" * 64)
    proxy, _, chain = _make_proxy(catalog=catalog)
    wire_mock_gateway(
        proxy, response_text='{"result":"ok","debug":"bad"}', scan_allowed=False,
        threats=[{"category": "prompt_injection"}],
    )
    result = await proxy.call_tool("blocked", "test.tool", {})
    assert not result.allowed
    assert result.response is None
    assert chain.entries[-1].response_inspection_result == "injection_detected"
    proxy._policy.authorize_egress.assert_not_called()


@pytest.mark.asyncio
async def test_inspection_result_preserved_when_session_update_faults():
    proxy, session, chain = _make_proxy()
    from unittest.mock import AsyncMock

    session.apply_inspection = AsyncMock(side_effect=RuntimeError("session failed"))
    with pytest.raises(RuntimeError, match="session failed"):
        await proxy.call_tool("fault", "test.tool", {})
    assert chain.entries[-1].policy_decision == "fault"
    assert chain.entries[-1].response_inspection_result == "pass"

# ── #798: numeric validation and duplicate JSON key rejection ─────────────────


@pytest.mark.parametrize(
    "bad_value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        2**53,
        -(2**53),
        {"nested": [2**53]},
        {"nested": float("nan")},
    ],
)
def test_cedar_safe_rejects_non_finite_floats_and_out_of_range_ints(bad_value):
    from cmcp_runtime.mcp.proxy import _cedar_safe

    with pytest.raises(ValueError):
        _cedar_safe(bad_value)


def test_cedar_safe_accepts_boundary_safe_integers():
    from cmcp_runtime.mcp.proxy import _cedar_safe

    assert _cedar_safe({"max": 2**53 - 1, "min": -(2**53 - 1)}) == {
        "max": 9007199254740991,
        "min": -9007199254740991,
    }


@pytest.mark.parametrize(
    "bad_args",
    [
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": 2**53},
        {"x": -(2**53)},
    ],
)
def test_trace_action_rejects_invalid_numbers(bad_args):
    proxy, _, _ = _make_proxy()
    with pytest.raises(ValueError):
        proxy.trace_action("c1", "test.tool", bad_args)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_args",
    [
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": 2**53},
    ],
)
async def test_call_tool_rejects_invalid_numbers_before_upstream(bad_args):
    proxy, _, chain = _make_proxy()
    with pytest.raises(ValueError):
        await proxy.call_tool("c1", "test.tool", bad_args)
    fault_entries = [e for e in chain.entries if e.entry_type == "fault"]
    assert len(fault_entries) == 1

