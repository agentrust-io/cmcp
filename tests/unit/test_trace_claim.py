"""Tests for TRACE Claim generation and signing (cmcp TRACE profile)."""

from __future__ import annotations

import base64
import json
import pathlib

import jsonschema
import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cmcp_runtime.audit.chain import AuditChain
from cmcp_runtime.audit.keys import SigningKey
from cmcp_runtime.audit.trace_claim import (
    AgentIdentityInfo,
    AttestationReportInfo,
    CallGraphSummary,
    CallSummary,
    PolicyBundleInfo,
    RuntimeClaim,
    ToolCatalogInfo,
    _to_dict,
    canonical_json,
    generate_trace_claim,
    sign_trace_claim,
)


def _make_report() -> AttestationReportInfo:
    return AttestationReportInfo(
        provider="software-only",
        measurement="DEVELOPMENT_ONLY_NOT_FOR_PRODUCTION",
        report_data="aa" * 32,
        attestation_generated_at="2026-06-04T00:00:00+00:00",
        attestation_validity_seconds=86400,
    )


def _make_call_summary() -> CallSummary:
    return CallSummary(
        tool_calls_total=2,
        tool_calls_allowed=1,
        tool_calls_denied=1,
        tool_calls_faulted=0,
        tools_invoked=["crm.query"],
        session_max_sensitivity="pii",
        call_graph_summary=CallGraphSummary(
            compliance_domains_touched=["pii"],
            cross_boundary_events=[],
        ),
    )


def _make_claim(signing_key: SigningKey | None = None) -> RuntimeClaim:
    key = signing_key or SigningKey()
    sign = signing_key is not None
    chain = AuditChain("sess-001")
    return generate_trace_claim(
        session_id="sess-001",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        do_sign=sign,
    )


# ── canonical_json ────────────────────────────────────────────────────────────


def test_canonical_json_is_deterministic():
    d = {"b": 2, "a": 1, "signature": "sig"}
    assert canonical_json(d) == canonical_json(d)


def test_canonical_json_excludes_signature():
    d = {"a": 1, "signature": "should-be-excluded"}
    result = json.loads(canonical_json(d))
    assert "signature" not in result
    assert "a" in result


def test_canonical_json_sorted_keys():
    d = {"z": 3, "a": 1, "m": 2}
    result = canonical_json(d).decode()
    assert result.index('"a"') < result.index('"m"') < result.index('"z"')


def test_signature_uses_rfc8785_for_unicode_and_exponents():
    key = SigningKey()
    claim = _make_claim(key)
    claim.gateway.call_summary.tools_invoked = ["café_lookup"]
    from cmcp_runtime.audit.trace_claim import KillSwitchState

    claim.gateway.kill_switch = KillSwitchState(
        enabled=True, window_seconds=60, deny_rate_threshold=1e-7, min_calls=5
    )
    claim.signature = sign_trace_claim(claim, key)
    data = _to_dict(claim)
    signature = base64.urlsafe_b64decode(data["signature"] + "==")
    body = {k: v for k, v in data.items() if k != "signature"}
    Ed25519PublicKey.from_public_bytes(key.public_key_bytes).verify(signature, rfc8785.dumps(body))
    from cmcp_verify.verify import _verify_signature

    assert _verify_signature(data)[0]


def test_canonical_json_uses_utf16_key_order():
    value = {"cmcp_version": "1.1", "\uffff": 1, "\U00010000": 2, "café": 1e-7}
    assert (
        canonical_json(value)
        == '{"café":1e-7,"cmcp_version":"1.1","\U00010000":2,"\uffff":1}'.encode()
    )


@pytest.mark.parametrize("invalid", [float("nan"), "\ud800", 2**53])
def test_invalid_jcs_claim_fails_closed(invalid):
    from cmcp_verify.verify import _verify_signature

    data = _to_dict(_make_claim(SigningKey()))
    data["invalid"] = invalid
    valid, error = _verify_signature(data)
    assert not valid
    assert "cannot be canonicalized" in error


# ── generate_trace_claim ──────────────────────────────────────────────────────


def test_generate_claim_version():
    claim = _make_claim()
    assert claim.cmcp_version == "1.1"


def test_generate_claim_RUNTIME_VERSION():
    """CONF-006: gateway_version must appear in GatewayAddenda."""
    claim = _make_claim()
    assert isinstance(claim.gateway.gateway_version, str)
    assert len(claim.gateway.gateway_version) > 0


def test_generate_claim_RUNTIME_VERSION_is_string_or_unknown():
    """CONF-006: gateway_version is a non-empty string; 'unknown' is the valid fallback."""
    from cmcp_runtime.audit.trace_claim import _RUNTIME_VERSION
    assert isinstance(_RUNTIME_VERSION, str)
    assert len(_RUNTIME_VERSION) > 0



# ── AUDIT-005: sequence_number and prev_claim_hash ────────────────────────────


def test_generate_claim_sequence_number_default():
    """AUDIT-005: sequence_number defaults to 1."""
    claim = _make_claim()
    assert claim.gateway.sequence_number == 1


def test_generate_claim_sequence_number_custom():
    """AUDIT-005: sequence_number is included in the claim."""
    key = SigningKey()
    chain = AuditChain("sess-001")
    claim = generate_trace_claim(
        session_id="sess-001",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        sequence_number=7,
        do_sign=False,
    )
    assert claim.gateway.sequence_number == 7


def test_generate_claim_prev_claim_hash_default_none():
    """AUDIT-005: prev_claim_hash is None when not provided."""
    claim = _make_claim()
    assert claim.gateway.prev_claim_hash is None


def test_generate_claim_prev_claim_hash_set():
    """AUDIT-005: prev_claim_hash is included when provided."""
    key = SigningKey()
    chain = AuditChain("sess-001")
    prev_hash = "sha256:" + "a" * 64
    claim = generate_trace_claim(
        session_id="sess-001",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        prev_claim_hash=prev_hash,
        do_sign=False,
    )
    assert claim.gateway.prev_claim_hash == prev_hash


def test_generate_claim_session_id():
    claim = _make_claim()
    assert claim.gateway.session_id == "sess-001"


def test_generate_claim_subject_is_gateway_identity():
    claim = _make_claim()
    assert claim.trace.subject.startswith("spiffe://cmcp.gateway/tee/")
    assert claim.gateway.session_id == "sess-001"


def test_generate_claim_cnf_jwk():
    key = SigningKey()
    claim = _make_claim(signing_key=key)
    assert claim.trace.cnf.jwk.kty == "OKP"
    assert claim.trace.cnf.jwk.crv == "Ed25519"
    assert claim.trace.cnf.jwk.x is not None
    # JWK x must decode to the same bytes as the public key
    x_b64 = claim.trace.cnf.jwk.x + "=="
    assert base64.urlsafe_b64decode(x_b64) == bytes.fromhex(key.public_key_hex)


def test_generate_claim_unsigned_has_empty_signature():
    claim = _make_claim(signing_key=None)
    assert claim.signature == ""


def test_generate_claim_signed_has_signature():
    key = SigningKey()
    claim = _make_claim(signing_key=key)
    assert len(claim.signature) > 0


def test_generate_claim_signature_verifiable():
    """TRACE-002 - signature verifies against trace.cnf.jwk."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = SigningKey()
    claim = _make_claim(signing_key=key)

    claim_dict = _to_dict(claim)
    body = canonical_json(claim_dict)
    sig_bytes = base64.urlsafe_b64decode(claim.signature + "==")

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.public_key_hex))
    pub.verify(sig_bytes, body)  # raises InvalidSignature if wrong


def test_generate_claim_tee_key_consistent_in_session():
    """ATTEST-003 - same JWK across all claims produced with the same signing key."""
    key = SigningKey()
    c1 = _make_claim(signing_key=key)
    c2 = _make_claim(signing_key=key)
    assert c1.trace.cnf.jwk.x == c2.trace.cnf.jwk.x


def test_generate_claim_audit_chain_fields():
    chain = AuditChain("sess-002")
    chain.append("tool_call", call_id="c1", tool_name="t", policy_decision="allow")
    key = SigningKey()
    claim = generate_trace_claim(
        session_id="sess-002",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="advisory",
            policy_version="0.1",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        do_sign=False,
    )
    assert claim.gateway.audit_chain.root == chain.chain_root
    assert claim.gateway.audit_chain.tip == chain.chain_tip
    assert claim.gateway.audit_chain.length == 2  # session_start + tool_call


def test_generate_claim_enforcement_mode_mapped():
    """'enforcing' in PolicyBundleInfo maps to 'enforce' in the canonical TRACE field."""
    key = SigningKey()
    chain = AuditChain("sess-001")
    claim = generate_trace_claim(
        session_id="sess-001",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        do_sign=False,
    )
    assert claim.trace.policy.enforcement_mode == "enforce"


def test_generate_claim_software_only_platform():
    """software-only provider gets its own platform value, never tpm2."""
    claim = _make_claim()
    assert claim.trace.runtime.platform == "software-only"
    assert claim.trace.runtime.firmware_version == "software-only-dev-mode"


def test_generate_claim_agent_identity_binding():
    key = SigningKey()
    chain = AuditChain("sess-001")
    claim = generate_trace_claim(
        session_id="sess-001",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        agent_identity=AgentIdentityInfo(
            manifest_id="0197739a-8c00-7000-8000-000000000001",
            agent_id="spiffe://factory.example/agent/material-movement/dev",
            authenticated_subject="spiffe://factory.example/agent/material-movement/dev",
            subject_source="config",
            issuer="spiffe://factory.example/signing-authority/development",
            issuer_key_id="a" * 64,
            policy_bundle_hash="sha256:" + "0" * 64,
            tool_catalog_hash="sha256:" + "1" * 64,
        ),
        do_sign=False,
    )
    assert claim.gateway.agent_identity is not None
    assert (
        claim.gateway.agent_identity.agent_id
        == "spiffe://factory.example/agent/material-movement/dev"
    )
    assert claim.gateway.agent_identity.subject_source == "config"
    # #425: no code path supplies agent key bytes yet, so this is always absent.
    assert claim.gateway.agent_identity.agent_key_thumbprint is None


def test_generate_claim_agent_key_thumbprint_round_trips_when_supplied():
    """#425 schema-level check: if a producer does supply agent_key_thumbprint,
    generate_trace_claim carries it through untouched. Not exercised by any real
    runtime path yet (see manager.py) - this only proves the plumbing works.
    """
    key = SigningKey()
    chain = AuditChain("sess-002")
    thumbprint = "sha256:" + "a" * 64
    claim = generate_trace_claim(
        session_id="sess-002",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        agent_identity=AgentIdentityInfo(
            manifest_id="0197739a-8c00-7000-8000-000000000001",
            agent_id="spiffe://factory.example/agent/material-movement/dev",
            authenticated_subject="spiffe://factory.example/agent/material-movement/dev",
            subject_source="svid",
            issuer="spiffe://factory.example/signing-authority/development",
            issuer_key_id="a" * 64,
            policy_bundle_hash="sha256:" + "0" * 64,
            tool_catalog_hash="sha256:" + "1" * 64,
            agent_key_thumbprint=thumbprint,
        ),
        do_sign=False,
    )
    assert claim.gateway.agent_identity is not None
    assert claim.gateway.agent_identity.agent_key_thumbprint == thumbprint


# ── RuntimeClaim Pydantic validation ─────────────────────────────────────────


def test_gateway_claim_roundtrips_through_dict():
    """RuntimeClaim serializes and re-validates cleanly."""
    claim = _make_claim()
    d = _to_dict(claim)
    RuntimeClaim.model_validate(d)


def test_to_dict_includes_signature_field():
    """signature="" must appear in serialized dict even when empty."""
    claim = _make_claim(signing_key=None)
    d = _to_dict(claim)
    assert "signature" in d
    assert d["signature"] == ""


# ── CRYPTO-003: nonce binding ─────────────────────────────────────────────────


def test_build_runtime_valid_report_data_produces_nonce():
    """CRYPTO-003: valid hex report_data must produce a nonce in RuntimeInfo."""
    from cmcp_runtime.audit.trace_claim import AttestationReportInfo, _build_runtime
    report = AttestationReportInfo(
        provider="sev-snp",
        measurement="sha256:" + "a" * 64,
        report_data="deadbeef" * 8,  # valid hex
        attestation_generated_at="2026-06-06T00:00:00+00:00",
        attestation_validity_seconds=86400,
    )
    runtime = _build_runtime(report)
    assert runtime.nonce is not None


def test_build_runtime_malformed_report_data_raises():
    """CRYPTO-003: malformed report_data must raise ValueError, not set nonce=None."""
    import pytest

    from cmcp_runtime.audit.trace_claim import AttestationReportInfo, _build_runtime
    report = AttestationReportInfo(
        provider="sev-snp",
        measurement="sha256:" + "a" * 64,
        report_data="not-hex!!",
        attestation_generated_at="2026-06-06T00:00:00+00:00",
        attestation_validity_seconds=86400,
    )
    with pytest.raises(ValueError, match="malformed report_data"):
        _build_runtime(report)


# ── AUDIT-003: unknown provider rejected ──────────────────────────────────────


def test_build_runtime_unknown_provider_raises():
    """AUDIT-003: unknown attestation provider must be rejected, not silently accepted."""
    import pytest

    from cmcp_runtime.audit.trace_claim import AttestationReportInfo, _build_runtime
    report = AttestationReportInfo(
        provider="unknown-cloud-magic",
        measurement="sha256:" + "a" * 64,
        report_data="aa" * 32,
        attestation_generated_at="2026-06-06T00:00:00+00:00",
        attestation_validity_seconds=86400,
    )
    with pytest.raises(ValueError, match="not in the allowed set"):
        _build_runtime(report)


def test_build_runtime_all_known_providers_accepted():
    """AUDIT-003: every provider in the allowed set must succeed without raising."""
    from cmcp_runtime.audit.trace_claim import (
        _PROVIDER_MAP,
        AttestationReportInfo,
        _build_runtime,
    )
    for provider in _PROVIDER_MAP:
        report = AttestationReportInfo(
            provider=provider,
            measurement="sha256:" + "a" * 64,
            report_data="aa" * 32,
            attestation_generated_at="2026-06-06T00:00:00+00:00",
            attestation_validity_seconds=86400,
        )
        _build_runtime(report)  # must not raise


# ── #654: unknown enforcement mode rejected ─────────────────────────────────────


@pytest.mark.parametrize("mode", ["enforce", "declared", "audit-only", "ENFORCING", "", "Enforcing"])
def test_build_policy_unknown_enforcement_mode_raises(mode):
    """#654: an unrecognised mode was signed as "advisory", asserting an evaluation."""
    from cmcp_runtime.audit.trace_claim import PolicyBundleInfo, _build_policy

    bundle = PolicyBundleInfo(hash="sha256:" + "a" * 64, enforcement_mode=mode, policy_version="1")
    with pytest.raises(ValueError, match="not in the allowed set"):
        _build_policy(bundle)


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("enforcing", "enforce"), ("advisory", "advisory"), ("silent", "silent")],
)
def test_build_policy_known_enforcement_modes_map(mode, expected):
    from cmcp_runtime.audit.trace_claim import PolicyBundleInfo, _build_policy

    bundle = PolicyBundleInfo(hash="sha256:" + "a" * 64, enforcement_mode=mode, policy_version="1")
    assert _build_policy(bundle).enforcement_mode == expected


# ── tool_transcript entries (#126) ──────────────────────────────────────────────


def _three_entries() -> list:
    from cmcp_runtime.audit.trace_claim import ToolTranscriptEntry

    return [
        ToolTranscriptEntry(tool_name="document_reader", data_class="confidential", decision="allow"),
        ToolTranscriptEntry(tool_name="credit_score_lookup", data_class="confidential", decision="allow"),
        ToolTranscriptEntry(tool_name="risk_report_writer", data_class="internal", decision="advisory_deny"),
    ]


def _claim_with_entries() -> RuntimeClaim:
    chain = AuditChain("sess-126")
    return generate_trace_claim(
        session_id="sess-126",
        signing_key=SigningKey(),
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64, enforcement_mode="enforcing", policy_version="1.0.0"
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        transcript_entries=_three_entries(),
        do_sign=False,
    )


def test_transcript_entries_present_and_ordered():
    claim = _claim_with_entries()
    entries = claim.gateway.transcript_entries
    assert entries is not None
    assert [e.tool_name for e in entries] == [
        "document_reader",
        "credit_score_lookup",
        "risk_report_writer",
    ]
    assert [e.decision for e in entries] == ["allow", "allow", "advisory_deny"]


def test_transcript_hash_is_audit_chain_tip():
    """Acceptance #1: tool_transcript.hash binds to the audit chain tip."""
    chain = AuditChain("sess-126")
    claim = generate_trace_claim(
        session_id="sess-126",
        signing_key=SigningKey(),
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64, enforcement_mode="enforcing", policy_version="1.0.0"
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        transcript_entries=_three_entries(),
        do_sign=False,
    )
    assert claim.trace.tool_transcript.hash == f"sha256:{chain.chain_tip}"
    assert claim.gateway.audit_chain.tip == chain.chain_tip


def test_transcript_entries_carry_no_payloads():
    """Privacy: serialized entries expose only tool_name, data_class, decision."""
    claim = _claim_with_entries()
    dumped = claim.model_dump(exclude_none=True)
    for entry in dumped["gateway"]["transcript_entries"]:
        assert set(entry.keys()) == {"tool_name", "data_class", "decision"}


def test_transcript_entries_hash_roundtrip():
    """A verifier can recompute the entries digest offline."""
    from cmcp_runtime.audit.trace_claim import transcript_entries_hash

    entries = _three_entries()
    h = transcript_entries_hash(entries)
    assert h.startswith("sha256:")
    assert transcript_entries_hash(entries) == h
    # A different decision changes the digest (tamper-evident).
    entries[2].decision = "allow"
    assert transcript_entries_hash(entries) != h


def test_transcript_entries_optional():
    """call_count is still set when no entries are supplied (backward compatible)."""
    claim = _make_claim()
    assert claim.gateway.transcript_entries is None
    assert claim.trace.tool_transcript.call_count == 2


# ── JSON schema conformance (#324) ──────────────────────────────────────────────


def test_software_only_claim_validates_against_json_schema():
    """A software-only claim must pass JSON schema validation (issue #324)."""
    schema_path = pathlib.Path(__file__).parents[2] / "schemas" / "trace-claim.schema.json"
    schema = json.loads(schema_path.read_text())
    claim = _make_claim()
    jsonschema.validate(instance=_to_dict(claim), schema=schema)


def test_agent_identity_binding_with_intent_hash_and_enforcement_mode_validates_against_json_schema():
    """#622: gateway.agent_identity's schema rejected intent_hash, agent_key_thumbprint,
    and enforcement_mode, three of AgentIdentityOut's fields, even though the runtime
    sets intent_hash and enforcement_mode from the Agent Manifest binding by default
    (config.py's enforcement_mode default is "enforcing", startup.py always supplies
    it). Any deployment with a manifest binding was signing a claim the project's own
    normative schema rejected. This reproduces that shape end to end and pins the fix.
    """
    schema_path = pathlib.Path(__file__).parents[2] / "schemas" / "trace-claim.schema.json"
    schema = json.loads(schema_path.read_text())
    key = SigningKey()
    chain = AuditChain("sess-622")
    claim = generate_trace_claim(
        session_id="sess-622",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        agent_identity=AgentIdentityInfo(
            manifest_id="0197739a-8c00-7000-8000-000000000001",
            agent_id="spiffe://factory.example/agent/material-movement/dev",
            authenticated_subject="spiffe://factory.example/agent/material-movement/dev",
            subject_source="config",
            issuer="spiffe://factory.example/signing-authority/development",
            issuer_key_id="a" * 64,
            policy_bundle_hash="sha256:" + "0" * 64,
            tool_catalog_hash="sha256:" + "1" * 64,
            intent_hash="sha256:" + "b" * 64,
            enforcement_mode="enforcing",
        ),
        do_sign=False,
    )
    jsonschema.validate(instance=_to_dict(claim), schema=schema)


def test_claim_schema_accepts_an_agent_key_thumbprint_on_a_live_authenticated_subject():
    """#622's third field, which the test above cannot carry.

    `agent_key_thumbprint` is the one of the three the runtime does not set yet:
    `session/manager.py` omits it deliberately because `AgentManifestBinding` carries no
    agent key bytes, and its schema description says it is "only ever set when
    subject_source names a live-authenticated source". Adding it to the `config` case
    above would pin a combination the runtime is documented never to emit as valid, so
    the coverage belongs here, with `subject_source="svid"`: the shape the schema must
    already accept on the day #425 wires a real key source.
    """
    schema_path = pathlib.Path(__file__).parents[2] / "schemas" / "trace-claim.schema.json"
    schema = json.loads(schema_path.read_text())
    key = SigningKey()
    chain = AuditChain("sess-622-thumbprint")
    claim = generate_trace_claim(
        session_id="sess-622-thumbprint",
        signing_key=key,
        attestation_report=_make_report(),
        policy_bundle=PolicyBundleInfo(
            hash="sha256:" + "0" * 64,
            enforcement_mode="enforcing",
            policy_version="1.0.0",
        ),
        tool_catalog=ToolCatalogInfo(hash="sha256:" + "1" * 64),
        call_summary=_make_call_summary(),
        audit_chain_root=chain.chain_root,
        audit_chain_tip=chain.chain_tip,
        audit_chain_length=chain.length,
        agent_identity=AgentIdentityInfo(
            manifest_id="0197739a-8c00-7000-8000-000000000002",
            agent_id="spiffe://factory.example/agent/material-movement/prod",
            authenticated_subject="spiffe://factory.example/agent/material-movement/prod",
            subject_source="svid",
            issuer="spiffe://factory.example/signing-authority/production",
            issuer_key_id="a" * 64,
            policy_bundle_hash="sha256:" + "0" * 64,
            tool_catalog_hash="sha256:" + "1" * 64,
            intent_hash="sha256:" + "b" * 64,
            agent_key_thumbprint="sha256:" + "c" * 64,
            enforcement_mode="enforcing",
        ),
        do_sign=False,
    )
    emitted = _to_dict(claim)
    assert emitted["gateway"]["agent_identity"]["agent_key_thumbprint"] == "sha256:" + "c" * 64
    jsonschema.validate(instance=emitted, schema=schema)
