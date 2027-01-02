"""Tests for startup sequence and failure handling (issue #66)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cmcp_runtime.agent_manifest import SIGNED_FIELDS, signing_pre_image
from cmcp_runtime.catalog.loader import load_catalog
from cmcp_runtime.config import EnforcementMode, load_config
from cmcp_runtime.policy.bundle import load_policy_bundle
from cmcp_runtime.startup import RuntimeContext, run_startup
from cmcp_runtime.tee.measurement import config_digest

MANIFEST = {
    "version": "1.0.0",
    "authored_at": "2026-06-04T00:00:00Z",
    "author_identity": "test@example.com",
    "commit_sha": "abc123",
}

CEDAR_POLICY = 'permit(principal, action, resource) when { true };'
SCHEMA = '{"cMCP": {}}'

CATALOG_ENTRY = {
    "tool_name": "test.tool",
    "server": {
        "display_name": "Test",
        "url": "https://test.example.com/mcp",
        "tls_fingerprint": "SHA256:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "transport": "http-sse",
    },
    "approved_definition": {"description": "test", "input_schema": {}},
    "definition_hash": "sha256:17e2f3382a5c3582d0ed6ba64511ce791a242051319529d810ff2b4fe499821a",
    "compliance_domain": "external",
    "requires_baa": False,
    "sensitivity_level": "public",
    "added_at": "2026-06-01T00:00:00Z",
    "approved_by": "test",
}

AGENT_ID = "spiffe://factory.example/agent/material-movement/dev"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _write_agent_manifest_files(
    tmp_path: Path,
    *,
    policy_hash: str,
    catalog_hash: str,
    enforcement_mode: str | None = None,
) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = hashlib.sha256(pub).hexdigest()
    policy_bundle = {"hash": policy_hash, "policy_language": "cedar"}
    if enforcement_mode is not None:
        policy_bundle["enforcement_mode"] = enforcement_mode

    manifest = {
        "@context": "https://agentmanifest.agentrust-io.com/v0.1/context.json",
        "@type": "AgentManifest",
        "manifest_id": "0197739a-8c00-7000-8000-000000000001",
        "agent_id": AGENT_ID,
        "version": "0.1",
        "issued_at": "2026-06-12T00:00:00Z",
        "expires_at": "2099-09-10T00:00:00Z",
        "issuer": "spiffe://factory.example/signing-authority/development",
        "crypto_profile": "standard",
        "artifacts": {
            # agent-manifest 0.12.0 (GHSA-6hjj-gh3c-r6wv) enforces the
            # full-binding requirement, so a manifest with no profile must
            # carry system_prompt, policy_bundle and model_identity.
            "system_prompt": {"hash": "sha256:" + "a" * 64},
            "model_identity": {"version": "example-model", "deployment_type": "api"},
            "policy_bundle": policy_bundle,
            "tool_manifest": {"catalog_hash": catalog_hash},
        },
        "delegation_chain": [],
    }
    manifest["signature"] = {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "key_type": "software",
        "signed_at": "2026-06-12T00:00:00Z",
        "signed_fields": list(SIGNED_FIELDS),
        "signature_value": _b64url(priv.sign(signing_pre_image(manifest))),
    }

    manifest_path = tmp_path / "agent-manifest.json"
    key_path = tmp_path / "manifest-public-key.json"
    manifest_path.write_text(json.dumps(manifest))
    key_path.write_text(
        json.dumps({
            "algorithm": "Ed25519",
            "key_id": key_id,
            "public_key_base64url": _b64url(pub),
            "issuers": [manifest["issuer"]],
        })
    )
    return manifest_path, key_path


@pytest.fixture
def complete_setup(tmp_path: Path, monkeypatch):
    """Set up a complete valid config + policy + catalog for startup tests."""
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    # TEE-002: DEV_MODE is frozen at import; patch the constant directly so
    # load_config() sees True even though the module was already imported.
    import cmcp_runtime.config as _cfg
    monkeypatch.setattr(_cfg, "DEV_MODE", True)

    # Config
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"

    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n"
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    return str(config_path)


def test_startup_succeeds_in_dev_mode(complete_setup):
    ctx = run_startup(complete_setup)
    assert isinstance(ctx, RuntimeContext)
    assert ctx.config.dev_mode is True
    assert ctx.config.listen_addr == "127.0.0.1:8443"
    assert ctx.signing_key is not None
    assert ctx.policy_bundle is not None
    assert ctx.catalog is not None


def test_startup_returns_gateway_context_with_all_fields(complete_setup):
    ctx = run_startup(complete_setup)
    assert ctx.tee_provider is not None
    assert ctx.attestation_report is not None
    assert ctx.attestation_report.provider == "software-only"


def test_startup_leaves_session_state_store_none_when_unconfigured(complete_setup):
    """#653 regression guard: the unconfigured default must stay unchanged."""
    ctx = run_startup(complete_setup)
    assert ctx.session_state_store is None


def test_startup_opens_the_configured_session_state_store(tmp_path, monkeypatch):
    """#653: session_state_path must be accepted and actually wired in."""
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    import cmcp_runtime.config as _cfg

    monkeypatch.setattr(_cfg, "DEV_MODE", True)

    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    state_path = tmp_path / "session-state.db"
    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\n"
        f"catalog_path: {catalog_path}\n"
        f"session_state_path: {state_path}\n"
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    from cmcp_runtime.session.store import SqliteSessionStateStore

    ctx = run_startup(str(config_path))
    try:
        assert isinstance(ctx.session_state_store, SqliteSessionStateStore)
        assert state_path.exists()
    finally:
        # An unclosed sqlite3 connection can hold the file open long enough to
        # interfere with tmp_path cleanup on Windows CI.
        ctx.session_state_store.close()


def test_startup_fails_closed_when_session_state_store_cannot_open(
    tmp_path, monkeypatch, caplog
):
    """#653: a configured store that fails to open must abort startup, not run
    silently without the persistence the operator asked for.

    Forces the failure via monkeypatch rather than an OS-level trick (e.g.
    pointing the path at a directory): this repo's CI runs both Linux and
    Windows, and this test should exercise the fail-closed wiring, not an
    unverified cross-platform filesystem behavior.
    """
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    import cmcp_runtime.config as _cfg
    import cmcp_runtime.startup as _startup

    monkeypatch.setattr(_cfg, "DEV_MODE", True)

    def _raise(*args, **kwargs):
        raise OSError("simulated open failure")

    monkeypatch.setattr(_startup, "SqliteSessionStateStore", _raise)

    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    state_path = tmp_path / "session-state.db"
    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\n"
        f"catalog_path: {catalog_path}\n"
        f"session_state_path: {state_path}\n"
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    with caplog.at_level("CRITICAL", logger="cmcp_runtime.startup"), pytest.raises(
        SystemExit
    ) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1
    # Exit code 1 alone would also pass if startup aborted for an unrelated
    # reason, so pin the event that must have caused it.
    assert any(
        "SESSION_STATE_STORE_UNAVAILABLE" in record.getMessage() for record in caplog.records
    )


def test_startup_binds_configured_agent_manifest(complete_setup):
    config_path = Path(complete_setup)
    tmp_path = config_path.parent
    policy_hash = load_policy_bundle(str(tmp_path / "policy")).bundle_hash
    catalog_hash = load_catalog(str(tmp_path / "catalog.json")).catalog_hash
    manifest_path, key_path = _write_agent_manifest_files(
        tmp_path,
        policy_hash=policy_hash,
        catalog_hash=catalog_hash,
    )
    config_path.write_text(
        config_path.read_text()
        + "\nagent_manifest:\n"
        + f"  path: {manifest_path}\n"
        + f"  trust_anchor_path: {key_path}\n"
        + f"  authenticated_subject: {AGENT_ID}\n"
    )

    ctx = run_startup(str(config_path))
    assert ctx.agent_manifest is not None
    assert ctx.agent_manifest.agent_id == AGENT_ID


def test_startup_applies_enforcement_override_before_measurement(
    complete_setup, monkeypatch
):
    import cmcp_runtime.startup as startup

    config_path = Path(complete_setup)
    default_digest = config_digest(load_config(complete_setup))
    explicit_path = config_path.with_name("explicit-advisory.yaml")
    explicit_path.write_text(
        config_path.read_text() + "attestation:\n  enforcement_mode: advisory\n"
    )
    explicit_digest = config_digest(load_config(str(explicit_path)))
    observed_digests = []
    measure_gateway = startup._measure_gateway

    def observe_measurement_config(config, tee_provider):
        observed_digests.append(config_digest(config))
        return measure_gateway(config, tee_provider)

    monkeypatch.setattr(startup, "_measure_gateway", observe_measurement_config)

    ctx = run_startup(
        complete_setup,
        enforcement_override=EnforcementMode.ADVISORY,
    )

    assert observed_digests == [explicit_digest]
    assert explicit_digest != default_digest
    assert config_digest(ctx.config) == explicit_digest
    assert ctx.config.attestation.enforcement_mode == EnforcementMode.ADVISORY


@pytest.mark.parametrize(
    "enforcement_override",
    [EnforcementMode.ADVISORY, EnforcementMode.SILENT],
)
def test_startup_rejects_override_not_authorized_by_agent_manifest(
    complete_setup, caplog, enforcement_override
):
    config_path = Path(complete_setup)
    tmp_path = config_path.parent
    policy_hash = load_policy_bundle(str(tmp_path / "policy")).bundle_hash
    catalog_hash = load_catalog(str(tmp_path / "catalog.json")).catalog_hash
    manifest_path, key_path = _write_agent_manifest_files(
        tmp_path,
        policy_hash=policy_hash,
        catalog_hash=catalog_hash,
        enforcement_mode="enforce",
    )
    config_path.write_text(
        config_path.read_text()
        + "\nagent_manifest:\n"
        + f"  path: {manifest_path}\n"
        + f"  trust_anchor_path: {key_path}\n"
        + f"  authenticated_subject: {AGENT_ID}\n"
    )

    with caplog.at_level("CRITICAL", logger="cmcp_runtime.startup"), pytest.raises(
        SystemExit
    ) as exc_info:
        run_startup(
            str(config_path),
            enforcement_override=enforcement_override,
        )

    assert exc_info.value.code == 1
    assert "AGENT_MANIFEST_BINDING_FAILED" in caplog.text
    assert "enforcement_mode" in caplog.text


def test_startup_fails_on_agent_manifest_subject_mismatch(complete_setup):
    config_path = Path(complete_setup)
    tmp_path = config_path.parent
    policy_hash = load_policy_bundle(str(tmp_path / "policy")).bundle_hash
    catalog_hash = load_catalog(str(tmp_path / "catalog.json")).catalog_hash
    manifest_path, key_path = _write_agent_manifest_files(
        tmp_path,
        policy_hash=policy_hash,
        catalog_hash=catalog_hash,
    )
    config_path.write_text(
        config_path.read_text()
        + "\nagent_manifest:\n"
        + f"  path: {manifest_path}\n"
        + f"  trust_anchor_path: {key_path}\n"
        + "  authenticated_subject: spiffe://factory.example/agent/other/dev\n"
    )

    with pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def _bind_with_anchor_issuers(complete_setup, issuers):
    """Bind a valid manifest whose trust anchor declares *issuers* (None: omit)."""
    config_path = Path(complete_setup)
    tmp_path = config_path.parent
    policy_hash = load_policy_bundle(str(tmp_path / "policy")).bundle_hash
    catalog_hash = load_catalog(str(tmp_path / "catalog.json")).catalog_hash
    manifest_path, key_path = _write_agent_manifest_files(
        tmp_path,
        policy_hash=policy_hash,
        catalog_hash=catalog_hash,
    )
    anchor = json.loads(key_path.read_text())
    if issuers is None:
        del anchor["issuers"]
    else:
        anchor["issuers"] = issuers
    key_path.write_text(json.dumps(anchor))
    config_path.write_text(
        config_path.read_text()
        + "\nagent_manifest:\n"
        + f"  path: {manifest_path}\n"
        + f"  trust_anchor_path: {key_path}\n"
        + f"  authenticated_subject: {AGENT_ID}\n"
    )
    return run_startup(str(config_path))


def test_startup_refuses_a_trust_anchor_that_authorizes_no_issuer(complete_setup, caplog):
    """Spec 5.3.3: a signature from a trusted key is not enough. A trust anchor
    written before issuer authorization existed names no issuer, so the gateway
    cannot authorize the signing key for the manifest's issuer and refuses to
    start rather than binding on the signature alone."""
    with caplog.at_level("CRITICAL", logger="cmcp_runtime.startup"), pytest.raises(
        SystemExit
    ) as exc_info:
        _bind_with_anchor_issuers(complete_setup, None)
    assert exc_info.value.code == 1
    assert any("5.3.3" in record.getMessage() for record in caplog.records)


def test_startup_refuses_a_key_not_authorized_for_the_manifest_issuer(
    complete_setup, caplog
):
    with caplog.at_level("CRITICAL", logger="cmcp_runtime.startup"), pytest.raises(
        SystemExit
    ) as exc_info:
        _bind_with_anchor_issuers(complete_setup, ["spiffe://factory.example/other-authority"])
    assert exc_info.value.code == 1
    assert any(
        "not authorized for the manifest issuer" in record.getMessage()
        for record in caplog.records
    )


def test_startup_fails_on_missing_config(tmp_path):
    """Conformance: startup exits on invalid config."""
    with pytest.raises(SystemExit) as exc_info:
        run_startup(str(tmp_path / "nonexistent.yaml"))
    assert exc_info.value.code == 1


def test_startup_fails_on_no_tee_no_dev_mode(tmp_path):
    """Conformance: ATTEST-001: no hardware TEE + no dev mode → exit 1."""
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n")
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text("[]")

    # No CMCP_DEV_MODE, no hardware TEE → should exit 1
    with patch("cmcp_runtime.tee.detect._get_provider_impl", return_value=None), \
         patch.dict(os.environ, {}, clear=True), \
         pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_fails_on_policy_hash_mismatch(complete_setup, monkeypatch):
    """Conformance: POLICY_HASH_MISMATCH → exit 1."""
    monkeypatch.setenv("CMCP_POLICY_HASH", "sha256:" + "0" * 64)
    with pytest.raises(SystemExit) as exc_info:
        run_startup(complete_setup)
    assert exc_info.value.code == 1


def test_startup_fails_on_catalog_hash_mismatch(complete_setup, monkeypatch):
    """Conformance: CATALOG_HASH_MISMATCH → exit 1."""
    monkeypatch.setenv("CMCP_CATALOG_HASH", "sha256:" + "0" * 64)
    with pytest.raises(SystemExit) as exc_info:
        run_startup(complete_setup)
    assert exc_info.value.code == 1


def test_startup_fails_when_policy_hash_unset_and_not_dev_mode(tmp_path):
    """POLICY-001 (CRITICAL): CMCP_POLICY_HASH must be set outside dev mode."""
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n")
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    env = {"CMCP_DEV_MODE": "0"}
    with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_refuses_reload_interval_alongside_a_pinned_policy_hash(tmp_path):
    """POLICY-003: a pinned hash plus automatic reload can never update a policy.

    Every reload re-validates against the pinned hash, so a changed bundle is
    always rejected and the old policy keeps being enforced. Configuring both is
    guaranteed-inert, so it is refused at startup instead of discovered in
    production. See docs/spec/policy-hot-reload.md.
    """
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\n"
        f"catalog_path: {catalog_path}\n"
        "policy_reload_interval_seconds: 60\n"
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    from cmcp_runtime.policy.bundle import _canonical_bundle_hash

    manifest_raw = json.loads((policy_dir / "manifest.json").read_text())
    computed = _canonical_bundle_hash(manifest_raw, {"allow.cedar": CEDAR_POLICY}, SCHEMA)

    env = {"CMCP_DEV_MODE": "0", "CMCP_POLICY_HASH": f"sha256:{computed}"}
    with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_allows_reload_alongside_a_pinned_signing_key(tmp_path, monkeypatch):
    """POLICY-004: a pinned signing key is the anchor that authorises change.

    The POLICY-003 refusal must not extend to this: a hash pins one artifact and
    cannot authorise a new one, but a key approves any bundle the authority signs,
    which is exactly what reload needs. Both pins together is the supported
    production shape.
    """
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from cmcp_runtime.policy.bundle import load_policy_bundle, signing_pre_image

    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\n"
        f"catalog_path: {catalog_path}\n"
        "policy_reload_interval_seconds: 60\n"
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    unsigned = load_policy_bundle(str(policy_dir))
    signature = private.sign(signing_pre_image(unsigned.bundle_hash))
    manifest = json.loads((policy_dir / "manifest.json").read_text())
    manifest["signature"] = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    (policy_dir / "manifest.json").write_text(json.dumps(manifest))

    # Dev mode, because this host has no TEE and a non-dev start is refused for
    # that unrelated reason. Both pins are still set, which is what exercises the
    # POLICY-003 guard: hash + interval alone is refused, hash + interval + key
    # must be allowed.
    import cmcp_runtime.config as _cfg

    monkeypatch.setattr(_cfg, "DEV_MODE", True)
    catalog_hash = load_catalog(str(catalog_path)).catalog_hash
    env = {
        "CMCP_DEV_MODE": "1",
        "CMCP_POLICY_HASH": unsigned.bundle_hash,
        "CMCP_POLICY_SIGNING_KEY": public.hex(),
        "CMCP_CATALOG_HASH": catalog_hash,
    }
    with patch.dict(os.environ, env, clear=True):
        try:
            ctx = run_startup(str(config_path))
        except SystemExit as exc:  # pragma: no cover - diagnostic
            pytest.fail(f"startup refused a signed reload configuration: exit {exc.code}")
    assert ctx.config.policy_reload_interval_seconds == 60
    assert ctx.policy_bundle.bundle.manifest.signature is not None


@pytest.mark.parametrize("key", ["nonsense!!", "ab", "00" * 31])
def test_startup_refuses_a_malformed_signing_key(tmp_path, key):
    """A key that cannot be a 32-byte Ed25519 public key is a config error, not
    something to pad, truncate, or ignore."""
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n")
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    env = {"CMCP_DEV_MODE": "1", "CMCP_POLICY_SIGNING_KEY": key}
    with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_allows_reload_interval_in_dev_mode(complete_setup):
    """Dev mode pins no hash, so reload is the one place it actually works.

    The refusal above must not become a blanket ban on the interval, or the only
    working configuration would also be rejected.
    """
    config_path = Path(complete_setup)
    config_path.write_text(config_path.read_text() + "policy_reload_interval_seconds: 60\n")
    ctx = run_startup(str(config_path))
    assert ctx.config.policy_reload_interval_seconds == 60


def test_startup_fails_when_catalog_hash_unset_and_not_dev_mode(tmp_path, monkeypatch):
    """POLICY-002 (CRITICAL, issue #137): CMCP_CATALOG_HASH must be set outside dev mode."""
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n")
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))

    import json as _json

    from cmcp_runtime.policy.bundle import _canonical_bundle_hash
    manifest_raw = _json.loads((policy_dir / "manifest.json").read_text())
    policy_files = {"allow.cedar": CEDAR_POLICY}
    computed = _canonical_bundle_hash(manifest_raw, policy_files, SCHEMA)
    policy_hash = f"sha256:{computed}"

    env = {"CMCP_DEV_MODE": "0", "CMCP_POLICY_HASH": policy_hash}
    with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_fails_on_unknown_tee_provider_name(complete_setup):
    """HW-001: a provider that returns an unknown platform string must cause exit 1.

    The mock bypasses AttestationReport.__post_init__ by returning a plain
    MagicMock, simulating a custom or misconfigured provider that injects an
    arbitrary string before the startup boundary check can catch it.
    """
    fake_report = MagicMock()
    fake_report.provider = "evil-custom-tee"
    fake_report.measurement = "aabbcc" * 8

    with patch(
        "cmcp_runtime.tee.base.SoftwareOnlyProvider.get_attestation_report",
        return_value=fake_report,
    ), pytest.raises(SystemExit) as exc_info:
        run_startup(complete_setup)

    assert exc_info.value.code == 1


# ── AARM R6: the named conformance profile ────────────────────────────────────


def _minimal_setup(tmp_path: Path, extra_config: str = "") -> Path:
    config_path = tmp_path / "cmcp-config.yaml"
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    catalog_path = tmp_path / "catalog.json"
    config_path.write_text(
        f"policy_bundle_path: {policy_dir}\ncatalog_path: {catalog_path}\n" + extra_config
    )
    (policy_dir / "manifest.json").write_text(json.dumps(MANIFEST))
    (policy_dir / "allow.cedar").write_text(CEDAR_POLICY)
    (policy_dir / "schema.cedarschema").write_text(SCHEMA)
    catalog_path.write_text(json.dumps([CATALOG_ENTRY]))
    return config_path


def test_aarm_profile_refuses_to_start_without_a_manifest_binding(tmp_path, monkeypatch):
    """R6 binds every receipt to an agent identity. Claiming the profile without
    a manifest configured would be a claim the deployment cannot honour."""
    import cmcp_runtime.config as _cfg

    monkeypatch.setattr(_cfg, "DEV_MODE", True)
    config_path = _minimal_setup(tmp_path, "conformance_profile: aarm\n")
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    with pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_the_permissive_default_is_untouched(tmp_path, monkeypatch):
    """No profile named, no manifest configured: starts, as it always has. The
    whole point of naming the profile is that the default does not move."""
    import cmcp_runtime.config as _cfg

    monkeypatch.setattr(_cfg, "DEV_MODE", True)
    config_path = _minimal_setup(tmp_path)
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    ctx = run_startup(str(config_path))
    assert ctx.agent_manifest is None
    assert ctx.config.conformance_profile is None


def test_an_unknown_profile_is_a_config_error(tmp_path, monkeypatch):
    """An unrecognised profile must not silently enforce nothing, which is how a
    deployment ends up believing it is conformant when it is not."""
    import cmcp_runtime.config as _cfg

    monkeypatch.setattr(_cfg, "DEV_MODE", True)
    config_path = _minimal_setup(tmp_path, "conformance_profile: aarm-v2-maybe\n")
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    with pytest.raises(SystemExit):
        run_startup(str(config_path))


def test_valid_providers_matches_the_map_it_says_it_mirrors():
    """The comment above ``_VALID_PROVIDERS`` says it mirrors the keys of
    ``_PROVIDER_MAP``. It did not: ``azure-cvm-sev-snp`` was in the map and not in
    the set, so ``_validate_attestation_report`` raised
    ``ATTESTATION_PROVIDER_INVALID`` on every Azure confidential-VM report and the
    gateway exited. Found by @zohebk8s while wiring #552's report_data binding,
    which applies to that provider and could not be reached through this path.

    Comparing the two sets rather than asserting one membership, so the next
    provider added to either side cannot drift the same way.
    """
    from cmcp_runtime.audit.trace_claim import _PROVIDER_MAP
    from cmcp_runtime.startup import _VALID_PROVIDERS

    mapped = frozenset(_PROVIDER_MAP)
    assert mapped == _VALID_PROVIDERS


def _write_revocation_list(tmp_path: Path, manifest_id: str) -> Path:
    crl = tmp_path / "revocations.jsonl"
    crl.write_text(json.dumps({
        "manifest_id": manifest_id,
        "revoked_at": "2026-09-20T00:00:00Z",
        "reason": "key_compromise",
        "revoked_by": "spiffe://factory.example/signing-authority/development",
    }) + "\n")
    return crl


def _agent_manifest_config(complete_setup, extra: str = "") -> Path:
    config_path = Path(complete_setup)
    tmp_path = config_path.parent
    policy_hash = load_policy_bundle(str(tmp_path / "policy")).bundle_hash
    catalog_hash = load_catalog(str(tmp_path / "catalog.json")).catalog_hash
    manifest_path, key_path = _write_agent_manifest_files(
        tmp_path,
        policy_hash=policy_hash,
        catalog_hash=catalog_hash,
    )
    config_path.write_text(
        config_path.read_text()
        + "\nagent_manifest:\n"
        + f"  path: {manifest_path}\n"
        + f"  trust_anchor_path: {key_path}\n"
        + f"  authenticated_subject: {AGENT_ID}\n"
        + extra
    )
    return config_path


def test_startup_rejects_manifest_on_configured_revocation_list(complete_setup):
    tmp_path = Path(complete_setup).parent
    crl = _write_revocation_list(tmp_path, "0197739a-8c00-7000-8000-000000000001")
    config_path = _agent_manifest_config(
        complete_setup, f"  revocation_list_path: {crl}\n"
    )
    with pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


def test_startup_binds_when_revocation_list_does_not_name_manifest(complete_setup):
    tmp_path = Path(complete_setup).parent
    crl = _write_revocation_list(tmp_path, "00000000-0000-7000-8000-000000000000")
    config_path = _agent_manifest_config(
        complete_setup, f"  revocation_list_path: {crl}\n"
    )
    ctx = run_startup(str(config_path))
    assert ctx.agent_manifest is not None


def test_startup_fails_closed_on_unreadable_revocation_list(complete_setup):
    tmp_path = Path(complete_setup).parent
    config_path = _agent_manifest_config(
        complete_setup, f"  revocation_list_path: {tmp_path / 'absent.jsonl'}\n"
    )
    with pytest.raises(SystemExit) as exc_info:
        run_startup(str(config_path))
    assert exc_info.value.code == 1


@pytest.mark.parametrize("policy_failure", ["hash", "manifest", "signing_key", None])
def test_sealing_waits_for_policy_acceptance(complete_setup, monkeypatch, caplog, policy_failure):
    """Exercise the real policy loader; TPM seams only are synthetic (#782)."""
    from types import SimpleNamespace

    import cmcp_runtime.startup as startup
    from cmcp_runtime.audit.keys import SigningKey
    from cmcp_runtime.tee.base import SoftwareOnlyProvider
    from cmcp_runtime.tee.measurement import GatewayMeasurement

    config_path = Path(complete_setup)
    config_path.write_text(config_path.read_text() + "attestation:\n  provider: tpm\n  seal_signing_key: true\n")
    key = SigningKey(b"s" * 32)
    provider = SoftwareOnlyProvider()
    monkeypatch.setattr(provider, "provider_name", lambda: "tpm")
    monkeypatch.setattr(startup, "detect_provider", lambda config: provider)
    start = SimpleNamespace(public_key=key.public_key_bytes, lock=MagicMock())
    monkeypatch.setattr(startup, "_begin_sealed_start", lambda config: start)
    measurement = GatewayMeasurement("a" * 64, {})
    monkeypatch.setattr(startup, "_measure_gateway", lambda *args: measurement)
    monkeypatch.setattr(startup, "_extend_measurement", lambda *args: (None, None))
    events = []
    real_load = startup.load_policy_bundle

    def load(*args, **kwargs):
        result = real_load(*args, **kwargs)
        events.append("policy accepted")
        return result

    held = SimpleNamespace(seed=b"s" * 32)

    def finish(actual_start, actual_measurement):
        assert actual_start is start and actual_measurement is measurement
        events.append("seal")
        return held

    monkeypatch.setattr(startup, "load_policy_bundle", load)
    monkeypatch.setattr(startup, "_finish_sealed_start", finish)
    monkeypatch.delenv("CMCP_POLICY_HASH", raising=False)
    monkeypatch.delenv("CMCP_POLICY_SIGNING_KEY", raising=False)
    monkeypatch.delenv("CMCP_POLICY_SUCCESSOR_SIGNING_KEY", raising=False)
    if policy_failure == "hash":
        monkeypatch.setenv("CMCP_POLICY_HASH", "sha256:" + "0" * 64)
    elif policy_failure == "manifest":
        (config_path.parent / "policy" / "manifest.json").write_text("not json")
    elif policy_failure == "signing_key":
        monkeypatch.setenv("CMCP_POLICY_SIGNING_KEY", "invalid")

    if policy_failure is not None:
        with pytest.raises(SystemExit) as exc:
            run_startup(complete_setup)
        assert exc.value.code == 1
        assert events == []
        expected = {"hash": "POLICY_HASH_MISMATCH", "manifest": "Policy bundle invalid",
                    "signing_key": "POLICY_SIGNING_KEY_INVALID"}
        assert expected[policy_failure] in caplog.text
    else:
        ctx = run_startup(complete_setup)
        assert events == ["policy accepted", "seal"]
        assert ctx.sealed_key is held
        if ctx.audit_store is not None:
            ctx.audit_store.close()


@pytest.mark.parametrize(
    ("failure_config", "expected"),
    [
        ("kill_switch:\n  enabled: true\n", "KILL_SWITCH_REQUIRES_IDENTITY"),
        ("kill_switch:\n  enabled: true\n", "KILL_SWITCH_STORE_UNAVAILABLE"),
        ("audit_db_path: {directory}\n", "AUDIT_STORE_UNAVAILABLE"),
        ("session_state_path: {directory}\n", "SESSION_STATE_STORE_UNAVAILABLE"),
        ("conformance_profile: aarm\n", "CONFORMANCE_PROFILE_UNSATISFIED"),
    ],
)
def test_sealing_waits_for_late_validation_and_allows_corrected_start(
    complete_setup, monkeypatch, caplog, failure_config, expected
):
    """Late refusals must not provision; correcting the config can then start."""
    from threading import Lock
    from types import SimpleNamespace

    import cmcp_runtime.startup as startup
    from cmcp_runtime.audit.keys import SigningKey
    from cmcp_runtime.tee.base import SoftwareOnlyProvider
    from cmcp_runtime.tee.measurement import GatewayMeasurement

    config_path = Path(complete_setup)
    if expected == "KILL_SWITCH_STORE_UNAVAILABLE":
        _agent_manifest_config(complete_setup)
    valid = config_path.read_text() + (
        "attestation:\n  provider: tpm\n  seal_signing_key: true\n"
    )
    config_path.write_text(valid + failure_config.format(directory=config_path.parent))
    key = SigningKey(b"s" * 32)
    provider = SoftwareOnlyProvider()
    monkeypatch.setattr(provider, "provider_name", lambda: "tpm")
    monkeypatch.setattr(startup, "detect_provider", lambda config: provider)

    # Model exclusive ownership on every CI platform. The swtpm integration
    # tests exercise the real Linux file lock.
    lock = Lock()

    def begin(_config):
        assert lock.acquire(blocking=False), "startup left the store lock held"
        store_lock = startup.StoreLock(SimpleNamespace(close=lock.release))
        return SimpleNamespace(public_key=key.public_key_bytes, lock=store_lock)

    monkeypatch.setattr(startup, "_begin_sealed_start", begin)
    monkeypatch.delenv("CMCP_POLICY_SIGNING_KEY", raising=False)
    monkeypatch.delenv("CMCP_POLICY_SUCCESSOR_SIGNING_KEY", raising=False)
    monkeypatch.setattr(startup, "_measure_gateway", lambda *args: GatewayMeasurement("a" * 64, {}))
    monkeypatch.setattr(startup, "_extend_measurement", lambda *args: (None, None))
    finish = MagicMock(side_effect=lambda start, _: SimpleNamespace(
        seed=b"s" * 32, release=start.lock.release
    ))
    monkeypatch.setattr(startup, "_finish_sealed_start", finish)

    with monkeypatch.context() as failure:
        if expected == "KILL_SWITCH_STORE_UNAVAILABLE":
            failure.setattr(startup, "KillSwitchBlockStore", MagicMock(side_effect=OSError))
        with pytest.raises(SystemExit) as exc:
            run_startup(complete_setup)
    assert exc.value.code == 1
    assert expected in caplog.text
    finish.assert_not_called()

    if expected == "KILL_SWITCH_STORE_UNAVAILABLE":
        valid += failure_config
    config_path.write_text(valid)
    ctx = run_startup(complete_setup)
    try:
        finish.assert_called_once()
        assert ctx.signing_key.public_key_bytes == key.public_key_bytes
        assert ctx.sealed_key is not None
        assert lock.locked()
        if expected == "KILL_SWITCH_STORE_UNAVAILABLE":
            assert ctx.kill_switch_store is not None
    finally:
        if ctx.sealed_key is not None:
            ctx.sealed_key.release()
        if ctx.audit_store is not None:
            ctx.audit_store.close()


def test_a_tpm_that_fails_after_detection_fails_startup_closed(complete_setup, caplog):
    """Detection reads the PCRs once; the report opens a fresh session. A TPM that
    stops answering in between is a refused start, never a degraded one."""
    from cmcp_runtime.tee.tpm import TPMProvider

    provider = TPMProvider()
    provider.get_attestation_report = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("TPM device found but could not read PCRs: tcti:IO failure")
    )
    with patch("cmcp_runtime.startup.detect_provider", return_value=provider), \
         patch("cmcp_runtime.startup._measure_gateway", return_value=None), \
         patch("cmcp_runtime.startup._extend_measurement", return_value=(None, None)), \
         caplog.at_level("CRITICAL"), pytest.raises(SystemExit) as exc_info:
        run_startup(complete_setup)
    assert exc_info.value.code == 1
    assert "ATTESTATION_REPORT_UNAVAILABLE" in caplog.text


# ── A hardware provider's software-only report ───────────────────────────────
#
# A TPM can be detected and still give a report that proves nothing about the
# hardware: read through tpm2-tools (no quote), with a quote that failed, or
# after falling back to SHA-1. Production never runs on one. The measurement
# step runs for real here: it extends the gateway digest into an NV index,
# which needs tpm2-pytss, so a tpm2-tools-only host stops there; an ESAPI host
# gets past it and is stopped by the report check. Only the TPM operations the
# fake cannot perform (the extend itself) and the code digest, which an
# editable install cannot compute, are given.

_SHA256_PCRS = "\n".join(["sha256:", *[f"  {i} : 0x" + "cd" * 32 for i in range(8)]])
_SHA1_PCRS = "\n".join(["sha1:", *[f"  {i} : 0x" + "ab" * 20 for i in range(8)]])


def _pcrread(returncode: int, stdout: str = "") -> MagicMock:
    import subprocess

    result = MagicMock(spec=subprocess.CompletedProcess)
    result.returncode, result.stdout = returncode, stdout
    result.stderr = "" if returncode == 0 else "bank unavailable"
    return result


def _tools_only(monkeypatch, *results: MagicMock) -> None:
    """tpm2-tools and no tpm2-pytss, wherever the tests run."""
    import subprocess
    import sys

    monkeypatch.setattr("cmcp_runtime.tee.tpm._TSS2_AVAILABLE", False)
    monkeypatch.setitem(sys.modules, "tpm2_pytss.ESAPI", None)  # import fails
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=list(results)))


def _esapi(monkeypatch, tmp_path: Path, banks: dict[str, object]) -> None:
    """tpm2-pytss faked, a quote that fails: the attestation key cannot be made."""
    from cmcp_runtime.tee.measurement import ExtendResult
    from tests.unit.test_tee_providers import _FakeEsapi, fake_tss2

    fake_tss2(tmp_path, monkeypatch)
    monkeypatch.setattr(_FakeEsapi, "banks", banks)
    monkeypatch.setattr(
        "cmcp_runtime.tee.tpm.TPMProvider._attestation_key",
        MagicMock(side_effect=RuntimeError("TPM2_CreatePrimary failed")),
    )
    extended = ExtendResult(
        index=0x01500020, before=b"\x00" * 32, after=b"\x01" * 32, provisioned=False
    )
    monkeypatch.setattr("cmcp_runtime.startup._extend_and_certify", lambda *_: (extended, None))


def _measured() -> object:
    from cmcp_runtime.tee.measurement import GatewayMeasurement

    return GatewayMeasurement(
        digest=b"\x11" * 32, components={"code": "c" * 64, "policy": "p" * 64, "config": "f" * 64}
    )


def _start_with(setup: str, provider):
    with patch("cmcp_runtime.startup.detect_provider", return_value=provider), \
         patch("cmcp_runtime.startup._measure_gateway", return_value=_measured()):
        return run_startup(setup)


@pytest.fixture
def production_setup(complete_setup, monkeypatch):
    import cmcp_runtime.config as _cfg

    monkeypatch.delenv("CMCP_DEV_MODE", raising=False)
    monkeypatch.setattr(_cfg, "DEV_MODE", False)
    return complete_setup


def _software_only_tpm(case: str, monkeypatch, tmp_path: Path) -> None:
    from tests.unit.test_tee_providers import GOOD

    if case == "tpm2-tools, no quote":
        _tools_only(monkeypatch, _pcrread(0, _SHA256_PCRS))
    elif case == "tpm2-tools, SHA-1 after detection":
        _tools_only(monkeypatch, _pcrread(1), _pcrread(0, _SHA1_PCRS))
    elif case == "ESAPI, quote failed":
        _esapi(monkeypatch, tmp_path, {"sha256": GOOD})
    else:  # "ESAPI, SHA-1 after detection"
        _esapi(monkeypatch, tmp_path, {"sha256": RuntimeError("bank gone"), "sha1": [b"\xab" * 20] * 8})


# case: (the report's measurement_note, the diagnostic production stops with)
_SOFTWARE_ONLY_TPM = {
    "tpm2-tools, no quote": ("tpm-pcr-read-unsigned", "MEASUREMENT_UNAVAILABLE"),
    "tpm2-tools, SHA-1 after detection": ("sha1-bank-fallback", "MEASUREMENT_UNAVAILABLE"),
    "ESAPI, quote failed": ("tpm-pcr-read-unsigned", "ATTESTATION_NOT_HARDWARE_BACKED"),
    "ESAPI, SHA-1 after detection": ("sha1-bank-fallback", "ATTESTATION_NOT_HARDWARE_BACKED"),
}


@pytest.mark.parametrize("case", list(_SOFTWARE_ONLY_TPM))
def test_production_never_runs_on_a_software_only_report_from_a_tpm(
    production_setup, monkeypatch, tmp_path, caplog, case
):
    from cmcp_runtime.tee.tpm import TPMProvider

    note, stopped_by = _SOFTWARE_ONLY_TPM[case]
    _software_only_tpm(case, monkeypatch, tmp_path)
    report = TPMProvider().get_attestation_report(b"\x00" * 64)
    assert (report.provider, report.measurement_note) == ("software-only", note)
    _software_only_tpm(case, monkeypatch, tmp_path)  # fresh backend answers for the start
    with caplog.at_level("CRITICAL"), pytest.raises(SystemExit) as exc_info:
        _start_with(production_setup, TPMProvider())
    assert exc_info.value.code == 1
    assert stopped_by in caplog.text
    if stopped_by == "MEASUREMENT_UNAVAILABLE":
        # tpm2-tools alone cannot extend the NV index: it stops before any report.
        assert "tpm2-pytss is required" in caplog.text
        assert "ATTESTATION_NOT_HARDWARE_BACKED" not in caplog.text
    else:
        assert note in caplog.text


@pytest.mark.parametrize("case", list(_SOFTWARE_ONLY_TPM))
def test_development_runs_on_a_software_only_report_from_a_tpm(
    complete_setup, monkeypatch, tmp_path, case
):
    from cmcp_runtime.tee.tpm import TPMProvider

    _software_only_tpm(case, monkeypatch, tmp_path)
    ctx = _start_with(complete_setup, TPMProvider())
    try:
        assert ctx.attestation_report.provider == "software-only"
        assert ctx.attestation_report.measurement_note == _SOFTWARE_ONLY_TPM[case][0]
    finally:
        if ctx.audit_store is not None:
            ctx.audit_store.close()


def test_production_passes_a_hardware_report_on_to_the_next_check(production_setup, caplog):
    """Control: the check refuses software-only reports, not every production start.
    This one goes on to fail where production always does without a bearer token."""
    from datetime import UTC, datetime

    from cmcp_runtime.tee.base import AttestationReport

    provider = MagicMock()
    provider.provider_name.return_value = "tpm"
    provider.get_attestation_report.return_value = AttestationReport(
        provider="tpm", measurement="sha256:" + "ab" * 32, report_data="00" * 64,
        raw_evidence=b"quote", attestation_generated_at=datetime.now(tz=UTC),
        attestation_validity_seconds=3600,
    )
    with caplog.at_level("CRITICAL"), pytest.raises(SystemExit), \
         patch("cmcp_runtime.startup._extend_measurement", return_value=(None, None)):
        _start_with(production_setup, provider)
    assert "ATTESTATION_NOT_HARDWARE_BACKED" not in caplog.text
    assert "bearer" in caplog.text.lower()
