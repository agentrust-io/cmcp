"""Tests for configuration parser (issue #64)."""

import textwrap
from pathlib import Path

import pytest

from cmcp_runtime.config import Config, DriftPolicy, EnforcementMode, TEEProvider, load_config
from cmcp_runtime.errors import ConfigError


@pytest.fixture
def config_file(tmp_path: Path):
    def _write(content: str) -> str:
        p = tmp_path / "cmcp-config.yaml"
        p.write_text(textwrap.dedent(content))
        return str(p)
    return _write


def test_load_minimal_config(config_file):
    path = config_file("""
        attestation:
          provider: tpm
          enforcement_mode: advisory
    """)
    cfg = load_config(path)
    assert cfg.attestation.provider == TEEProvider.TPM
    assert cfg.attestation.enforcement_mode == EnforcementMode.ADVISORY
    assert cfg.attestation.validity_seconds == 86400
    assert cfg.max_response_size_bytes == 2 * 1024 * 1024


def test_load_full_config(config_file):
    path = config_file("""
        attestation:
          provider: sev-snp
          enforcement_mode: enforcing
          validity_seconds: 3600
        policy_bundle_path: /etc/cmcp/policy/
        catalog_path: /etc/cmcp/catalog.json
        listen_addr: 127.0.0.1:9443
        max_response_size_bytes: 1048576
    """)
    cfg = load_config(path)
    assert cfg.attestation.provider == TEEProvider.SEV_SNP
    assert cfg.attestation.enforcement_mode == EnforcementMode.ENFORCING
    assert cfg.attestation.validity_seconds == 3600
    assert cfg.listen_addr == "127.0.0.1:9443"
    assert cfg.max_response_size_bytes == 1048576


def test_load_agent_manifest_config(config_file):
    path = config_file("""
        agent_manifest:
          path: /etc/cmcp/agent-manifest.json
          trust_anchor_path: /etc/cmcp/manifest-public-key.json
          authenticated_subject: spiffe://factory.example/agent/material-movement/dev
    """)
    cfg = load_config(path)
    assert cfg.agent_manifest.path == "/etc/cmcp/agent-manifest.json"
    assert cfg.agent_manifest.trust_anchor_path == "/etc/cmcp/manifest-public-key.json"
    assert (
        cfg.agent_manifest.authenticated_subject
        == "spiffe://factory.example/agent/material-movement/dev"
    )


def test_invalid_provider(config_file):
    path = config_file("attestation:\n  provider: quantum\n")
    with pytest.raises(ConfigError, match="provider"):
        load_config(path)


def test_removed_opaque_provider_is_rejected_like_any_unknown_provider(config_file):
    """The opaque provider was removed; naming it fails exactly like an unknown name."""
    with pytest.raises(ConfigError) as unknown:
        load_config(config_file("attestation:\n  provider: quantum\n"))
    with pytest.raises(ConfigError) as removed:
        load_config(config_file("attestation:\n  provider: opaque\n"))
    assert str(removed.value) == str(unknown.value)
    assert "opaque" not in str(removed.value)


def test_invalid_enforcement_mode(config_file):
    path = config_file("attestation:\n  enforcement_mode: yolo\n")
    with pytest.raises(ConfigError, match="enforcement_mode"):
        load_config(path)


def test_invalid_validity_seconds(config_file):
    path = config_file("attestation:\n  validity_seconds: -1\n")
    with pytest.raises(ConfigError, match="validity_seconds"):
        load_config(path)


@pytest.mark.parametrize("key", ["window_seconds", "min_calls"])
def test_kill_switch_values_fit_in_a_claim(config_file, key):
    """Signed claims carry these, so a value a claim cannot hold is refused at
    startup rather than failing every session close."""
    for bad in ("0", "true", str(2**53)):
        path = config_file(f"kill_switch:\n  {key}: {bad}\n")
        with pytest.raises(ConfigError, match=key):
            load_config(path)
    cfg = load_config(config_file(f"kill_switch:\n  {key}: {2**53 - 1}\n"))
    assert getattr(cfg.kill_switch, key) == 2**53 - 1


def test_unknown_key_raises(config_file):
    """CONF-001: unknown config keys must fail closed, not silently ignore."""
    path = config_file("unknown_key: value\n")
    with pytest.raises(ConfigError, match="unknown_key"):
        load_config(path)


def test_session_state_path_is_accepted(config_file):
    """#653: the documented key must not be rejected as unknown."""
    path = config_file("""
        attestation:
          provider: tpm
          enforcement_mode: advisory
        session_state_path: /etc/cmcp/session-state.db
    """)
    cfg = load_config(path)
    assert cfg.session_state_path == "/etc/cmcp/session-state.db"


@pytest.mark.parametrize("value", ["123", "false", "[]"])
def test_session_state_path_rejects_non_string(config_file, value):
    """#653: a non-string value must fail closed as ConfigError, not reach
    _check_no_traversal() and raise a raw TypeError."""
    path = config_file(f"session_state_path: {value}\n")
    with pytest.raises(ConfigError, match="session_state_path"):
        load_config(path)


@pytest.mark.parametrize("value", ['""', '"   "'])
def test_session_state_path_rejects_empty_or_whitespace(config_file, value):
    """#653: an explicitly set but blank value must be refused. It is not the
    unconfigured default, and a whitespace-only path creates a file named for
    the whitespace rather than the store the operator intended."""
    path = config_file(f"session_state_path: {value}\n")
    with pytest.raises(ConfigError, match="session_state_path"):
        load_config(path)


def test_catalog_reload_knob_is_reserved_and_requires_restart(config_file):
    """#495: adding a parser field alone must not enable catalog mutation."""
    path = config_file("catalog_reload_interval_seconds: 60\n")
    with pytest.raises(ConfigError, match="CATALOG_RESTART_REQUIRED"):
        load_config(path)


def test_unknown_agent_manifest_key_raises(config_file):
    path = config_file("agent_manifest:\n  surprise: value\n")
    with pytest.raises(ConfigError, match="surprise"):
        load_config(path)


# ── #523: configurable upstream catalog drift policy ──────────────────────


def test_catalog_drift_policy_loads(config_file):
    path = config_file("catalog:\n  drift_policy: warn_only\n")
    cfg = load_config(path)
    assert cfg.catalog.drift_policy is DriftPolicy.WARN_ONLY


def test_catalog_drift_policy_defaults_to_fail_closed(config_file):
    cfg = load_config(config_file(""))
    assert cfg.catalog.drift_policy is DriftPolicy.FAIL_CLOSED


def test_invalid_catalog_drift_policy_raises(config_file):
    path = config_file("catalog:\n  drift_policy: ignore\n")
    with pytest.raises(ConfigError, match="catalog.drift_policy"):
        load_config(path)


def test_catalog_config_must_be_mapping(config_file):
    path = config_file("catalog: warn_only\n")
    with pytest.raises(ConfigError, match="catalog must be a mapping"):
        load_config(path)


def test_unknown_catalog_key_raises(config_file):
    path = config_file("catalog:\n  drift_polciy: warn_only\n")
    with pytest.raises(ConfigError, match="drift_polciy"):
        load_config(path)


# ── #479: configurable sensitivity vocabulary ──────────────────────────────────


def test_sensitivity_vocabulary_loads(config_file):
    path = config_file("sensitivity:\n  vocabulary:\n    top_secret: 4\n    secret: 5\n")
    cfg = load_config(path)
    assert cfg.sensitivity.vocabulary == {"top_secret": 4, "secret": 5}


def test_sensitivity_vocabulary_defaults_to_empty(config_file):
    path = config_file("attestation:\n  provider: tpm\n")
    cfg = load_config(path)
    assert cfg.sensitivity.vocabulary == {}


def test_unknown_sensitivity_key_raises(config_file):
    path = config_file("sensitivity:\n  surprise: value\n")
    with pytest.raises(ConfigError, match="surprise"):
        load_config(path)


def test_sensitivity_vocabulary_non_mapping_raises(config_file):
    path = config_file("sensitivity:\n  vocabulary: not_a_mapping\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(path)


def test_sensitivity_vocabulary_negative_rank_raises(config_file):
    path = config_file("sensitivity:\n  vocabulary:\n    top_secret: -1\n")
    with pytest.raises(ConfigError, match="non negative"):
        load_config(path)


def test_sensitivity_vocabulary_non_integer_rank_raises(config_file):
    path = config_file("sensitivity:\n  vocabulary:\n    top_secret: high\n")
    with pytest.raises(ConfigError, match="non negative"):
        load_config(path)


def test_sensitivity_vocabulary_boolean_rank_raises(config_file):
    """A bool is an int subclass in Python, so True/False must be rejected
    explicitly or a typo'd yaml boolean would silently become rank 0 or 1."""
    path = config_file("sensitivity:\n  vocabulary:\n    top_secret: true\n")
    with pytest.raises(ConfigError, match="non negative"):
        load_config(path)


def test_sensitivity_vocabulary_collision_with_built_in_raises(config_file):
    """The additive only guarantee (#479): a deployment cannot rename or
    shadow a built in label, only add new ones alongside it."""
    path = config_file("sensitivity:\n  vocabulary:\n    confidential: 9\n")
    with pytest.raises(ConfigError, match="collides"):
        load_config(path)


def test_agent_manifest_path_requires_trust_anchor(config_file):
    path = config_file("agent_manifest:\n  path: /etc/cmcp/agent-manifest.json\n")
    with pytest.raises(ConfigError, match="set together"):
        load_config(path)


def test_agent_manifest_subject_must_be_spiffe(config_file):
    path = config_file("""
        agent_manifest:
          path: /etc/cmcp/agent-manifest.json
          trust_anchor_path: /etc/cmcp/manifest-public-key.json
          authenticated_subject: not-a-spiffe-uri
    """)
    with pytest.raises(ConfigError, match="SPIFFE"):
        load_config(path)


def test_empty_config_uses_defaults(config_file):
    path = config_file("")
    cfg = load_config(path)
    assert isinstance(cfg, Config)
    assert cfg.attestation.provider == TEEProvider.AUTO


def test_default_enforcement_mode_is_enforcing(config_file):
    """POLICY-003: omitting enforcement_mode must default to enforcing, not advisory."""
    path = config_file("")
    cfg = load_config(path)
    assert cfg.attestation.enforcement_mode == EnforcementMode.ENFORCING


def test_non_mapping_config(config_file):
    path = config_file("- item1\n- item2\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(path)


def test_missing_file():
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config("/nonexistent/path/config.yaml")


# ── CONF-004: path traversal rejection ───────────────────────────────────────

@pytest.mark.parametrize("field_name", ["policy_bundle_path", "catalog_path", "audit_db_path"])
@pytest.mark.parametrize("yaml_value", ["123", "false", "[]", "{}"])
def test_path_settings_reject_non_string_values(config_file, field_name, yaml_value):
    """#673: path settings must fail through ConfigError, never leak a raw TypeError."""
    path = config_file(f"{field_name}: {yaml_value}\n")
    with pytest.raises(ConfigError, match=rf"{field_name} must be a string"):
        load_config(path)


def test_policy_bundle_path_traversal_rejected(config_file):
    """CONF-004: '..' components in policy_bundle_path must be rejected."""
    path = config_file("policy_bundle_path: ../../etc/passwd\n")
    with pytest.raises(ConfigError, match=r"\.\."):
        load_config(path)


def test_catalog_path_traversal_rejected(config_file):
    """CONF-004: '..' components in catalog_path must be rejected."""
    path = config_file("catalog_path: ../../../etc/shadow\n")
    with pytest.raises(ConfigError, match=r"\.\."):
        load_config(path)


def test_embedded_traversal_in_policy_path_rejected(config_file):
    """CONF-004: embedded '..' (e.g. /safe/../etc) must also be rejected."""
    path = config_file("policy_bundle_path: /safe/../etc/passwd\n")
    with pytest.raises(ConfigError, match=r"\.\."):
        load_config(path)


def test_legitimate_absolute_path_accepted(config_file):
    """CONF-004: absolute paths without '..' remain valid."""
    path = config_file("policy_bundle_path: /opt/cmcp/policy\ncatalog_path: /opt/cmcp/catalog.json\n")
    cfg = load_config(path)
    assert cfg.policy_bundle_path == "/opt/cmcp/policy"
    assert cfg.catalog_path == "/opt/cmcp/catalog.json"


# ── POLICY-001: policy_reload_interval_seconds ────────────────────────────────

def test_policy_reload_interval_defaults_to_zero(config_file):
    """POLICY-001: omitting policy_reload_interval_seconds must default to 0 (disabled)."""
    path = config_file("")
    cfg = load_config(path)
    assert cfg.policy_reload_interval_seconds == 0


def test_policy_reload_interval_parsed(config_file):
    path = config_file("policy_reload_interval_seconds: 60\n")
    cfg = load_config(path)
    assert cfg.policy_reload_interval_seconds == 60


def test_policy_reload_interval_negative_rejected(config_file):
    path = config_file("policy_reload_interval_seconds: -1\n")
    with pytest.raises(ConfigError, match="policy_reload_interval_seconds"):
        load_config(path)


def test_policy_reload_interval_non_integer_rejected(config_file):
    path = config_file("policy_reload_interval_seconds: 30.5\n")
    with pytest.raises(ConfigError, match="policy_reload_interval_seconds"):
        load_config(path)


# ── HW-002: expected_measurement config field ─────────────────────────────────

def test_expected_measurement_loaded_from_config(config_file):
    """HW-002: attestation.expected_measurement is parsed and stored."""
    em = "sha384:" + "a" * 96
    path = config_file(f"attestation:\n  expected_measurement: {em}\n")
    cfg = load_config(path)
    assert cfg.attestation.expected_measurement == em


def test_expected_measurement_defaults_to_none(config_file):
    """HW-002: omitting expected_measurement leaves it as None."""
    path = config_file("attestation:\n  provider: auto\n")
    cfg = load_config(path)
    assert cfg.attestation.expected_measurement is None


def test_expected_measurement_non_string_rejected(config_file):
    """HW-002: a non-string expected_measurement is a config error."""
    path = config_file("attestation:\n  expected_measurement: 12345\n")
    with pytest.raises(ConfigError, match="expected_measurement"):
        load_config(path)


def test_tokenless_dev_mode_defaults_to_loopback(config_file, monkeypatch):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", True)
    monkeypatch.delenv("CMCP_BEARER_TOKEN", raising=False)

    cfg = load_config(config_file(""))

    assert cfg.listen_addr == "127.0.0.1:8443"


@pytest.mark.parametrize(
    "listen_addr",
    [
        "127.0.0.1:8443",
        "localhost:8443",
        "::1:8443",
        "[::1]:8443",
    ],
)
def test_tokenless_dev_mode_allows_loopback(
    config_file,
    monkeypatch,
    listen_addr,
):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", True)
    monkeypatch.delenv("CMCP_BEARER_TOKEN", raising=False)

    path = config_file(f'listen_addr: "{listen_addr}"\n')
    cfg = load_config(path)

    assert cfg.listen_addr == listen_addr


@pytest.mark.parametrize(
    "listen_addr",
    [
        "0.0.0.0:8443",
        "[::]:8443",
        "192.168.1.20:8443",
        "example.com:8443",
    ],
)
def test_tokenless_dev_mode_rejects_non_loopback(
    config_file,
    monkeypatch,
    listen_addr,
):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", True)
    monkeypatch.delenv("CMCP_BEARER_TOKEN", raising=False)

    path = config_file(f'listen_addr: "{listen_addr}"\n')

    with pytest.raises(ConfigError, match="loopback"):
        load_config(path)


@pytest.mark.parametrize(
    "listen_addr",
    [
        "0.0.0.0:8443",
        "[::]:8443",
        "192.168.1.20:8443",
    ],
)
def test_dev_mode_with_bearer_token_allows_non_loopback(
    config_file,
    monkeypatch,
    listen_addr,
):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", True)
    monkeypatch.setenv("CMCP_BEARER_TOKEN", "test-secret-token")

    path = config_file(f'listen_addr: "{listen_addr}"\n')
    cfg = load_config(path)

    assert cfg.listen_addr == listen_addr
    assert cfg.bearer_token == "test-secret-token"


def test_non_dev_mode_preserves_wildcard_default(config_file, monkeypatch):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", False)
    monkeypatch.delenv("CMCP_BEARER_TOKEN", raising=False)

    cfg = load_config(config_file(""))

    assert cfg.listen_addr == "0.0.0.0:8443"


# ── configurable compliance-domain vocabulary ─────────────────────────────────


def test_compliance_domains_load(config_file):
    path = config_file(
        "sensitivity:\n  compliance_domains:\n    clinical: true\n    marketing: false\n"
    )
    cfg = load_config(path)
    assert cfg.sensitivity.compliance_domains == {"clinical": True, "marketing": False}


def test_compliance_domains_default_to_empty(config_file):
    path = config_file("attestation:\n  provider: tpm\n")
    cfg = load_config(path)
    assert cfg.sensitivity.compliance_domains == {}


def test_compliance_domain_colliding_with_a_builtin_raises(config_file):
    """Additive only: a deployment may add a domain, never redefine one.

    Letting a config say hipaa_phi is unregulated would turn off the
    cross-boundary control for the domain that most needs it.
    """
    path = config_file("sensitivity:\n  compliance_domains:\n    hipaa_phi: false\n")
    with pytest.raises(ConfigError, match="collides with a built in"):
        load_config(path)


def test_compliance_domain_non_boolean_raises(config_file):
    path = config_file("sensitivity:\n  compliance_domains:\n    clinical: maybe\n")
    with pytest.raises(ConfigError, match="true or false"):
        load_config(path)


def test_compliance_domains_non_mapping_raises(config_file):
    path = config_file("sensitivity:\n  compliance_domains: not_a_mapping\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(path)


# ── OPQ_P0006: the operator credential must be distinct ───────────────────────


def test_operator_token_is_loaded(config_file, monkeypatch):
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", False)
    monkeypatch.setenv("CMCP_BEARER_TOKEN", "tool-token")
    monkeypatch.setenv("CMCP_OPERATOR_TOKEN", "operator-token")

    cfg = load_config(config_file(""))

    assert cfg.bearer_token == "tool-token"
    assert cfg.operator_token == "operator-token"


def test_operator_token_equal_to_bearer_token_is_refused(config_file, monkeypatch):
    """Reusing the tool-invocation token as the operator token defeats the separation."""
    import cmcp_runtime.config as config_module

    monkeypatch.setattr(config_module, "DEV_MODE", False)
    monkeypatch.setenv("CMCP_BEARER_TOKEN", "same-token")
    monkeypatch.setenv("CMCP_OPERATOR_TOKEN", "same-token")

    with pytest.raises(ConfigError, match="must differ from CMCP_BEARER_TOKEN"):
        load_config(config_file(""))


def test_agent_manifest_revocation_list_path_is_loaded(config_file):
    path = config_file("""
        agent_manifest:
          path: /etc/cmcp/agent-manifest.json
          trust_anchor_path: /etc/cmcp/manifest-public-key.json
          revocation_list_path: /etc/cmcp/revocations.jsonl
    """)
    cfg = load_config(path)
    assert cfg.agent_manifest.revocation_list_path == "/etc/cmcp/revocations.jsonl"


def test_agent_manifest_revocation_list_requires_manifest(config_file):
    path = config_file("""
        agent_manifest:
          revocation_list_path: /etc/cmcp/revocations.jsonl
    """)
    with pytest.raises(ConfigError, match="requires agent_manifest.path"):
        load_config(path)
