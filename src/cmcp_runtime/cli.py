"""cmcp CLI entry point."""

from __future__ import annotations

import contextlib
import io
import json
import math
import sys
from typing import TYPE_CHECKING, Any

import click

from cmcp_runtime import __version__

if TYPE_CHECKING:
    from cmcp_runtime.mcp.server import MCPServer
    from cmcp_runtime.startup import RuntimeContext
    from cmcp_runtime.trace_gate import TraceGate


def _marker(preferred: str, fallback: str, stream: object) -> str:
    """Return `preferred` if `stream` can encode it, else `fallback`.

    A Windows console defaults to a legacy code page, and writing "✓" to
    it raises UnicodeEncodeError. That killed `cmcp validate-config` on its
    own success path: the config was valid, and the command still exited
    non-zero with a codec traceback. The marker is decoration, so it degrades
    rather than taking the command down with it.
    """
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        preferred.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return fallback
    return preferred


def _ok() -> str:
    return _marker("✓", "OK", sys.stdout)


def _bad() -> str:
    return _marker("✗", "ERROR", sys.stderr)


def _after_policy_reload(ctx: RuntimeContext) -> None:
    """What a verified policy reload has to update outside the evaluator.

    #552 re-attests on the providers that bind the measurement into report_data,
    and #462 reseals the signing key to the new digest when it is sealed. Each is a
    no-op where it does not apply. The reseal runs even if the re-attestation
    raises, which the evaluator then logs.
    """
    from cmcp_runtime.tee.report_binding import refresh_measurement_binding
    from cmcp_runtime.tee.seal import reseal_after_reload

    try:
        refresh_measurement_binding(ctx)
    finally:
        reseal_after_reload(ctx)


def build_server(ctx: RuntimeContext, *, trace_gate: TraceGate | None = None) -> MCPServer:
    """
    Compose the running gateway from a validated RuntimeContext.

    All components validated by run_startup() MUST be wired here - a component
    that is validated but not passed through is silently inert in production
    (the AUTH-001 bearer token and AUDIT-001 store were both lost this way).
    """
    from cmcp_runtime.audit.trace_claim import _PROVIDER_MAP
    from cmcp_runtime.mcp.proxy import CMCPProxy
    from cmcp_runtime.mcp.server import MCPServer
    from cmcp_runtime.policy.evaluator import PolicyEvaluator
    from cmcp_runtime.session.manager import SessionManager

    # Resolve provider string to canonical platform name for Cedar context.
    # Falls back to the raw provider string if not in the map (e.g. future providers).
    attestation_platform = _PROVIDER_MAP.get(
        ctx.attestation_report.provider, ctx.attestation_report.provider
    )

    # AUDIT-001/AUDIT-002: sessions MUST be created through SessionManager so the
    # chain is backed by the durable SQLite store and TEE-anchored at creation.
    session_manager = SessionManager(ctx)
    # A block recorded before this process started is still in force. The
    # gateway starts, so an operator can reach the unblock endpoint, but it
    # serves no calls until the block is lifted.
    blocked_at_start = session_manager.blocked_identity()
    if blocked_at_start is None:
        session, audit_chain = session_manager.create_session()
    else:
        session, audit_chain = session_manager.open_blocked_session()
    # #552: a policy hot-reload changes what the gateway is running, and on SEV-SNP,
    # TDX and Azure CVM that fact lives only in the current attestation report's
    # report_data. Wire the reload to a re-attestation so the committed measurement
    # is the live one; without this the binding is correct at startup and stale from
    # the first reload onwards. A no-op on every other provider.
    policy_evaluator = PolicyEvaluator(
        bundle=ctx.policy_bundle,
        config=ctx.config,
        on_reload=lambda: _after_policy_reload(ctx),
    )
    proxy = CMCPProxy(
        catalog=ctx.catalog,
        policy_evaluator=policy_evaluator,
        session=session,
        audit_chain=audit_chain,
        config=ctx.config,
        attestation_generated_at=ctx.attestation_report.attestation_generated_at,
        attestation_validity_seconds=ctx.attestation_report.attestation_validity_seconds,
        attestation_platform=attestation_platform,
        catalog_scanner=ctx.catalog_scanner,
        trace_gate=trace_gate,
    )
    # AUTH-001: the token validated in run_startup must reach the server, otherwise
    # every protected endpoint is reachable unauthenticated.
    if blocked_at_start is not None:
        proxy.mark_halted(blocked_at_start)
    return MCPServer(
        proxy=proxy,
        session_manager=session_manager,
        audit_chain=audit_chain,
        session=session,
        bearer_token=ctx.config.bearer_token,
        operator_token=ctx.config.operator_token,
        audit_store=ctx.audit_store,
        kill_switch_store=ctx.kill_switch_store,
        session_state_store=ctx.session_state_store,
    )


def _load_tpm_ca_bundle(path: str | None) -> bytes | None:
    """Load and parse-check a caller-pinned TPM CA certificate bundle."""
    if path is None:
        return None

    from cryptography import x509

    try:
        with open(path, "rb") as bundle_file:
            bundle = bundle_file.read()
    except OSError as exc:
        raise click.ClickException(f"Could not read TPM CA bundle {path!r}: {exc}") from exc

    try:
        certificates = x509.load_pem_x509_certificates(bundle)
    except ValueError as exc:
        raise click.ClickException(
            "TPM CA bundle must contain PEM-encoded X.509 certificates"
        ) from exc
    if not certificates:
        raise click.ClickException(
            "TPM CA bundle must contain PEM-encoded X.509 certificates"
        )

    return bundle


@click.group()
@click.version_option(__version__, prog_name="cmcp")
def main() -> None:
    """cMCP Runtime: hardware-attested MCP runtime."""
    # Ensure the CLI status glyphs print regardless of the ambient console
    # encoding (e.g. Windows cp1252, which cannot encode the check/cross
    # marks and would otherwise raise UnicodeEncodeError). See #396.
    for _stream in (sys.stdout, sys.stderr):
        if isinstance(_stream, io.TextIOWrapper):
            with contextlib.suppress(ValueError):
                _stream.reconfigure(encoding="utf-8", errors="replace")


@main.command()
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
@click.option("--enforcement", type=click.Choice(["enforcing", "advisory", "silent"]), default=None,
              help="Override attestation.enforcement_mode from config")
def start(config: str, enforcement: str | None) -> None:
    """Start the cMCP Runtime."""
    import uvicorn

    from cmcp_runtime.config import parse_listen_addr
    from cmcp_runtime.observability.otel import configure_tracer_provider
    from cmcp_runtime.startup import run_startup

    # AARM R8: install the tracer provider before any session exists, so the
    # first session's entries are exported too. No-op unless CMCP_OTEL_ENABLED.
    configure_tracer_provider()

    ctx = run_startup(config)

    # Apply CLI override after loading config, before proxy is instantiated.
    if enforcement is not None:
        from cmcp_runtime.config import EnforcementMode
        ctx.config.attestation.enforcement_mode = EnforcementMode(enforcement)

    server = build_server(ctx)

    host, port = parse_listen_addr(ctx.config.listen_addr)

    click.echo(
        f"cMCP Runtime starting: TEE: {ctx.attestation_report.provider},"
        f" listen: {ctx.config.listen_addr}"
    )
    uvicorn.run(server.app, host=host, port=port)


@main.command("client-bridge")
@click.option("--gateway-url", required=True,
              help="Running cMCP MCP endpoint, e.g. https://gateway.example/mcp.")
@click.option("--token-env", default="CMCP_BEARER_TOKEN", show_default=True,
              help="Environment variable containing the bearer token.")
def client_bridge(gateway_url: str, token_env: str) -> None:
    """Expose a running cMCP gateway as a local MCP stdio server."""
    from cmcp_runtime.mcp.client_bridge import run_bridge

    try:
        run_bridge(gateway_url, token_env)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate object member {key!r}")
        out[key] = value
    return out


def _no_constant(token: str) -> Any:
    raise ValueError(f"{token} is not JSON")


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"{token} is too large for a finite number")
    return value


def _load_verify_json(path: str) -> Any:
    """Read a claim or audit bundle as strict JSON. A repeated member, NaN,
    Infinity or a number that overflows has no single meaning, and two parsers
    could read the signed bytes differently, so each is refused."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(
                f,
                object_pairs_hook=_unique_members,
                parse_constant=_no_constant,
                parse_float=_finite_number,
            )
    except json.JSONDecodeError as exc:
        raise click.ClickException(
            f"Invalid JSON in {path!r} at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise click.ClickException(f"Cannot decode {path!r} as UTF-8: {exc}") from exc
    except ValueError as exc:  # the hooks above; the two ValueError subclasses are caught first
        raise click.ClickException(f"Invalid JSON in {path!r}: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(f"Cannot read {path!r}: {exc}") from exc


@main.command()
@click.argument("claim_file", type=click.Path(exists=True))
@click.option("--policy-hash", default=None,
              help="Approved policy bundle hash (sha256:<hex>). Unpinned if omitted.")
@click.option("--catalog-hash", default=None,
              help="Approved tool catalog hash (sha256:<hex>). Unpinned if omitted.")
@click.option("--max-age", default=86400, type=int, show_default=True,
              help="Maximum attestation age in seconds.")
@click.option("--trusted-key", default=None,
              help="Out-of-band pinned Ed25519 public key (hex) to cross-check trace.cnf.jwk.")
@click.option("--audit-bundle", default=None, type=click.Path(exists=True),
              help="Also verify an exported audit bundle (GET /audit/export) against the claim.")
@click.option("--agent-manifest", default=None, type=click.Path(exists=True),
              help="Signed Agent Manifest to cross-check against the Trust Record.")
@click.option("--agent-manifest-trust-anchor", default=None, type=click.Path(exists=True),
              help="JSON issuer public key trust anchor for --agent-manifest.")
@click.option(
    "--trusted-tpm-ca",
    default=None,
    type=click.Path(exists=True, dir_okay=False, readable=True),
    help="TPM 2.0 claims only: verifier-pinned CA certificate bundle (PEM).",
)
@click.option(
    "--launch-measurement",
    "launch_measurements",
    multiple=True,
    help="Approved launch measurement (repeatable), in the claim's measurement "
         "format. Without one, a hardware claim is at most partially verified.",
)
def verify(
    claim_file: str,
    policy_hash: str | None,
    catalog_hash: str | None,
    max_age: int,
    trusted_key: str | None,
    audit_bundle: str | None,
    agent_manifest: str | None,
    agent_manifest_trust_anchor: str | None,
    trusted_tpm_ca: str | None,
    launch_measurements: tuple[str, ...],
) -> None:
    """Verify a signed TRACE Claim (and optionally its audit bundle).

    Checks the Ed25519 signature against the confirmation key in
    trace.cnf.jwk, the claim schema, attestation freshness, audit chain
    consistency, and (when pinned) the policy and catalog hashes.
    Exits 0 when verified, 1 otherwise.
    """
    from cmcp_runtime.agent_manifest import (
        load_agent_manifest,
        load_agent_manifest_trust_policy,
    )
    from cmcp_verify import ApprovedHashes, verify_audit_bundle, verify_trace_claim

    claim = _load_verify_json(claim_file)

    pinned_policy = policy_hash is not None
    pinned_catalog = catalog_hash is not None
    # Unpinned hashes fall back to the claim's own values: the check passes
    # trivially and is reported as "not pinned" rather than verified.
    approved = ApprovedHashes(
        policy_bundle_hash=policy_hash
        or claim.get("trace", {}).get("policy", {}).get("bundle_hash", ""),
        tool_catalog_hash=catalog_hash
        or claim.get("gateway", {}).get("catalog", {}).get("hash", ""),
    )

    manifest_json = load_agent_manifest(agent_manifest) if agent_manifest is not None else None
    manifest_keys, manifest_key_issuers = (
        load_agent_manifest_trust_policy(agent_manifest_trust_anchor)
        if agent_manifest_trust_anchor is not None
        else (None, None)
    )
    if agent_manifest is not None and agent_manifest_trust_anchor is None:
        click.echo(
            "[cmcp verify] agent_manifest       FAIL  pass --agent-manifest-trust-anchor",
            err=True,
        )
        raise SystemExit(1)

    tpm_ca_bundle = _load_tpm_ca_bundle(trusted_tpm_ca)
    result = verify_trace_claim(
        claim,
        approved,
        max_attestation_age_seconds=max_age,
        trusted_public_key_hex=trusted_key,
        agent_manifest=manifest_json,
        trusted_agent_manifest_keys=manifest_keys,
        trusted_agent_manifest_key_issuers=manifest_key_issuers,
        trusted_tpm_ca_pem=tpm_ca_bundle,
        expected_launch_measurements=launch_measurements or None,
    )

    def _line(name: str, ok: bool, note: str = "") -> None:
        mark = "PASS" if ok else "FAIL"
        click.echo(f"[cmcp verify] {name:<24} {mark}{('  ' + note) if note else ''}")

    for field_name in result.verified_fields:
        note = ""
        if field_name == "policy_bundle.hash" and not pinned_policy:
            note = "(not pinned - pass --policy-hash to pin)"
        if field_name == "tool_catalog.hash" and not pinned_catalog:
            note = "(not pinned - pass --catalog-hash to pin)"
        _line(field_name, True, note)
    for field_name in result.unverified_fields:
        _line(field_name, False, result.details.get(field_name, ""))

    bundle_ok = True
    if audit_bundle is not None:
        bundle = _load_verify_json(audit_bundle)
        bundle_result = verify_audit_bundle(bundle, claim)
        bundle_ok = bundle_result.verified
        _line(
            "audit_bundle",
            bundle_ok,
            f"({bundle_result.entry_count} entries)"
            if bundle_ok
            else "; ".join(bundle_result.failures),
        )

    overall = result.status.value == "verified" and bundle_ok
    if "hardware_attestation" in result.unverified_fields:
        click.echo(
            "[cmcp verify] note: "
            + result.details.get("hardware_attestation", "hardware attestation not verified")
        )
    if result.trace_omitted:
        click.echo(
            "[cmcp verify] note: not a complete TRACE record; the gateway did not observe "
            + ", ".join(result.trace_omitted)
        )
    click.echo(f"[cmcp verify] RESULT: {'PASS' if overall else 'FAIL'} ({result.status.value})")
    if not overall:
        raise SystemExit(1)


@main.command("validate-config")
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
def validate_config(config: str) -> None:
    """Validate cmcp-config.yaml without starting the runtime."""
    from cmcp_runtime.config import load_config

    try:
        load_config(config)
    except Exception as exc:
        click.echo(f"{_bad()} Config invalid: {exc}", err=True)
        raise SystemExit(1) from exc

    click.echo(f"{_ok()} Config valid: {config}")


@main.command("validate-bundle")
@click.option("--bundle-path", required=True, type=click.Path(exists=True))
@click.option("--expected-hash", required=True, help="Expected SHA-256 hash (sha256:<hex>)")
def validate_bundle(bundle_path: str, expected_hash: str) -> None:
    """Validate a Cedar policy bundle hash before deployment."""
    from cmcp_runtime.policy.bundle import load_policy_bundle

    try:
        bundle = load_policy_bundle(bundle_path)
    except Exception as exc:
        click.echo(f"{_bad()} Bundle load error: {exc}", err=True)
        raise SystemExit(1) from exc

    bundle_hash = bundle.bundle_hash
    # Normalise both sides to bare hex for comparison
    expected_hex = expected_hash.removeprefix("sha256:")
    actual_hex = bundle_hash.removeprefix("sha256:")

    if actual_hex == expected_hex:
        click.echo(f"{_ok()} Bundle valid: {bundle_hash}")
    else:
        click.echo(
            f"{_bad()} Bundle hash mismatch: expected {expected_hash}, got {bundle_hash}",
            err=True,
        )
        raise SystemExit(1)


def _parse_digest(value: str) -> bytes:
    """A gateway digest as ``sha256:<hex>`` or bare hex, 32 bytes."""
    try:
        digest = bytes.fromhex(value.removeprefix("sha256:"))
    except ValueError as exc:
        raise click.BadParameter(f"not hex: {value!r}") from exc
    if len(digest) != 32:
        raise click.BadParameter("a gateway digest is 32 bytes")
    return digest


def _current_digest(config_path: str) -> bytes:
    from cmcp_runtime.config import load_config
    from cmcp_runtime.tee.measurement import gateway_measurement

    try:
        return gateway_measurement(load_config(config_path)).digest
    except Exception as exc:
        click.echo(f"{_bad()} Cannot measure: {exc}", err=True)
        raise SystemExit(1) from exc


@main.command()
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
@click.option("--json", "as_json", is_flag=True, help="Print the digest and its components as JSON.")
def measure(config: str, as_json: bool) -> None:
    """Print the gateway digest for this installation, policy bundle and config.

    Run it from the installation that will run, with the environment the gateway
    starts with: the code digest covers the installed package, and some effective
    settings depend on CMCP_DEV_MODE and on whether CMCP_BEARER_TOKEN is set.
    """
    import json

    from cmcp_runtime.config import load_config
    from cmcp_runtime.tee.measurement import gateway_measurement

    try:
        measured = gateway_measurement(load_config(config))
    except Exception as exc:
        click.echo(f"{_bad()} Cannot measure: {exc}", err=True)
        raise SystemExit(1) from exc
    if as_json:
        click.echo(json.dumps({"digest": measured.digest_hex, "components": measured.components}))
        return
    click.echo(measured.digest_hex)
    for name in ("code", "policy", "config"):
        click.echo(f"  {name:6} {measured.components[name]}")


@main.group()
def catalog() -> None:
    """Build the tool catalog from MCP servers, and check one against them."""


def _vocabulary(config: str | None) -> dict[str, frozenset[str]]:
    """The deployment's added sensitivity levels and compliance domains."""
    if config is None:
        return {}
    from cmcp_runtime.config import load_config

    cfg = load_config(config)
    return {
        "extra_sensitivity_levels": frozenset(cfg.sensitivity.vocabulary),
        "extra_compliance_domains": frozenset(cfg.sensitivity.compliance_domains),
    }


@catalog.command("generate")
@click.option("--servers", required=True, type=click.Path(exists=True, dir_okay=False),
              help="Servers file: the servers and your decisions about them")
@click.option("--approved-by", required=True, help="Who approves this catalog")
@click.option("--out", default="catalog.json", show_default=True,
              type=click.Path(dir_okay=False), help="Catalog to write")
@click.option("--replace", is_flag=True,
              help="Overwrite --out; unchanged entries keep when and by whom they were approved")
@click.option("--interactive", is_flag=True,
              help="Confirm each server, then each tool, before it is written")
@click.option("--config", type=click.Path(exists=True, dir_okay=False),
              help="cmcp-config.yaml, for its added sensitivity levels and compliance domains")
def catalog_generate(
    servers: str, approved_by: str, out: str, replace: bool, interactive: bool,
    config: str | None,
) -> None:
    """Write a catalog of what the servers advertise now.

    This trusts what each server advertises now and pins the TLS certificate (or
    stdio binary) it presents now; set tls_fingerprint or binary_digest in the
    servers file to verify instead. Read the summary before deploying it.
    """
    import asyncio
    import os

    from cmcp_runtime.catalog.generate import (
        CatalogGenerationError,
        generate,
        load_servers_file,
        write_catalog,
    )
    from cmcp_runtime.errors import CMCPError

    if interactive and not sys.stdin.isatty():
        raise click.UsageError("--interactive needs a terminal; leave it out in scripts and CI")
    try:
        vocabulary = _vocabulary(config)
        specs = load_servers_file(servers, **vocabulary)
        existing = None
        if replace and os.path.exists(out):
            with open(out, encoding="utf-8") as handle:
                existing = json.load(handle)
        entries = asyncio.run(generate(
            specs, approved_by=approved_by, interactive=interactive,
            ask=input, say=click.echo, existing=existing,
        ))
        digest = write_catalog(entries, out, replace=replace, **vocabulary)
    except (CatalogGenerationError, CMCPError, ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"\nWrote {len(entries)} tools to {out}.")
    click.echo(f"Catalog hash: {digest}  (set CMCP_CATALOG_HASH to this to pin it)")


@catalog.command("check")
@click.option("--catalog", "catalog_path", default="catalog.json", show_default=True,
              type=click.Path(exists=True, dir_okay=False), help="Catalog to check")
@click.option("--servers", type=click.Path(exists=True, dir_okay=False),
              help="The servers file it was generated from, so excluded tools are not new")
@click.option("--config", type=click.Path(exists=True, dir_okay=False),
              help="cmcp-config.yaml, for its added sensitivity levels and compliance domains")
def catalog_check(catalog_path: str, servers: str | None, config: str | None) -> None:
    """Compare a catalog with what its servers advertise now. Exits 1 on any
    difference: a changed, withdrawn or new tool, or a server that is not the
    one pinned or cannot be reached."""
    import asyncio

    from cmcp_runtime.catalog.generate import check, load_servers_file
    from cmcp_runtime.catalog.loader import load_catalog
    from cmcp_runtime.errors import CMCPError

    try:
        vocabulary = _vocabulary(config)
        specs = load_servers_file(servers, **vocabulary) if servers else None
        # Refused as the gateway would refuse it, before any server is asked.
        load_catalog(
            catalog_path,
            extra_sensitivity_levels=vocabulary.get("extra_sensitivity_levels", frozenset()),
            extra_compliance_domains=vocabulary.get("extra_compliance_domains", frozenset()),
        )
        with open(catalog_path, encoding="utf-8") as handle:
            entries = json.load(handle)
        differences = asyncio.run(check(entries, specs, **vocabulary))
    except (CMCPError, ValueError, OSError, KeyError, TypeError) as exc:
        raise click.ClickException(f"cannot check {catalog_path}: {exc}") from exc
    for d in differences:
        click.echo(f"{d.change:12} {d.tool_name}  {d.detail}")
    if differences:
        sys.exit(1)
    click.echo(f"{catalog_path} matches what its servers advertise.")


@catalog.command("pin")
@click.argument("pem_file", type=click.Path(exists=True, dir_okay=False))
def catalog_pin(pem_file: str) -> None:
    """Print the TLS pins of a PEM certificate, certificate request or public key.

    Use it for next_tls_fingerprints before a key rotation: a CSR or public key
    of the next key is enough for its key-pinned pin.
    """
    from cmcp_runtime.catalog.generate import CatalogGenerationError, pins_from_pem

    try:
        with open(pem_file, "rb") as handle:
            pins = pins_from_pem(handle.read())
    except (CatalogGenerationError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    for mode, pin in pins.items():
        click.echo(f"{mode + ':':13} {pin}")


@main.group()
def key() -> None:
    """Manage the sealed TRACE signing key (attestation.seal_signing_key, TPM tier)."""


def _sealed_store(config_path: str) -> Any:
    from cmcp_runtime.config import load_config
    from cmcp_runtime.tee.seal import SealedKeyStore

    try:
        loaded = load_config(config_path)
    except Exception as exc:
        click.echo(f"{_bad()} Config invalid: {exc}", err=True)
        raise SystemExit(1) from exc
    if not loaded.attestation.seal_signing_key:
        click.echo(f"{_bad()} attestation.seal_signing_key is off in {config_path}", err=True)
        raise SystemExit(1)
    return SealedKeyStore(loaded.attestation.sealed_key_dir)


def _with_tpm(store: Any, operation: Any) -> Any:
    """Run ``operation(ectx)`` holding the store lock, so no gateway runs meanwhile."""
    from cmcp_runtime.tee.seal import SealedKeyError

    try:
        from tpm2_pytss.ESAPI import ESAPI
    except ImportError as exc:
        click.echo(f"{_bad()} tpm2-pytss is required: pip install 'cmcp-runtime[tpm]'", err=True)
        raise SystemExit(1) from exc
    try:
        lock = store.acquire()
        try:
            with ESAPI() as ectx:
                return operation(ectx)
        finally:
            lock.release()
    except SealedKeyError as exc:
        detail = f" ({exc.detail})" if exc.detail else ""
        click.echo(f"{_bad()} {exc.code}: {exc}{detail}", err=True)
        raise SystemExit(1) from exc
    except Exception as exc:  # noqa: BLE001 - the TPM could not be opened at all
        click.echo(f"{_bad()} The TPM could not be used: {type(exc).__name__}: {exc}", err=True)
        raise SystemExit(1) from exc


@key.command("public")
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
def key_public(config: str) -> None:
    """Print the sealed key's public half (hex), for `cmcp verify --trusted-key`."""
    from cmcp_runtime.tee.seal import SealedKeyError, stored_public_key

    try:
        public_key = stored_public_key(_sealed_store(config))
    except SealedKeyError as exc:
        click.echo(f"{_bad()} {exc.code}: {exc}", err=True)
        raise SystemExit(1) from exc
    if public_key is None:
        click.echo(f"{_bad()} No sealed key yet: the first start provisions one", err=True)
        raise SystemExit(1)
    click.echo(public_key.hex())


@key.command("reseal")
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
@click.option(
    "--to-digest",
    default=None,
    help="Digest to seal to (sha256:<hex>). Default: what `cmcp measure` prints for --config here.",
)
def key_reseal(config: str, to_digest: str | None) -> None:
    """Seal the same key to another gateway digest, before starting that gateway.

    Run with the gateway stopped. It unseals the newest blob under its own digest,
    which needs owner authorization on the TPM, and keeps the previous blob so a
    rollback still starts. Without --to-digest, run it from the installation that
    will start, with the gateway's environment, as for `cmcp measure`.
    """
    from cmcp_runtime.tee.seal import reseal_stored_key

    store = _sealed_store(config)
    digest = _parse_digest(to_digest) if to_digest else _current_digest(config)
    public_key = _with_tpm(store, lambda ectx: reseal_stored_key(ectx, store, digest))
    click.echo(f"{_ok()} Resealed {public_key.hex()[:16]}... to sha256:{digest.hex()}")


@key.command("rotate")
@click.option("--config", required=True, type=click.Path(exists=True), help="Path to cmcp-config.yaml")
@click.option(
    "--to-digest",
    default=None,
    help="Digest to seal the new key to (sha256:<hex>). Default: this installation's.",
)
@click.option("--yes", is_flag=True, help="Replace the key without asking.")
def key_rotate(config: str, to_digest: str | None, yes: bool) -> None:
    """Replace the sealed key with a new one. Also the recovery for a lost store.

    Claims from the old key still verify, but a relying party pinning it will
    reject claims from the new one until it is told.
    """
    from cmcp_runtime.tee.seal import rotate_sealed_key

    store = _sealed_store(config)
    digest = _parse_digest(to_digest) if to_digest else _current_digest(config)
    if not yes:
        click.confirm("Replace the sealed signing key? Pinned verifiers must be updated", abort=True)
    public_key = _with_tpm(store, lambda ectx: rotate_sealed_key(ectx, store, digest))
    click.echo(f"{_ok()} New sealed key {public_key.hex()} sealed to sha256:{digest.hex()}")
