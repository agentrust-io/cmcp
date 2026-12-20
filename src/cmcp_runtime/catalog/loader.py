"""Tool catalog loading, hash verification, and identity binding: implements #86, #88."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import jsonschema
import rfc8785

from cmcp_runtime.errors import (
    CatalogHashMismatch,
    CatalogToolNameCollision,
    ConfigError,
    ToolNotInCatalog,
)
from cmcp_runtime.mcp.stdio import StdioSpawn
from cmcp_runtime.mcp.tls_pinning import PLACEHOLDER_FINGERPRINT, pin_key
from cmcp_runtime.policy.action_name import cedar_action_name
from cmcp_runtime.session.state import COMPLIANCE_DOMAINS, SENSITIVITY_ORDER

_PACKAGED_ENTRY_SCHEMA_PATH = (
    Path(__file__).parent.parent / "schemas" / "catalog-entry.schema.json"
)
_SOURCE_ENTRY_SCHEMA_PATH = (
    Path(__file__).parent.parent.parent.parent / "schemas" / "catalog-entry.schema.json"
)
CATALOG_ENTRY_SCHEMA_PATH = (
    _PACKAGED_ENTRY_SCHEMA_PATH
    if _PACKAGED_ENTRY_SCHEMA_PATH.exists()
    else _SOURCE_ENTRY_SCHEMA_PATH
)


@dataclass
class ServerIdentity:
    display_name: str
    url: str
    tls_fingerprint: str
    spiffe_id: str | None
    transport: str  # "streamable-http", legacy "http-sse", or "stdio"
    rotation_mode: str  # "key-pinned" (default) or "cert-pinned"
    spawn: StdioSpawn | None = None
    #: Backup pins, accepted as well as tls_fingerprint (a planned key rotation).
    next_tls_fingerprints: tuple[str, ...] = ()
    provenance_record_path: str | None = None
    publisher_jwk: dict[str, Any] | None = None
    """How to start a stdio server. Present only when transport is "stdio".

    A stdio server has no URL and no TLS certificate, so ``url`` and
    ``tls_fingerprint`` are empty for one and the schema does not require them.
    """

    @property
    def is_stdio(self) -> bool:
        return self.transport == "stdio"


@dataclass
class ApprovedDefinition:
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None


@dataclass
class CatalogEntry:
    tool_name: str
    server: ServerIdentity
    approved_definition: ApprovedDefinition
    definition_hash: str  # sha256:<hex> of canonical approved_definition
    compliance_domain: str
    requires_baa: bool
    sensitivity_level: str
    added_at: str
    approved_by: str
    catalog_exception: bool = False
    schema_validation_mode: Literal["redact", "strict", "log"] = field(default="redact")


@dataclass
class CatalogException:
    """Metadata for a runtime break-glass exception entry."""

    tool_name: str
    reason: str
    authorized_by: str
    added_at: str  # ISO 8601 UTC


@dataclass
class ToolCatalog:
    entries: dict[str, CatalogEntry]  # tool_name -> entry
    # sha256:<hex>, checked against the pinned hash and reported in every TRACE
    # Claim. Not part of the gateway measurement, so no TEE report commits it.
    # Never mutated.
    catalog_hash: str
    exceptions: list[CatalogException] = field(default_factory=list)

    def lookup(self, tool_name: str) -> CatalogEntry | None:
        return self.entries.get(tool_name)

    def require(self, tool_name: str) -> CatalogEntry:
        entry = self.lookup(tool_name)
        if entry is None:
            raise ToolNotInCatalog(f"Tool '{tool_name}' not in attested catalog")
        return entry

    def add_exception(
        self,
        entry: CatalogEntry,
        reason: str,
        authorized_by: str,
    ) -> None:
        """Add a runtime catalog exception without modifying catalog_hash.

        The sealed catalog_hash reflects the original measured catalog only.
        Exception entries are visible in the TRACE Claim under gateway.catalog_exceptions.
        """
        entry.catalog_exception = True
        self.entries[entry.tool_name] = entry
        self.exceptions.append(
            CatalogException(
                tool_name=entry.tool_name,
                reason=reason,
                authorized_by=authorized_by,
                added_at=datetime.now(UTC).isoformat(),
            )
        )


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_nonfinite_json_constant(text: str) -> Any:
    raise ValueError(f"non-standard JSON constant not allowed: {text}")


_PRIVATE_JWK_MEMBERS: frozenset[str] = frozenset(
    {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
)


def _compute_definition_hash(definition: dict[str, Any]) -> str:
    return f"sha256:{_sha256_hex(rfc8785.dumps(definition))}"


def definition_digest(
    description: str,
    input_schema: dict[str, Any] | None,
    output_schema: dict[str, Any] | None,
) -> str:
    """Canonical digest of the semantic triple that identifies a tool.

    Deliberately distinct from ``definition_hash``. That one covers the catalog
    entry exactly as written on disk, which is what you want for detecting an
    edited catalog file and the wrong thing for comparing against an upstream
    server: the server never sees our file layout, so an extra or reordered key
    on our side would read as drift on theirs. This digest covers only what both
    sides can be expected to agree on.

    This local comparison digest is distinct from the RFC 8785 catalog hash.
    """
    canonical = json.dumps(
        {
            "description": description,
            "input_schema": input_schema or {},
            "output_schema": output_schema,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return f"sha256:{_sha256_hex(canonical.encode())}"


def approved_definition_digest(definition: ApprovedDefinition) -> str:
    """Digest of an approved definition, for the upstream drift comparison."""
    return definition_digest(
        definition.description,
        definition.input_schema,
        definition.output_schema,
    )


def advertised_definition_digest(tool: dict[str, Any]) -> str:
    """Digest of a tool as an upstream server advertises it over MCP.

    MCP ``tools/list`` uses camelCase (``inputSchema``) while the catalog uses
    snake_case. Both spellings are accepted so a server that happens to answer in
    the catalog's shape is not reported as drifted for a naming difference.
    """
    input_schema = tool.get("inputSchema", tool.get("input_schema"))
    output_schema = tool.get("outputSchema", tool.get("output_schema"))
    return definition_digest(
        str(tool.get("description", "")),
        input_schema if isinstance(input_schema, dict) else {},
        output_schema if isinstance(output_schema, dict) else None,
    )


def _catalog_hash(raw_entries: list[dict[str, Any]]) -> str:
    """SHA-256 of canonical JSON of entries sorted by tool_name."""
    sorted_entries = sorted(raw_entries, key=lambda e: e["tool_name"])
    return f"sha256:{_sha256_hex(rfc8785.dumps(sorted_entries))}"


def _load_entry_schema() -> dict[str, Any]:
    if not CATALOG_ENTRY_SCHEMA_PATH.is_file():
        raise ConfigError(
            "Catalog entry schema is missing from the CMCP installation; "
            "refusing to load a catalog without structural validation"
        )
    try:
        return dict(
            json.loads(
                CATALOG_ENTRY_SCHEMA_PATH.read_text(),
                object_pairs_hook=_reject_duplicate_keys,
            )
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ConfigError(f"Cannot load catalog entry schema: {exc}") from exc


def _validate_entry(raw: dict[str, Any], schema: dict[str, Any]) -> None:
    try:
        jsonschema.validate(raw, schema)
    except jsonschema.ValidationError as exc:
        raise ConfigError(f"Catalog entry '{raw.get('tool_name', '?')}' schema violation: {exc.message}") from exc


def load_catalog(
    catalog_path: str,
    expected_hash: str | None = None,
    extra_sensitivity_levels: frozenset[str] = frozenset(),
    extra_compliance_domains: frozenset[str] = frozenset(),
) -> ToolCatalog:
    """
    Load and validate the tool catalog from a JSON file.

    Raises CatalogHashMismatch if expected_hash is provided and doesn't match.
    Raises CatalogToolNameCollision if two entries share a tool_name.
    Raises ConfigError on schema violation or file errors.

    extra_sensitivity_levels (#479): deployment configured additions to the
    built in sensitivity vocabulary, from Config.sensitivity.vocabulary. A
    catalog entry's sensitivity_level must be a built in label or one of these,
    or loading fails closed, same as the fixed six value set used to.

    extra_compliance_domains: the same contract for compliance_domain. The
    schema used to pin a closed seven value enum, which meant a deployment with
    its own classification could not express it at all and the catalog simply
    would not load. Validation moves here so the legal set can be deployment
    dependent while still failing closed on a value nobody declared.
    """
    path = Path(catalog_path)
    try:
        raw_list: list[dict[str, Any]] = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_reject_nonfinite_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Cannot read catalog file: {exc}") from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise ConfigError(f"Catalog JSON parse error: {exc}") from exc

    return catalog_from_entries(
        raw_list,
        expected_hash,
        extra_sensitivity_levels=extra_sensitivity_levels,
        extra_compliance_domains=extra_compliance_domains,
    )


def catalog_from_entries(
    raw_list: Any,
    expected_hash: str | None = None,
    *,
    extra_sensitivity_levels: frozenset[str] = frozenset(),
    extra_compliance_domains: frozenset[str] = frozenset(),
) -> ToolCatalog:
    """Validate catalog entries already read as JSON, with every check
    load_catalog makes (the gateway's): the catalog it would serve, or ConfigError."""
    if not isinstance(raw_list, list):
        raise ConfigError("Catalog must be a JSON array of entries")

    entry_schema = _load_entry_schema()
    entries: dict[str, CatalogEntry] = {}
    # #655: Cedar action name -> the tool_name that claimed it first.
    actions: dict[str, str] = {}

    for raw in raw_list:
        if not isinstance(raw, dict):
            raise ConfigError("Each catalog entry must be a JSON object")

        _validate_entry(raw, entry_schema)

        sensitivity_level = raw.get("sensitivity_level", "public")
        allowed_sensitivity_levels = frozenset(SENSITIVITY_ORDER) | extra_sensitivity_levels
        if sensitivity_level not in allowed_sensitivity_levels:
            raise ConfigError(
                f"Catalog entry '{raw.get('tool_name', '?')}' sensitivity_level "
                f"'{sensitivity_level}' is not one of {sorted(allowed_sensitivity_levels)}"
            )

        compliance_domain = raw.get("compliance_domain", "external")
        allowed_compliance_domains = frozenset(COMPLIANCE_DOMAINS) | extra_compliance_domains
        if compliance_domain not in allowed_compliance_domains:
            raise ConfigError(
                f"Catalog entry '{raw.get('tool_name', '?')}' compliance_domain "
                f"'{compliance_domain}' is not one of {sorted(allowed_compliance_domains)}"
            )

        tool_name: str = raw["tool_name"]
        # POLICY-002: enforce lowercase-only tool names so ingress canonicalization
        # (server.py .lower()) never silently renames a correctly-spelled tool.
        if tool_name != tool_name.lower():
            raise ConfigError(
                f"Catalog entry tool_name '{tool_name}' must be lowercase; "
                "use lowercase in catalog and Cedar policy documents"
            )
        if tool_name in entries:
            raise CatalogToolNameCollision(
                f"Duplicate tool_name '{tool_name}': gateway will not start",
                detail="Each tool_name must map to exactly one upstream server",
            )
        # #655: distinct names can derive the same Cedar action, which would give
        # two tools one policy identity. Fail closed, as for a literal duplicate.
        action = cedar_action_name(tool_name)
        if action in actions:
            raise CatalogToolNameCollision(
                f"tool_name '{tool_name}' and '{actions[action]}' both map to Cedar "
                f'action Action::"{action}": gateway will not start',
                detail="Each tool must have its own policy identity",
            )
        actions[action] = tool_name

        raw_server = raw["server"]
        raw_spawn = raw_server.get("spawn")
        spawn = (
            StdioSpawn(
                command=raw_spawn["command"],
                args=tuple(raw_spawn.get("args", ())),
                binary_digest=raw_spawn.get("binary_digest"),
                measure_target=raw_spawn.get("measure_target"),
            )
            if raw_spawn
            else None
        )
        publisher_jwk = (raw_server.get("provenance") or {}).get("publisher_jwk")
        if isinstance(publisher_jwk, dict) and any(
            k in publisher_jwk for k in _PRIVATE_JWK_MEMBERS
        ):
            raise ConfigError(
                f"Catalog entry '{tool_name}': publisher_jwk must not contain private key material"
            )
        # Pins are compared as the matcher compares them (pin_key): a backup that
        # only differs in base64 padding is the same pin, not a rotation key.
        primary = raw_server.get("tls_fingerprint")
        backups = [pin_key(p) for p in raw_server.get("next_tls_fingerprints", ())]
        if backups and (primary is None or pin_key(primary) == pin_key(PLACEHOLDER_FINGERPRINT)):
            # Unpinned, the gateway would check the CA only and the backups never.
            raise ConfigError(
                f"Catalog entry '{tool_name}': next_tls_fingerprints needs a pinned "
                "tls_fingerprint (not the placeholder)"
            )
        if primary is not None and pin_key(primary) in backups:
            raise ConfigError(
                f"Catalog entry '{tool_name}': next_tls_fingerprints repeats tls_fingerprint"
            )
        if len(set(backups)) != len(backups):
            raise ConfigError(
                f"Catalog entry '{tool_name}': next_tls_fingerprints lists one pin twice"
            )
        server = ServerIdentity(
            display_name=raw_server["display_name"],
            # Empty rather than absent for a stdio server: it has no endpoint,
            # and inventing a URL for one would put a fiction in the audit chain.
            url=raw_server.get("url", ""),
            tls_fingerprint=raw_server.get("tls_fingerprint", ""),
            spiffe_id=raw_server.get("spiffe_id"),
            transport=raw_server.get("transport", "http-sse"),
            rotation_mode=raw_server.get("rotation_mode", "key-pinned"),
            next_tls_fingerprints=tuple(raw_server.get("next_tls_fingerprints", ())),
            spawn=spawn,
            provenance_record_path=(raw_server.get("provenance") or {}).get("record_path"),
            publisher_jwk=publisher_jwk,
        )

        raw_def = raw["approved_definition"]
        approved_def = ApprovedDefinition(
            description=raw_def["description"],
            input_schema=raw_def.get("input_schema", {}),
            output_schema=raw_def.get("output_schema"),
        )

        # Verify definition_hash if present in the entry
        try:
            computed_def_hash = _compute_definition_hash(raw_def)
        except rfc8785.CanonicalizationError as exc:
            raise ConfigError(
                f"Catalog entry '{tool_name}': approved_definition cannot be canonicalized "
                f"under RFC 8785: {exc}"
            ) from exc
        if "definition_hash" in raw and raw["definition_hash"] != computed_def_hash:
            raise ConfigError(
                f"Catalog entry '{tool_name}': definition_hash mismatch. "
                f"Stored: {raw['definition_hash']}, computed: {computed_def_hash}"
            )

        raw_mode = raw.get("schema_validation_mode", "redact")
        if raw_mode not in ("redact", "strict", "log"):
            raise ConfigError(
                f"Catalog entry '{tool_name}': invalid schema_validation_mode '{raw_mode}'; "
                "must be 'redact', 'strict', or 'log'"
            )
        schema_validation_mode: Literal["redact", "strict", "log"] = raw_mode

        entries[tool_name] = CatalogEntry(
            tool_name=tool_name,
            server=server,
            approved_definition=approved_def,
            definition_hash=computed_def_hash,
            compliance_domain=raw.get("compliance_domain", "external"),
            requires_baa=raw.get("requires_baa", False),
            sensitivity_level=raw.get("sensitivity_level", "public"),
            added_at=raw.get("added_at", ""),
            approved_by=raw.get("approved_by", ""),
            catalog_exception=raw.get("catalog_exception", False),
            schema_validation_mode=schema_validation_mode,
        )

    try:
        computed_hash = _catalog_hash(raw_list)
    except rfc8785.CanonicalizationError as exc:
        raise ConfigError(f"Catalog cannot be canonicalized under RFC 8785: {exc}") from exc
    if expected_hash is not None:
        expected_hex = expected_hash.removeprefix("sha256:")
        actual_hex = computed_hash.removeprefix("sha256:")
        if expected_hex != actual_hex:
            raise CatalogHashMismatch(
                "Tool catalog hash mismatch: gateway will not start",
                detail=f"expected=sha256:{expected_hex} actual={computed_hash}",
            )

    return ToolCatalog(entries=entries, catalog_hash=computed_hash)
