"""Build a catalog from what MCP servers advertise, and compare one with them.

``cmcp catalog generate`` reads a servers file, asks each server for its tools
the way the gateway does, and writes the catalog. ``cmcp catalog check`` asks
the servers in a catalog again and reports what changed.

Generating trusts what each server advertises at that moment, and pins the TLS
certificate it presents (or the binary that was run, for stdio). Give the
expected pin in the servers file to verify it instead of trusting it first; read
the summary either way. The operator's decisions (compliance domain,
sensitivity, BAA, who approved) come from the servers file, never from a server.

A servers file::

    servers:
      - name: Weather                       # display name
        url: https://weather.example.com/mcp
        rotation_mode: key-pinned           # default; or cert-pinned
        tls_fingerprint: SHA256:...         # optional: verify instead of pinning first
        next_tls_fingerprints: [SHA256:...] # optional: backup pins for a key rotation
        spiffe_id: spiffe://example.com/weather   # optional
        compliance_domain: internal
        sensitivity_level: public
        requires_baa: false
        exclude: [weather.debug]            # optional: tools to leave out
        tools:                              # optional: per-tool overrides
          weather.history: {sensitivity_level: confidential}
      - name: Files
        command: npx
        args: [-y, "@modelcontextprotocol/server-filesystem", /data]
        measure_target: /usr/lib/node_modules/.../dist/index.js   # optional
        binary_digest: sha256:...           # optional: verify instead of pinning first
        compliance_domain: internal
        sensitivity_level: confidential
        requires_baa: false
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import re
import shlex
import socket
import ssl
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml

from cmcp_runtime.catalog.loader import (
    _compute_definition_hash,
    advertised_definition_digest,
    approved_definition_digest,
    catalog_from_entries,
    load_catalog,
)
from cmcp_runtime.errors import CMCPError, ConfigError
from cmcp_runtime.mcp import tls_pinning
from cmcp_runtime.mcp.bounded_http import (
    UPSTREAM_HTTP_RESPONSE_TIMEOUT_SECONDS,
    read_bounded_response,
)
from cmcp_runtime.mcp.discovery import collect_tools
from cmcp_runtime.mcp.stdio import StdioServer, StdioSpawn, StdioSpawnRefused
from cmcp_runtime.mcp.streamable_http import build_request, parse_response
from cmcp_runtime.session.state import COMPLIANCE_DOMAINS, SENSITIVITY_ORDER

#: A listing larger than this is refused; it bounds what one server can send.
MAX_LISTING_BYTES = 8 * 1024 * 1024

_SERVER_KEYS = frozenset({
    "name", "url", "transport", "tls_fingerprint", "rotation_mode", "next_tls_fingerprints",
    "spiffe_id", "command", "args",
    "measure_target", "binary_digest", "compliance_domain", "sensitivity_level",
    "requires_baa", "exclude", "tools",
})
_OVERRIDE_KEYS = frozenset({"compliance_domain", "sensitivity_level", "requires_baa"})

Ask = Callable[[str], str]
Say = Callable[[str], None]


class CatalogGenerationError(ConfigError):
    """The catalog could not be generated or checked; the message says why."""


class ServerIdentityMismatch(CatalogGenerationError):
    """A server is not the one expected: another TLS certificate or binary."""


@dataclass(frozen=True)
class ServerSpec:
    """One server from the servers file, or from a catalog being checked."""

    name: str
    url: str | None
    transport: str
    compliance_domain: str
    sensitivity_level: str
    requires_baa: bool
    tls_fingerprint: str | None = None
    rotation_mode: str = "key-pinned"
    next_tls_fingerprints: tuple[str, ...] = ()
    spiffe_id: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    measure_target: str | None = None
    binary_digest: str | None = None
    exclude: frozenset[str] = frozenset()
    overrides: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def label(self) -> str:
        """The server as shown: its URL, or its command line quoted as a shell
        would read it, so ``["a", "b c"]`` and ``["a", "b", "c"]`` read apart."""
        return self.url or shlex.join((self.command or "", *self.args))

    @property
    def endpoint(self) -> tuple[Any, ...]:
        """The server itself, whatever it is pinned with: its URL, or its command
        and argument list."""
        return (self.transport, self.url) if self.url else (
            self.transport, self.command, self.args)


@dataclass
class Observed:
    """What one server showed when asked."""

    spec: ServerSpec
    tools: list[dict[str, Any]]
    tls_fingerprint: str | None = None
    binary_digest: str | None = None
    measure_target: str | None = None
    #: The expected pin the server matched, when pins were given.
    matched_pin: str | None = None
    #: A key-pinned pin that turned out to be the certificate's hash.
    legacy_pin: bool = False


def load_servers_file(
    path: str | os.PathLike[str],
    *,
    extra_sensitivity_levels: frozenset[str] = frozenset(),
    extra_compliance_domains: frozenset[str] = frozenset(),
) -> list[ServerSpec]:
    """Read and check a servers file. Every operator field is required: a guessed
    sensitivity or compliance domain in a trust anchor is easy to miss."""
    try:
        raw = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise CatalogGenerationError(f"cannot read servers file {str(path)!r}: {exc}") from exc
    if not isinstance(raw, dict) or set(raw) != {"servers"} or not isinstance(raw["servers"], list):
        raise CatalogGenerationError('a servers file holds one member, "servers", a list')
    levels = frozenset(SENSITIVITY_ORDER) | extra_sensitivity_levels
    domains = frozenset(COMPLIANCE_DOMAINS) | extra_compliance_domains
    specs = [_server_spec(i, s, levels, domains) for i, s in enumerate(raw["servers"])]
    if not specs:
        raise CatalogGenerationError("the servers file lists no servers")
    endpoints = [s.endpoint for s in specs]
    if len(set(endpoints)) != len(endpoints):
        raise CatalogGenerationError("a server is listed twice")
    return specs


def _server_spec(
    index: int, raw: Any, levels: frozenset[str], domains: frozenset[str]
) -> ServerSpec:
    where = f"servers[{index}]"
    if not isinstance(raw, dict):
        raise CatalogGenerationError(f"{where} must be a mapping")
    unknown = set(raw) - _SERVER_KEYS
    if unknown:
        raise CatalogGenerationError(f"{where}: unknown key(s) {sorted(unknown)}")

    def text(key: str, *, required: bool = False) -> str | None:
        value = raw.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or not value:
            raise CatalogGenerationError(f"{where}.{key} must be a non-empty string")
        return value

    name = text("name", required=True)
    url, command = text("url"), text("command")
    if (url is None) == (command is None):
        raise CatalogGenerationError(f"{where} needs exactly one of url (HTTP) or command (stdio)")
    transport = text("transport") or ("streamable-http" if url else "stdio")
    if url is not None:
        if transport not in ("streamable-http", "http-sse"):
            raise CatalogGenerationError(f"{where}.transport must be streamable-http or http-sse")
        if urlsplit(url).scheme not in ("http", "https"):
            raise CatalogGenerationError(f"{where}.url must be http or https")
    elif transport != "stdio":
        raise CatalogGenerationError(f"{where}: a command server's transport is stdio")
    args = raw.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise CatalogGenerationError(f"{where}.args must be a list of strings")
    fingerprint = text("tls_fingerprint")
    if fingerprint is not None and not tls_pinning.FINGERPRINT_PATTERN.match(fingerprint):
        raise CatalogGenerationError(f"{where}.tls_fingerprint must be SHA256:<base64>")
    rotation_mode = text("rotation_mode") or "key-pinned"
    if rotation_mode not in tls_pinning.ROTATION_MODES:
        raise CatalogGenerationError(
            f"{where}.rotation_mode must be one of {list(tls_pinning.ROTATION_MODES)}"
        )
    next_pins = raw.get("next_tls_fingerprints", [])
    if (
        not isinstance(next_pins, list)
        or len(next_pins) > 4
        or not all(isinstance(p, str) and tls_pinning.FINGERPRINT_PATTERN.match(p) for p in next_pins)
        # Distinct as the gateway compares pins: base64 padding is not a new key.
        or len({tls_pinning.pin_key(p) for p in next_pins}) != len(next_pins)
    ):
        raise CatalogGenerationError(
            f"{where}.next_tls_fingerprints must be up to 4 distinct SHA256:<base64> pins"
        )
    if fingerprint is not None and tls_pinning.pin_key(fingerprint) in {
            tls_pinning.pin_key(p) for p in next_pins}:
        raise CatalogGenerationError(f"{where}.next_tls_fingerprints repeats tls_fingerprint")
    if next_pins and url is not None and urlsplit(url).scheme != "https":
        raise CatalogGenerationError(f"{where}: plain http cannot be pinned, so it has no backup pins")
    if command is not None and (raw.get("rotation_mode") or next_pins or fingerprint):
        raise CatalogGenerationError(f"{where}: a stdio server has no TLS pin")
    digest = text("binary_digest")
    if digest is not None and not (
        digest.startswith("sha256:") and len(digest) == 71
        and all(c in "0123456789abcdef" for c in digest[7:])
    ):
        raise CatalogGenerationError(f"{where}.binary_digest must be sha256:<64 hex>")
    spiffe = text("spiffe_id")
    if spiffe is not None and not spiffe.startswith("spiffe://"):
        raise CatalogGenerationError(f"{where}.spiffe_id must start with spiffe://")
    decisions = _decisions(where, raw, levels, domains, required=True)
    exclude = raw.get("exclude", [])
    if not isinstance(exclude, list) or not all(isinstance(t, str) for t in exclude):
        raise CatalogGenerationError(f"{where}.exclude must be a list of tool names")
    tools = raw.get("tools", {})
    if not isinstance(tools, dict):
        raise CatalogGenerationError(f"{where}.tools must map a tool name to overrides")
    overrides = {
        tool: _decisions(f"{where}.tools.{tool}", value, levels, domains, required=False)
        for tool, value in tools.items()
    }
    return ServerSpec(
        name=name or "", url=url, transport=transport, tls_fingerprint=fingerprint,
        rotation_mode=rotation_mode, next_tls_fingerprints=tuple(next_pins),
        spiffe_id=spiffe, command=command, args=tuple(args),
        measure_target=text("measure_target"), binary_digest=digest,
        exclude=frozenset(exclude), overrides=overrides, **decisions,
    )


def _decisions(
    where: str, raw: Any, levels: frozenset[str], domains: frozenset[str], *, required: bool
) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CatalogGenerationError(f"{where} must be a mapping")
    if not required and set(raw) - _OVERRIDE_KEYS:
        raise CatalogGenerationError(f"{where}: only {sorted(_OVERRIDE_KEYS)} can be overridden")
    out: dict[str, Any] = {}
    for key in sorted(_OVERRIDE_KEYS):
        if key not in raw:
            if required:
                raise CatalogGenerationError(f"{where}.{key} is required")
            continue
        value = raw[key]
        if key == "requires_baa":
            if not isinstance(value, bool):
                raise CatalogGenerationError(f"{where}.requires_baa must be true or false")
        elif key == "sensitivity_level" and value not in levels:
            raise CatalogGenerationError(f"{where}.sensitivity_level must be one of {sorted(levels)}")
        elif key == "compliance_domain" and value not in domains:
            raise CatalogGenerationError(f"{where}.compliance_domain must be one of {sorted(domains)}")
        out[key] = value
    return out


async def observe(spec: ServerSpec) -> Observed:
    """Ask one server for its tools, the way the gateway does, and record how it
    was identified: the TLS certificate (HTTP) or the binary run (stdio)."""
    if spec.command is not None:
        return await _observe_stdio(spec)
    return await _observe_http(spec)


async def _observe_http(spec: ServerSpec) -> Observed:
    assert spec.url is not None
    parts = urlsplit(spec.url)
    fingerprint: str | None = None
    matched: str | None = None
    legacy = False
    if parts.scheme == "https":
        der = await asyncio.to_thread(_peer_certificate, parts.hostname or "", parts.port or 443)
        seen = tls_pinning.pin_of(der, spec.rotation_mode)
        if spec.tls_fingerprint is not None:
            expected = (spec.tls_fingerprint, *spec.next_tls_fingerprints)
            matched = tls_pinning.matched_pin(der, expected, spec.rotation_mode)
            if matched is None:
                raise ServerIdentityMismatch(
                    f"{spec.url}: the server's {_what(spec)} is {seen}, not the expected "
                    f"{' or '.join(expected)}"
                )
            legacy = not tls_pinning.fingerprints_equal(matched, seen)
        fingerprint = seen
        # List over a connection pinned to what was just seen, so the tools and
        # the pin come from the same server.
        transport: httpx.AsyncBaseTransport = tls_pinning.PinnedTransport(
            seen, rotation_mode=spec.rotation_mode
        )
        client = httpx.AsyncClient(transport=transport, timeout=30.0)
    else:
        client = httpx.AsyncClient(timeout=30.0)

    async def fetch_page(request_id: str, params: dict[str, Any]) -> dict[str, Any]:
        payload, headers = build_request(request_id, "tools/list", params)
        headers["Accept-Encoding"] = "identity"
        async with (
            asyncio.timeout(UPSTREAM_HTTP_RESPONSE_TIMEOUT_SECONDS),
            client.stream("POST", spec.url or "", json=payload, headers=headers) as resp,
        ):
            resp.raise_for_status()
            return parse_response(await read_bounded_response(resp, MAX_LISTING_BYTES), request_id)

    try:
        async with client:
            tools = await collect_tools(fetch_page)
    except CatalogGenerationError:
        raise
    except Exception as exc:  # noqa: BLE001 - reported to the operator, who runs this
        raise CatalogGenerationError(f"{spec.url}: tools/list failed: {exc}") from exc
    return Observed(spec, tools, tls_fingerprint=fingerprint, matched_pin=matched,
                    legacy_pin=legacy)


def pins_from_pem(data: bytes) -> dict[str, str]:
    """The pins of a PEM certificate, public key or CSR: ``key-pinned`` always,
    ``cert-pinned`` for a certificate. For a key a server will rotate to, a CSR
    or public key is enough to compute its backup pin."""
    import base64
    import hashlib

    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_pem_public_key,
    )

    def spki_pin(public_key: Any) -> str:
        spki = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return "SHA256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")

    block = re.search(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.DOTALL)
    if block is not None:
        # Read as the gateway reads a peer's certificate: the key from its bytes,
        # so a certificate a strict parser refuses still gets the gateway's pin.
        try:
            der = ssl.PEM_cert_to_DER_cert(block.group().decode("ascii"))
            return {"key-pinned": tls_pinning.key_fingerprint_from_der(der),
                    "cert-pinned": tls_pinning.fingerprint_from_der(der)}
        except (ValueError, UnicodeDecodeError) as exc:
            raise CatalogGenerationError(f"not a readable certificate: {exc}") from exc
    try:
        return {"key-pinned": spki_pin(x509.load_pem_x509_csr(data).public_key())}
    except ValueError:
        pass
    try:
        return {"key-pinned": spki_pin(load_pem_public_key(data))}
    except (ValueError, TypeError) as exc:
        raise CatalogGenerationError(
            "not a PEM certificate, certificate request or public key"
        ) from exc


def _what(spec: ServerSpec) -> str:
    return "key" if spec.rotation_mode == "key-pinned" else "certificate"


def _peer_certificate(host: str, port: int) -> bytes:
    """The certificate (DER) the server presents, after standard CA verification
    (the pin adds to PKI, it does not replace it)."""
    context = tls_pinning.default_ssl_context()
    try:
        with (
            socket.create_connection((host, port), timeout=10) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        raise CatalogGenerationError(f"{host}:{port}: TLS connection failed: {exc}") from exc
    if not der:
        raise CatalogGenerationError(f"{host}:{port}: no peer certificate")
    return der


async def _observe_stdio(spec: ServerSpec) -> Observed:
    assert spec.command is not None
    spawn = StdioSpawn(command=spec.command, args=spec.args,
                       binary_digest=spec.binary_digest, measure_target=spec.measure_target)
    # With an expected digest, start() refuses a binary that differs; without one,
    # it measures what it runs, which is what the catalog then pins.
    server = StdioServer(spawn, allow_unmeasured=True, log_stderr=False)
    try:
        await server.start()
        tools = await server.list_tools()
    except StdioSpawnRefused as exc:
        raise ServerIdentityMismatch(f"{spec.label}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - reported to the operator, who runs this
        raise CatalogGenerationError(f"{spec.label}: could not start or list: {exc}") from exc
    finally:
        await server.close()
    if tools is None:
        raise CatalogGenerationError(f"{spec.label}: did not answer tools/list")
    digest = spec.binary_digest or server.measured_digest
    if digest is None:
        raise CatalogGenerationError(f"{spec.label}: the binary could not be measured")
    return Observed(spec, tools, binary_digest=digest,
                    measure_target=spec.measure_target)


def _catalogable(name: str) -> bool:
    """cMCP lower-cases a tool name on the way in, so only a lower-case name can
    be served under the name its server knows it by."""
    return name == name.lower()


def _entry(observed: Observed, tool: dict[str, Any], approved_by: str, now: str) -> dict[str, Any]:
    spec = observed.spec
    name = tool["name"]
    definition = {
        "description": tool.get("description") or "",
        "input_schema": tool.get("inputSchema") or {},
        "output_schema": tool.get("outputSchema"),
    }
    server: dict[str, Any] = {"display_name": spec.name, "transport": spec.transport}
    if spec.url is not None:
        server["url"] = spec.url
        if observed.tls_fingerprint is not None:
            # The expected pin when one was given (the server may present a
            # backup pin mid-rotation); otherwise, or in place of a legacy
            # certificate hash under key-pinned, what it presented.
            server["tls_fingerprint"] = (
                observed.tls_fingerprint
                if observed.legacy_pin or not spec.tls_fingerprint
                else spec.tls_fingerprint
            )
            server["rotation_mode"] = spec.rotation_mode
            if spec.next_tls_fingerprints:
                server["next_tls_fingerprints"] = list(spec.next_tls_fingerprints)
        else:
            # Plain HTTP cannot be pinned; this is the catalog's "no pin" value,
            # which the gateway accepts with a warning (development only).
            server["tls_fingerprint"] = tls_pinning.PLACEHOLDER_FINGERPRINT
    else:
        spawn: dict[str, Any] = {"command": spec.command, "args": list(spec.args),
                                 "binary_digest": observed.binary_digest}
        if observed.measure_target is not None:
            spawn["measure_target"] = observed.measure_target
        server["spawn"] = spawn
    if spec.spiffe_id is not None:
        server["spiffe_id"] = spec.spiffe_id
    decisions = {
        "compliance_domain": spec.compliance_domain,
        "sensitivity_level": spec.sensitivity_level,
        "requires_baa": spec.requires_baa,
        **spec.overrides.get(name, {}),
    }
    return {
        "tool_name": name,
        "server": server,
        "approved_definition": definition,
        "definition_hash": _compute_definition_hash(definition),
        **decisions,
        "added_at": now,
        "approved_by": approved_by,
    }


async def generate(
    specs: list[ServerSpec],
    *,
    approved_by: str,
    interactive: bool = False,
    ask: Ask = input,
    say: Say = print,
    existing: list[dict[str, Any]] | None = None,
    now: str | None = None,
) -> list[dict[str, Any]]:
    """The catalog entries for *specs*.

    Non-interactive, every advertised tool is included and listed for review.
    Interactive, each server is confirmed first (its pin is what first use
    trusts), then each tool: y (yes), n (leave out), a (yes to the rest of this
    server), q (stop; nothing is written). An entry identical to one in
    *existing* keeps its added_at and approved_by, so a re-run diffs cleanly.
    """
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise CatalogGenerationError("approved_by is required: who approves this catalog")
    if existing is not None and not (
            isinstance(existing, list) and all(isinstance(e, dict) for e in existing)):
        raise CatalogGenerationError("the catalog being replaced is not a list of entries")
    stamp = now or datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    kept = {e.get("tool_name"): e for e in existing or []}
    entries: dict[str, dict[str, Any]] = {}
    for spec in specs:
        observed = await observe(spec)
        say(f"\n{spec.name}  {spec.label}")
        if observed.tls_fingerprint is not None:
            how = "verified" if spec.tls_fingerprint else "pinned on first use"
            say(f"  TLS {_what(spec)} {observed.tls_fingerprint}  ({spec.rotation_mode}, {how})")
            if observed.legacy_pin:
                say(f"  note: {spec.tls_fingerprint} is a certificate hash; the key pin "
                    "replaces it")
            elif observed.matched_pin and observed.matched_pin != spec.tls_fingerprint:
                say(f"  note: it presents a backup pin, {observed.matched_pin}")
            for pin in spec.next_tls_fingerprints:
                say(f"  backup pin {pin}")
        elif observed.binary_digest is not None:
            how = "verified" if spec.binary_digest else "pinned on first use"
            target = observed.measure_target or spec.command
            say(f"  binary {target} {observed.binary_digest}  ({how})")
        else:
            say("  plain HTTP: no TLS pin is possible (development only)")
        if interactive and _answer(ask, "  Trust this server?", "ynq") != "y":
            say("  left out")
            continue
        accept_rest = not interactive
        for tool in sorted(observed.tools, key=lambda t: str(t.get("name"))):
            # collect_tools (both transports) refuses a listing with a nameless tool.
            name: str = tool["name"]
            if name in spec.exclude:
                say(f"  - {name}  (excluded in the servers file)")
                continue
            if not _catalogable(name):
                say(f"  - {name}  (left out: cMCP requires lower-case tool names)")
                continue
            if name in entries:
                raise CatalogGenerationError(f"{name} is offered by two servers")
            if not accept_rest:
                choice = _answer(ask, f"  Approve {name}?", "ynaq")
                if choice == "n":
                    say(f"  - {name}  (left out)")
                    continue
                accept_rest = choice == "a"
            entry = _entry(observed, tool, approved_by, stamp)
            before = kept.get(name)
            if before is not None and _same(before, entry):
                entry["added_at"] = before.get("added_at", entry["added_at"])
                entry["approved_by"] = before.get("approved_by", entry["approved_by"])
                say(f"  = {name}  (unchanged)")
            else:
                say(f"  + {name}  {entry['sensitivity_level']}/{entry['compliance_domain']}")
            entries[name] = entry
    return [entries[name] for name in sorted(entries)]


class _Quit(CatalogGenerationError):
    pass


def _answer(ask: Ask, question: str, choices: str) -> str:
    prompt = f"{question} [{'/'.join(choices)}] "
    while True:
        reply = ask(prompt).strip().lower()[:1]
        if reply == "q" and "q" in choices:
            raise _Quit("stopped: nothing was written")
        if reply and reply in choices:
            return reply


def _same(before: dict[str, Any], after: dict[str, Any]) -> bool:
    ignore = ("added_at", "approved_by")
    return {k: v for k, v in before.items() if k not in ignore} == {
        k: v for k, v in after.items() if k not in ignore
    }


def write_catalog(
    entries: list[dict[str, Any]],
    path: str | os.PathLike[str],
    *,
    replace: bool = False,
    extra_sensitivity_levels: frozenset[str] = frozenset(),
    extra_compliance_domains: frozenset[str] = frozenset(),
) -> str:
    """Write *entries* as a catalog, after loading them with the gateway's own
    loader, so what is written is what the gateway accepts. Returns the
    catalog hash."""
    target = pathlib.Path(path)
    if target.exists() and not replace:
        raise CatalogGenerationError(f"{target} exists; pass --replace to overwrite it")
    if not entries:
        raise CatalogGenerationError("no tools were approved; nothing to write")
    text = json.dumps(entries, indent=2) + "\n"
    fd, temporary = tempfile.mkstemp(prefix=".catalog-", suffix=".json", dir=target.parent or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            catalog = load_catalog(
                temporary,
                extra_sensitivity_levels=extra_sensitivity_levels,
                extra_compliance_domains=extra_compliance_domains,
            )
        except CMCPError as exc:
            raise CatalogGenerationError(f"the gateway would refuse this catalog: {exc}") from exc
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return catalog.catalog_hash


@dataclass
class Difference:
    tool_name: str
    #: "changed", "withdrawn", "new", "identity", "unreachable", "rotated" (the
    #: server presents a backup pin) or "legacy-pin" (a key-pinned certificate hash)
    change: str
    detail: str


async def check(
    entries: list[dict[str, Any]],
    specs: list[ServerSpec] | None = None,
    *,
    extra_sensitivity_levels: frozenset[str] = frozenset(),
    extra_compliance_domains: frozenset[str] = frozenset(),
) -> list[Difference]:
    """What the servers in a catalog advertise now, compared with it. Each server
    is asked with its catalog pin enforced.

    The catalog is validated first, as the gateway loads it (a stale
    definition_hash, say, is refused before any server is asked), and a tool's
    drift is judged as the gateway judges it: its approved definition's digest
    against what the server advertises (approved_definition_digest,
    advertised_definition_digest).

    A tool cMCP cannot serve (an upper-case name) is never reported as new, nor
    is one the servers file *specs* excludes: both were left out on purpose.

    Entries are grouped by the identity the gateway enforces for each of them
    (_identity), not by server: two entries for one server with different pins
    are each asked with their own, as the gateway connects for each. Whether a
    tool is new, or excluded, is judged per server (ServerSpec.endpoint), across
    its pins.
    """
    catalog = catalog_from_entries(
        entries,
        extra_sensitivity_levels=extra_sensitivity_levels,
        extra_compliance_domains=extra_compliance_domains,
    )
    excluded = {spec.endpoint: spec.exclude for spec in specs or []}
    by_identity: dict[tuple[Any, ...], tuple[ServerSpec, list[dict[str, Any]]]] = {}
    approved_at: dict[tuple[Any, ...], set[str]] = {}
    for entry in entries:
        spec = _spec_from_entry(entry)
        by_identity.setdefault(_identity(spec), (spec, []))[1].append(entry)
        approved_at.setdefault(spec.endpoint, set()).add(entry["tool_name"])
    identities = Counter(spec.endpoint for spec, _ in by_identity.values())
    differences: list[Difference] = []
    reported_new: set[tuple[tuple[Any, ...], str]] = set()
    for spec, approved in sorted(
            by_identity.values(), key=lambda g: (g[0].label, min(e["tool_name"] for e in g[1]))):
        label, endpoint = spec.label, spec.endpoint
        # A server pinned more than one way: say which entries each finding is about.
        of = "" if identities[endpoint] == 1 else (
            " (for " + ", ".join(sorted(e["tool_name"] for e in approved)) + ")")
        try:
            observed = await observe(spec)
        except ServerIdentityMismatch as exc:
            differences.append(Difference("*", "identity", f"{exc}{of}"))
            continue
        except CatalogGenerationError as exc:
            differences.append(Difference("*", "unreachable", f"{exc}{of}"))
            continue
        if observed.legacy_pin:
            differences.append(Difference(
                "*", "legacy-pin",
                f"{label}{of}: key-pinned, but the pin is a certificate hash; regenerate with "
                f"--replace to pin the key {observed.tls_fingerprint}",
            ))
        elif observed.matched_pin and observed.matched_pin != spec.tls_fingerprint:
            differences.append(Difference(
                "*", "rotated",
                f"{label}{of} now presents its backup pin {observed.matched_pin}: make it "
                "tls_fingerprint and drop the old pin",
            ))
        advertised = {t.get("name"): t for t in observed.tools}
        for entry in sorted(approved, key=lambda e: e["tool_name"]):
            tool = advertised.pop(entry["tool_name"], None)
            if tool is None:
                differences.append(Difference(entry["tool_name"], "withdrawn", label))
                continue
            approved_definition = catalog.entries[entry["tool_name"]].approved_definition
            if approved_definition_digest(approved_definition) != advertised_definition_digest(
                    tool):
                differences.append(Difference(entry["tool_name"], "changed", label))
        for name in sorted(str(n) for n in advertised):
            if (_catalogable(name) and name not in approved_at[endpoint]
                    and name not in excluded.get(endpoint, ())
                    and (endpoint, name) not in reported_new):
                reported_new.add((endpoint, name))
                differences.append(Difference(name, "new", label))
    return differences


def _identity(spec: ServerSpec) -> tuple[Any, ...]:
    """The server identity the gateway enforces for an entry: the fields of
    its connection key (mcp.proxy._server_execution_key)."""
    return (spec.transport, spec.url, spec.tls_fingerprint, spec.rotation_mode,
            spec.next_tls_fingerprints, spec.spiffe_id, spec.command, spec.args,
            spec.measure_target, spec.binary_digest)


def _spec_from_entry(entry: dict[str, Any]) -> ServerSpec:
    server = entry["server"]
    spawn = server.get("spawn") or {}
    return ServerSpec(
        name=server.get("display_name", ""),
        url=server.get("url") or None,
        transport=server.get("transport", "streamable-http"),
        compliance_domain=entry.get("compliance_domain", ""),
        sensitivity_level=entry.get("sensitivity_level", ""),
        requires_baa=bool(entry.get("requires_baa", False)),
        tls_fingerprint=None if server.get("tls_fingerprint") == tls_pinning.PLACEHOLDER_FINGERPRINT
        else server.get("tls_fingerprint") or None,
        rotation_mode=server.get("rotation_mode", "key-pinned"),
        next_tls_fingerprints=tuple(server.get("next_tls_fingerprints", ())),
        spiffe_id=server.get("spiffe_id"),
        command=spawn.get("command"),
        args=tuple(spawn.get("args", ())),
        measure_target=spawn.get("measure_target"),
        binary_digest=spawn.get("binary_digest"),
    )
