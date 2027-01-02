"""`cmcp catalog generate` and `cmcp catalog check`, against real servers: plain
HTTP, HTTPS with a test CA, and stdio."""

from __future__ import annotations

import copy
import dataclasses
import json
import pathlib
import ssl
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from cmcp_runtime.catalog.generate import (
    CatalogGenerationError,
    ServerIdentityMismatch,
    ServerSpec,
    check,
    generate,
    load_servers_file,
    write_catalog,
)
from cmcp_runtime.catalog.loader import load_catalog
from cmcp_runtime.cli import main as cli
from cmcp_runtime.mcp import tls_pinning
from cmcp_runtime.mcp.stdio import measure_executable
from tests.unit.test_tls_pinning import _generate_self_signed_cert

WEATHER = {
    "name": "weather.get",
    "description": "The weather for a city",
    "inputSchema": {"type": "object", "required": ["city"],
                    "properties": {"city": {"type": "string"}}},
    "outputSchema": {"type": "object", "properties": {"forecast": {"type": "string"}}},
}
HISTORY = {"name": "weather.history", "description": "Past weather",
           "inputSchema": {"type": "object"}}
UPPER = {"name": "Weather.Alerts", "description": "Upper case", "inputSchema": {}}
DEBUG = {"name": "weather.debug", "description": "Internal", "inputSchema": {}}


class _Tools(BaseHTTPRequestHandler):
    """Answers tools/list from `tools`, two per page, as an MCP server would."""

    tools: list[dict[str, Any]] = []

    def do_POST(self) -> None:  # noqa: N802
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        start = int((request.get("params") or {}).get("cursor") or 0)
        page = type(self).tools[start:start + 2]
        result: dict[str, Any] = {"tools": page}
        if start + 2 < len(type(self).tools):
            result["nextCursor"] = str(start + 2)
        body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


class _Quiet(HTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        pass


def _serve(handler: type, tls: dict[str, Any] | None = None) -> tuple[str, Any]:
    server = _Quiet(("127.0.0.1", 0), handler)
    scheme = "http"
    if tls is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls["cert_file"], tls["key_file"])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"{scheme}://127.0.0.1:{server.server_port}/mcp", server


@pytest.fixture
def tools_server():
    handler = type("Handler", (_Tools,), {"tools": [WEATHER, HISTORY, UPPER, DEBUG]})
    url, server = _serve(handler)
    yield url, handler
    server.shutdown()


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    key_pem, cert_pem, cert_der = _generate_self_signed_cert()
    directory = tmp_path_factory.mktemp("catalog-tls")
    (directory / "key.pem").write_bytes(key_pem)
    (directory / "cert.pem").write_bytes(cert_pem)
    return {"key_file": str(directory / "key.pem"), "cert_file": str(directory / "cert.pem"),
            "fingerprint": tls_pinning.fingerprint_from_der(cert_der),
            "key_pin": tls_pinning.key_fingerprint_from_der(cert_der)}


@pytest.fixture
def tls_server(tls, monkeypatch):
    """An HTTPS tools server whose certificate the CA check trusts (it stays on)."""
    monkeypatch.setattr(tls_pinning, "default_ssl_context",
                        lambda: ssl.create_default_context(cafile=tls["cert_file"]))
    handler = type("Handler", (_Tools,), {"tools": [WEATHER]})
    url, server = _serve(handler, tls)
    yield url, handler
    server.shutdown()


STDIO_SERVER = textwrap.dedent("""
    import json, sys
    TOOLS = [{"name": "files.read", "description": "Read a file",
              "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
    for line in sys.stdin:
        req = json.loads(line)
        if "id" not in req:
            continue
        if req.get("method") == "tools/list":
            result = {"tools": TOOLS}
        elif req.get("method") == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "files", "version": "0"}}
        else:
            result = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}) + "\\n")
        sys.stdout.flush()
""")


@pytest.fixture
def stdio_script(tmp_path):
    path = tmp_path / "files_server.py"
    path.write_text(STDIO_SERVER, encoding="utf-8")
    return str(path)


def _spec(url: str | None = None, **changes: Any) -> ServerSpec:
    base: dict[str, Any] = {
        "name": "Weather", "url": url, "transport": "streamable-http",
        "compliance_domain": "internal", "sensitivity_level": "public", "requires_baa": False,
    }
    base.update(changes)
    return ServerSpec(**base)


def _stdio(script: str, **changes: Any) -> ServerSpec:
    return _spec(name="Files", url=None, transport="stdio", command=sys.executable,
                 args=(script,), measure_target=script, **changes)


async def _generate(*specs: ServerSpec, **kwargs: Any) -> list[dict[str, Any]]:
    kwargs.setdefault("approved_by", "alice")
    kwargs.setdefault("say", lambda _line: None)
    kwargs.setdefault("now", "2026-11-21T00:00:00Z")
    return await generate(list(specs), **kwargs)


# ── The servers file ──────────────────────────────────────────────────────────


GOOD = """
servers:
  - name: Weather
    url: https://weather.example.com/mcp
    compliance_domain: internal
    sensitivity_level: public
    requires_baa: false
    exclude: [weather.debug]
    tools:
      weather.history: {sensitivity_level: confidential}
  - name: Files
    command: npx
    args: [-y, server-filesystem, /data]
    compliance_domain: internal
    sensitivity_level: confidential
    requires_baa: false
"""


def test_a_servers_file_is_read(tmp_path):
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD)
    weather, files = load_servers_file(path)
    assert weather.url == "https://weather.example.com/mcp" and weather.transport == "streamable-http"
    assert weather.exclude == {"weather.debug"}
    assert weather.overrides == {"weather.history": {"sensitivity_level": "confidential"}}
    assert files.transport == "stdio" and files.args == ("-y", "server-filesystem", "/data")


@pytest.mark.parametrize(
    "change, message",
    [
        (("    requires_baa: false\n    exclude", "    exclude"), "requires_baa is required"),
        (("sensitivity_level: public", "sensitivity_level: secretish"), "sensitivity_level must be"),
        (("compliance_domain: internal\n    sensitivity_level: public",
          "compliance_domain: nowhere\n    sensitivity_level: public"), "compliance_domain must be"),
        (("    url: https://weather", "    command: x\n    url: https://weather"), "exactly one of"),
        (("    url: https://weather", "    colour: red\n    url: https://weather"), "unknown key"),
        (("{sensitivity_level: confidential}", "{approved_by: bob}"), "can be overridden"),
        (("url: https://weather.example.com/mcp", "url: ftp://weather.example.com/mcp"), "http or https"),
        (("    requires_baa: false\n    exclude", "    tls_fingerprint: md5:x\n    requires_baa: false\n    exclude"),
         "tls_fingerprint must be"),
        (("  - name: Files\n    command: npx", "  - name: Files\n    url: https://weather.example.com/mcp\n    #"),
         "listed twice"),
    ],
)
def test_a_bad_servers_file_is_refused(tmp_path, change, message):
    old, new = change
    assert GOOD.count(old) == 1, old
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace(old, new))
    with pytest.raises(CatalogGenerationError, match=message):
        load_servers_file(path)


@pytest.mark.parametrize("text", ["", "[]", "servers: []", "servers: [1]", "other: 1", "servers: {"])
def test_a_servers_file_must_have_servers(tmp_path, text):
    path = tmp_path / "servers.yaml"
    path.write_text(text)
    with pytest.raises(CatalogGenerationError):
        load_servers_file(path)


def test_the_deployment_vocabulary_extends_the_built_in_one(tmp_path):
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace("sensitivity_level: public", "sensitivity_level: restricted"))
    with pytest.raises(CatalogGenerationError):
        load_servers_file(path)
    assert load_servers_file(path, extra_sensitivity_levels=frozenset({"restricted"}))


# ── Generating ────────────────────────────────────────────────────────────────


async def test_plain_http_lists_every_page_and_applies_the_operators_decisions(tools_server):
    url, _ = tools_server
    lines: list[str] = []
    entries = await _generate(
        _spec(url, exclude=frozenset({"weather.debug"}),
              overrides={"weather.history": {"sensitivity_level": "confidential"}}),
        say=lines.append,
    )
    by_name = {e["tool_name"]: e for e in entries}
    assert list(by_name) == ["weather.get", "weather.history"]  # pages 1 and 2, sorted
    assert by_name["weather.get"]["sensitivity_level"] == "public"
    assert by_name["weather.history"]["sensitivity_level"] == "confidential"
    assert by_name["weather.get"]["server"] == {
        "display_name": "Weather", "transport": "streamable-http", "url": url,
        # plain HTTP cannot be pinned: the catalog's "no pin" value
        "tls_fingerprint": tls_pinning.PLACEHOLDER_FINGERPRINT,
    }
    assert by_name["weather.get"]["approved_definition"] == {
        "description": WEATHER["description"], "input_schema": WEATHER["inputSchema"],
        "output_schema": WEATHER["outputSchema"],
    }
    assert all(e["approved_by"] == "alice" and e["added_at"] == "2026-11-21T00:00:00Z"
               for e in entries)
    text = "\n".join(lines)
    assert "plain HTTP: no TLS pin" in text
    assert "Weather.Alerts  (left out: cMCP requires lower-case tool names)" in text
    assert "weather.debug  (excluded" in text


async def test_https_pins_the_key_it_was_listed_over(tls_server, tls):
    url, _ = tls_server
    lines: list[str] = []
    [entry] = await _generate(_spec(url), say=lines.append)
    assert entry["server"]["tls_fingerprint"] == tls["key_pin"]
    assert entry["server"]["rotation_mode"] == "key-pinned"
    assert "next_tls_fingerprints" not in entry["server"]
    assert "pinned on first use" in "\n".join(lines)


async def test_https_can_pin_the_certificate_instead(tls_server, tls):
    [entry] = await _generate(_spec(tls_server[0], rotation_mode="cert-pinned"))
    assert entry["server"]["tls_fingerprint"] == tls["fingerprint"]
    assert entry["server"]["rotation_mode"] == "cert-pinned"


async def test_https_verifies_an_expected_pin(tls_server, tls):
    url, _ = tls_server
    lines: list[str] = []
    await _generate(_spec(url, tls_fingerprint=tls["key_pin"]), say=lines.append)
    assert "key-pinned, verified)" in "\n".join(lines)
    with pytest.raises(ServerIdentityMismatch, match="not the expected"):
        await _generate(_spec(url, tls_fingerprint="SHA256:" + "B" * 43 + "="))


async def test_https_still_verifies_the_ca(tls, monkeypatch):
    handler = type("Handler", (_Tools,), {"tools": [WEATHER]})
    url, server = _serve(handler, tls)  # no trust for the test CA this time
    try:
        with pytest.raises(CatalogGenerationError, match="TLS connection failed"):
            await _generate(_spec(url))
    finally:
        server.shutdown()


async def test_stdio_pins_the_measured_entrypoint(stdio_script):
    [entry] = await _generate(_stdio(stdio_script))
    spawn = entry["server"]["spawn"]
    assert spawn["binary_digest"] == measure_executable(stdio_script)
    assert spawn["measure_target"] == stdio_script and spawn["args"] == [stdio_script]
    assert entry["tool_name"] == "files.read"


async def test_stdio_refuses_a_binary_other_than_the_expected(stdio_script):
    with pytest.raises(ServerIdentityMismatch):
        await _generate(_stdio(stdio_script, binary_digest="sha256:" + "0" * 64))


async def test_a_tool_offered_by_two_servers_is_refused(tools_server):
    url, _ = tools_server
    with pytest.raises(CatalogGenerationError, match="offered by two servers"):
        await _generate(_spec(url), _spec(url + "?second", name="Again"))


async def test_approved_by_is_required(tools_server):
    with pytest.raises(CatalogGenerationError, match="approved_by"):
        await _generate(_spec(tools_server[0]), approved_by="  ")


async def test_an_unreachable_server_is_an_error():
    with pytest.raises(CatalogGenerationError, match="tools/list failed"):
        await _generate(_spec("http://127.0.0.1:9/mcp"))


# ── Interactive ───────────────────────────────────────────────────────────────


def _answers(*replies: str):
    asked: list[str] = []
    queue = list(replies)

    def ask(question: str) -> str:
        asked.append(question)
        return queue.pop(0)

    return ask, asked


async def test_interactive_confirms_the_server_then_each_tool(tools_server):
    url, _ = tools_server
    ask, asked = _answers("y", "maybe", "y", "n")  # server, then a bad reply is asked again
    entries = await _generate(_spec(url, exclude=frozenset({"weather.debug"})),
                              interactive=True, ask=ask)
    assert [e["tool_name"] for e in entries] == ["weather.get"]
    assert asked[0].startswith("  Trust this server?")
    assert asked[1:] == ["  Approve weather.get? [y/n/a/q] "] * 2 + [
        "  Approve weather.history? [y/n/a/q] "]


async def test_interactive_a_accepts_the_rest_of_the_server(tools_server):
    url, _ = tools_server
    ask, asked = _answers("y", "a")
    entries = await _generate(_spec(url), interactive=True, ask=ask)
    assert [e["tool_name"] for e in entries] == ["weather.debug", "weather.get", "weather.history"]
    assert len(asked) == 2


async def test_interactive_a_server_can_be_left_out(tools_server):
    url, _ = tools_server
    ask, _ = _answers("n")
    assert await _generate(_spec(url), interactive=True, ask=ask) == []


async def test_interactive_q_stops_without_writing(tools_server, tmp_path):
    url, _ = tools_server
    ask, _ = _answers("y", "q")
    with pytest.raises(CatalogGenerationError, match="nothing was written"):
        await _generate(_spec(url), interactive=True, ask=ask)


async def test_without_interactive_nothing_is_asked(tools_server):
    def never(_question: str) -> str:
        raise AssertionError("asked")

    assert await _generate(_spec(tools_server[0]), ask=never)


# ── Writing, and what the gateway makes of it ─────────────────────────────────


async def test_the_written_catalog_is_what_the_gateway_loads(tools_server, stdio_script, tmp_path):
    entries = await _generate(_spec(tools_server[0]), _stdio(stdio_script))
    path = tmp_path / "catalog.json"
    digest = write_catalog(entries, path)
    assert load_catalog(str(path)).catalog_hash == digest
    with pytest.raises(CatalogGenerationError, match="exists"):
        write_catalog(entries, path)
    assert write_catalog(entries, path, replace=True) == digest
    with pytest.raises(CatalogGenerationError, match="no tools"):
        write_catalog([], tmp_path / "empty.json")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["catalog.json", "files_server.py"]


async def test_the_gateways_drift_check_accepts_a_generated_catalog(tools_server, tmp_path):
    from tests.unit.test_mcp_proxy import _make_proxy

    path = tmp_path / "catalog.json"
    write_catalog(await _generate(_spec(tools_server[0])), path)
    catalog = load_catalog(str(path))
    proxy, session, _ = _make_proxy(catalog=catalog)
    for entry in catalog.entries.values():
        assert await proxy._check_upstream_drift(entry) is False
    assert session.catalog_drift is False


async def test_a_rerun_keeps_who_approved_what_did_not_change(tools_server):
    url, handler = tools_server
    first = await _generate(_spec(url), now="2026-01-01T00:00:00Z", approved_by="alice")
    handler.tools = [dict(WEATHER, description="The weather, now with wind"), HISTORY]
    second = await _generate(_spec(url), now="2026-02-01T00:00:00Z", approved_by="bob",
                             existing=first)
    by_name = {e["tool_name"]: e for e in second}
    assert (by_name["weather.history"]["added_at"], by_name["weather.history"]["approved_by"]) == (
        "2026-01-01T00:00:00Z", "alice")
    assert (by_name["weather.get"]["added_at"], by_name["weather.get"]["approved_by"]) == (
        "2026-02-01T00:00:00Z", "bob")


@pytest.mark.parametrize("existing", [{"tool_name": "weather.get"}, ["weather.get"]])
async def test_a_catalog_to_replace_that_is_not_one_is_refused(tools_server, existing):
    with pytest.raises(CatalogGenerationError, match="not a list of entries"):
        await _generate(_spec(tools_server[0]), existing=existing)


async def test_a_kept_entry_without_its_approval_stamp_takes_the_new_one(tools_server):
    first = await _generate(_spec(tools_server[0]), now="2026-01-01T00:00:00Z", approved_by="alice")
    for entry in first:
        del entry["added_at"], entry["approved_by"]
    second = await _generate(_spec(tools_server[0]), now="2026-02-01T00:00:00Z",
                             approved_by="bob", existing=first)
    assert {(e["added_at"], e["approved_by"]) for e in second} == {("2026-02-01T00:00:00Z", "bob")}


# ── Checking ──────────────────────────────────────────────────────────────────


async def test_check_finds_nothing_when_nothing_changed(tools_server, tls_server, stdio_script):
    specs = [_spec(tools_server[0], exclude=frozenset({"weather.get"})),
             _spec(tls_server[0], name="Secure"), _stdio(stdio_script)]
    entries = await _generate(*specs)
    assert await check(entries, specs) == []


async def test_check_reports_an_excluded_tool_only_without_the_servers_file(tools_server):
    spec = _spec(tools_server[0], exclude=frozenset({"weather.debug"}))
    entries = await _generate(spec)
    assert [(d.change, d.tool_name) for d in await check(entries)] == [("new", "weather.debug")]
    assert await check(entries, [spec]) == []  # and Weather.Alerts is never "new"


async def test_check_reports_changed_withdrawn_and_new_tools(tools_server):
    url, handler = tools_server
    entries = await _generate(_spec(url))
    handler.tools = [dict(WEATHER, description="Changed"), DEBUG,
                     {"name": "weather.radar", "description": "New", "inputSchema": {}}]
    found = {(d.change, d.tool_name) for d in await check(entries)}
    assert found == {("changed", "weather.get"), ("withdrawn", "weather.history"),
                     ("new", "weather.radar")}


async def test_check_agrees_with_the_gateway_on_a_definition_with_no_output_schema(
        tools_server, tmp_path):
    """The catalog may leave output_schema out; so may the server. Neither is drift,
    for check as for the gateway."""
    from cmcp_runtime.catalog.loader import _compute_definition_hash
    from tests.unit.test_mcp_proxy import _make_proxy

    url, handler = tools_server
    entries = await _generate(_spec(url))
    [history] = [e for e in entries if e["tool_name"] == "weather.history"]
    assert "outputSchema" not in HISTORY
    del history["approved_definition"]["output_schema"]
    history["definition_hash"] = _compute_definition_hash(history["approved_definition"])
    assert await check(entries) == []
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(entries))
    proxy, _, _ = _make_proxy(catalog=load_catalog(str(path)))
    assert await proxy._check_upstream_drift(load_catalog(str(path)).entries["weather.history"]) \
        is False


async def test_check_refuses_a_catalog_the_gateway_would_before_asking_a_server(tools_server):
    from cmcp_runtime.errors import ConfigError

    entries = await _generate(_spec(tools_server[0]))
    entries[0]["approved_definition"]["description"] = "Edited, hash left stale"
    for entry in entries:  # nothing would answer: it must not get that far
        entry["server"]["url"] = "http://127.0.0.1:9/mcp"
    with pytest.raises(ConfigError, match="definition_hash mismatch"):
        await check(entries)


async def test_an_approved_definition_edited_with_its_hash_is_drift(tools_server):
    from cmcp_runtime.catalog.loader import _compute_definition_hash

    entries = await _generate(_spec(tools_server[0]))
    [weather] = [e for e in entries if e["tool_name"] == "weather.get"]
    weather["approved_definition"]["description"] = "Edited in the catalog only"
    weather["definition_hash"] = _compute_definition_hash(weather["approved_definition"])
    assert [(d.change, d.tool_name) for d in await check(entries)] == [("changed", "weather.get")]


def test_cli_check_refuses_a_stale_hash_and_uses_the_configs_vocabulary(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    entry = {"tool_name": "x.y", "server": {"display_name": "X", "url": "http://127.0.0.1:9/mcp",
                                           "tls_fingerprint": tls_pinning.PLACEHOLDER_FINGERPRINT,
                                           "transport": "streamable-http"},
             "approved_definition": {"description": "d", "input_schema": {}},
             "definition_hash": "sha256:" + "0" * 64, "compliance_domain": "internal",
             "requires_baa": False, "sensitivity_level": "public",
             "added_at": "2026-01-01T00:00:00Z", "approved_by": "t"}
    path.write_text(json.dumps([entry]))
    done = CliRunner().invoke(cli, ["catalog", "check", "--catalog", str(path)])
    assert done.exit_code == 1 and "definition_hash mismatch" in done.output
    # A compliance domain only the deployment's config adds: validated with it.
    from cmcp_runtime import cli as cli_module
    from cmcp_runtime.catalog.loader import _compute_definition_hash

    entry["compliance_domain"] = "lab-only"
    entry["definition_hash"] = _compute_definition_hash(entry["approved_definition"])
    path.write_text(json.dumps([entry]))
    config = tmp_path / "cmcp-config.yaml"
    config.write_text("unused: by the stub\n")
    plain = CliRunner().invoke(cli, ["catalog", "check", "--catalog", str(path)])
    assert plain.exit_code == 1 and "compliance_domain" in plain.output
    monkeypatch.setattr(cli_module, "_vocabulary", lambda given: {
        "extra_compliance_domains": frozenset({"lab-only"})} if given else {})
    added = CliRunner().invoke(cli, ["catalog", "check", "--catalog", str(path),
                                     "--config", str(config)])
    assert added.exit_code == 1 and "unreachable" in added.output  # validated, then asked


async def test_check_reports_a_server_that_is_not_the_one_pinned(tls_server, stdio_script):
    entries = await _generate(_spec(tls_server[0]), _stdio(stdio_script))
    tampered = copy.deepcopy(entries)
    for entry in tampered:
        if "tls_fingerprint" in entry["server"]:
            entry["server"]["tls_fingerprint"] = "SHA256:" + "B" * 43 + "="
        else:
            entry["server"]["spawn"]["binary_digest"] = "sha256:" + "0" * 64
    assert sorted(d.change for d in await check(tampered)) == ["identity", "identity"]


async def test_check_reports_an_unreachable_server(tools_server):
    entries = await _generate(_spec(tools_server[0]))
    for entry in entries:
        entry["server"]["url"] = "http://127.0.0.1:9/mcp"
    assert {d.change for d in await check(entries)} == {"unreachable"}


# ── The command line ──────────────────────────────────────────────────────────


def _servers_file(tmp_path, url: str) -> str:
    path = tmp_path / "servers.yaml"
    path.write_text(f"""
servers:
  - name: Weather
    url: {url}
    compliance_domain: internal
    sensitivity_level: public
    requires_baa: false
""")
    return str(path)


def test_cli_generate_then_check(tools_server, tmp_path):
    url, handler = tools_server
    out = tmp_path / "catalog.json"
    runner = CliRunner()
    done = runner.invoke(cli, ["catalog", "generate", "--servers", _servers_file(tmp_path, url),
                               "--approved-by", "alice", "--out", str(out)])
    assert done.exit_code == 0, done.output
    assert "Catalog hash: sha256:" in done.output and "CMCP_CATALOG_HASH" in done.output
    assert load_catalog(str(out)).catalog_hash in done.output
    again = runner.invoke(cli, ["catalog", "generate", "--servers", _servers_file(tmp_path, url),
                                "--approved-by", "alice", "--out", str(out)])
    assert again.exit_code == 1 and "--replace" in again.output
    ok = runner.invoke(cli, ["catalog", "check", "--catalog", str(out)])
    assert ok.exit_code == 0 and "matches" in ok.output
    handler.tools = [WEATHER]
    changed = runner.invoke(cli, ["catalog", "check", "--catalog", str(out)])
    assert changed.exit_code == 1 and "withdrawn" in changed.output


def test_cli_interactive_needs_a_terminal(tools_server, tmp_path):
    done = CliRunner().invoke(cli, [
        "catalog", "generate", "--servers", _servers_file(tmp_path, tools_server[0]),
        "--approved-by", "alice", "--out", str(tmp_path / "c.json"), "--interactive",
    ])
    assert done.exit_code == 2 and "needs a terminal" in done.output


def test_cli_reports_a_bad_servers_file(tmp_path):
    path = tmp_path / "servers.yaml"
    path.write_text("servers: [1]")
    done = CliRunner().invoke(cli, ["catalog", "generate", "--servers", str(path),
                                    "--approved-by", "alice"])
    assert done.exit_code == 1 and "must be a mapping" in done.output


def test_cli_check_refuses_what_is_not_a_catalog(tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text('{"not": "a list"}')
    done = CliRunner().invoke(cli, ["catalog", "check", "--catalog", str(path)])
    assert done.exit_code == 1 and "JSON array" in done.output


async def test_the_listing_is_pinned_to_the_certificate_that_was_fingerprinted(
    tls_server, monkeypatch
):
    """Fingerprint and listing must come from one server: if the certificate seen
    first is not the one the listing connection gets, nothing is pinned."""
    from cmcp_runtime.catalog import generate as module

    other = _generate_self_signed_cert()[2]  # another server's certificate
    monkeypatch.setattr(module, "_peer_certificate", lambda host, port: other)
    with pytest.raises(CatalogGenerationError, match="tools/list failed"):
        await _generate(_spec(tls_server[0]))


async def test_nothing_the_gateway_would_refuse_is_written(tools_server, tmp_path):
    [entry, *_] = await _generate(_spec(tools_server[0]))
    entry["sensitivity_level"] = "made-up"
    path = tmp_path / "catalog.json"
    with pytest.raises(CatalogGenerationError):
        write_catalog([entry], path)
    assert list(tmp_path.iterdir()) == []  # neither the catalog nor a temporary file


def test_cli_reports_a_bad_config_instead_of_crashing(tools_server, tmp_path):
    config = tmp_path / "cmcp-config.yaml"
    config.write_text("no_such_key: 1\n")
    done = CliRunner().invoke(cli, [
        "catalog", "generate", "--servers", _servers_file(tmp_path, tools_server[0]),
        "--approved-by", "alice", "--config", str(config),
    ])
    assert done.exit_code == 1 and "Error:" in done.output
    assert not isinstance(done.exception, Exception) or isinstance(done.exception, SystemExit)



# ── Key rotation ──────────────────────────────────────────────────────────────

OTHER_PIN = "SHA256:" + "C" * 43 + "="


async def test_backup_pins_are_written_and_listed(tls_server, tls):
    lines: list[str] = []
    [entry] = await _generate(_spec(tls_server[0], next_tls_fingerprints=(OTHER_PIN,)),
                              say=lines.append)
    assert entry["server"]["next_tls_fingerprints"] == [OTHER_PIN]
    assert f"backup pin {OTHER_PIN}" in "\n".join(lines)


async def test_a_server_presenting_its_backup_pin_keeps_the_configured_one(tls_server, tls):
    """Mid-rotation: the server already uses the next key."""
    lines: list[str] = []
    [entry] = await _generate(
        _spec(tls_server[0], tls_fingerprint=OTHER_PIN, next_tls_fingerprints=(tls["key_pin"],)),
        say=lines.append,
    )
    assert entry["server"]["tls_fingerprint"] == OTHER_PIN
    assert entry["server"]["next_tls_fingerprints"] == [tls["key_pin"]]
    assert "presents a backup pin" in "\n".join(lines)


async def test_a_legacy_certificate_pin_is_replaced_by_the_key_pin(tls_server, tls):
    lines: list[str] = []
    [entry] = await _generate(_spec(tls_server[0], tls_fingerprint=tls["fingerprint"]),
                              say=lines.append)
    assert entry["server"]["tls_fingerprint"] == tls["key_pin"]
    assert "the key pin replaces it" in "\n".join(lines)


async def test_check_reports_a_rotation_to_promote(tls_server, tls):
    [entry] = await _generate(_spec(tls_server[0]))
    entry["server"]["tls_fingerprint"] = OTHER_PIN
    entry["server"]["next_tls_fingerprints"] = [tls["key_pin"]]
    [found] = await check([entry])
    assert found.change == "rotated" and tls["key_pin"] in found.detail


@pytest.mark.parametrize("order", [lambda e: e, lambda e: e[::-1]], ids=["as-written", "reversed"])
async def test_check_asks_with_each_identity_a_server_is_pinned_with(tls_server, order):
    url, handler = tls_server
    handler.tools = [WEATHER, DEBUG]
    entries = await _generate(_spec(url))
    assert await check(order(entries)) == []  # one identity: nothing to report
    for entry in entries:
        if entry["tool_name"] == "weather.get":
            entry["server"]["tls_fingerprint"] = OTHER_PIN  # the gateway refuses this entry
    handler.tools = [WEATHER, dict(DEBUG, description="Changed")]
    found = sorted((d.change, d.tool_name) for d in await check(order(entries)))
    assert found == [("changed", "weather.debug"), ("identity", "*")]
    [identity] = [d for d in await check(order(entries)) if d.change == "identity"]
    assert identity.detail.endswith("(for weather.get)")


async def test_check_reports_no_new_tool_approved_under_the_servers_other_identity(tls_server, tls):
    url, handler = tls_server
    handler.tools = [WEATHER, DEBUG]
    entries = await _generate(_spec(url))
    for entry in entries:
        if entry["tool_name"] == "weather.get":  # pinned for a rotation, the other is not
            entry["server"]["tls_fingerprint"] = OTHER_PIN
            entry["server"]["next_tls_fingerprints"] = [tls["key_pin"]]
    [found] = await check(entries)
    assert found.change == "rotated" and found.detail.startswith(f"{url} (for weather.get) ")


ARGV_SERVER = STDIO_SERVER.replace(
    "\nfor line in sys.stdin:\n",
    # ["x y"] serves files.extra; ["x", "y"] serves files.read and files.extra.
    "\nEXTRA = dict(TOOLS[0], name='files.extra')\n"
    "TOOLS = [EXTRA] if sys.argv[1:] == ['x y'] else TOOLS + [EXTRA]\n"
    "for line in sys.stdin:\n",
)
assert ARGV_SERVER != STDIO_SERVER


@pytest.fixture
def two_argv_servers(tmp_path):
    """Two stdio servers whose command lines join to the same text, one argument
    "x y" against two, "x" and "y". files.read is approved for the second, and
    files.extra for the first; the second now advertises files.extra too."""
    script = tmp_path / "argv_server.py"
    script.write_text(ARGV_SERVER, encoding="utf-8")
    one = dataclasses.replace(_stdio(str(script)), args=(str(script), "x y"))
    two = dataclasses.replace(_stdio(str(script)), args=(str(script), "x", "y"))
    assert " ".join(one.args) == " ".join(two.args)  # the same text, joined
    return one, two


def _excluding_extra(spec: ServerSpec) -> ServerSpec:
    return dataclasses.replace(spec, exclude=frozenset({"files.extra"}))


async def test_check_reports_a_new_tool_of_a_server_whose_command_line_reads_like_anothers(
        two_argv_servers):
    one, two = two_argv_servers
    [extra] = await _generate(one)
    [read] = await _generate(_excluding_extra(two))
    assert extra["tool_name"] == "files.extra" and read["tool_name"] == "files.read"
    [found] = await check([extra, read])
    assert (found.change, found.tool_name, found.detail) == ("new", "files.extra", two.label)


async def test_an_exclusion_applies_only_to_the_server_it_is_written_for(two_argv_servers):
    one, two = two_argv_servers
    entries = [*await _generate(one), *await _generate(_excluding_extra(two))]
    assert await check(entries, [one, _excluding_extra(two)]) == []
    [found] = await check(entries, [_excluding_extra(one), two])
    assert (found.change, found.tool_name, found.detail) == ("new", "files.extra", two.label)


def _command_servers_file(path: pathlib.Path, *argvs: list[str]) -> pathlib.Path:
    path.write_text(yaml.safe_dump({"servers": [
        {"name": f"Files {i}", "command": "mcp-files", "args": args,
         "compliance_domain": "internal", "sensitivity_level": "public", "requires_baa": False}
        for i, args in enumerate(argvs)]}))
    return path


def test_a_servers_file_may_list_servers_whose_command_lines_read_alike(tmp_path):
    one, two = load_servers_file(_command_servers_file(tmp_path / "s.yaml", ["x y"], ["x", "y"]))
    assert (one.label, two.label) == ("mcp-files 'x y'", "mcp-files x y")
    with pytest.raises(CatalogGenerationError, match="listed twice"):
        load_servers_file(_command_servers_file(tmp_path / "s.yaml", ["x", "y"], ["x", "y"]))


async def test_check_reports_a_legacy_pin_and_still_compares_tools(tls_server, tls):
    url, handler = tls_server
    [entry] = await _generate(_spec(url))
    entry["server"]["tls_fingerprint"] = tls["fingerprint"]  # as written before key pinning
    handler.tools = [dict(WEATHER, description="Changed")]
    found = {(d.change, d.tool_name) for d in await check([entry])}
    assert found == {("legacy-pin", "*"), ("changed", "weather.get")}


@pytest.mark.parametrize(
    "extra, message",
    [
        ("    rotation_mode: pinned-somehow\n", "rotation_mode must be"),
        ("    next_tls_fingerprints: [md5]\n", "next_tls_fingerprints must be"),
        ("    next_tls_fingerprints: [" + ", ".join(["SHA256:" + c * 43 + "=" for c in "CDEFG"]) + "]\n",
         "next_tls_fingerprints must be"),
        ("    tls_fingerprint: SHA256:" + "C" * 43 + "=\n    next_tls_fingerprints: [SHA256:"
         + "C" * 43 + "=]\n", "repeats tls_fingerprint"),
        # The same pins, apart only in base64 padding: as the gateway compares them.
        ("    tls_fingerprint: SHA256:" + "C" * 43 + "\n    next_tls_fingerprints: [SHA256:"
         + "C" * 43 + "=]\n", "repeats tls_fingerprint"),
        ("    next_tls_fingerprints: [SHA256:" + "D" * 43 + "=, SHA256:" + "D" * 43 + "]\n",
         "next_tls_fingerprints must be"),
    ],
)
def test_bad_pin_settings_are_refused(tmp_path, extra, message):
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace("    exclude: [weather.debug]\n", extra + "    exclude: [weather.debug]\n"))
    with pytest.raises(CatalogGenerationError, match=message):
        load_servers_file(path)


def test_plain_http_takes_no_backup_pins(tmp_path):
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace("url: https://weather.example.com/mcp\n",
                                 "url: http://weather.example.com/mcp\n    next_tls_fingerprints: "
                                 "[SHA256:" + "D" * 43 + "=]\n"))
    with pytest.raises(CatalogGenerationError, match="plain http cannot be pinned"):
        load_servers_file(path)


def test_a_stdio_server_takes_no_tls_pin(tmp_path):
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace("    command: npx\n", "    command: npx\n    rotation_mode: key-pinned\n"))
    with pytest.raises(CatalogGenerationError, match="no TLS pin"):
        load_servers_file(path)


def test_pins_from_a_certificate_a_request_or_a_public_key(tls):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.x509.oid import NameOID

    from cmcp_runtime.catalog.generate import pins_from_pem

    cert_pem = pathlib.Path(tls["cert_file"]).read_bytes()
    assert pins_from_pem(cert_pem) == {"key-pinned": tls["key_pin"], "cert-pinned": tls["fingerprint"]}
    key = load_pem_private_key(pathlib.Path(tls["key_file"]).read_bytes(), password=None)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "next")]))
           .sign(key, hashes.SHA256()))
    assert pins_from_pem(csr.public_bytes(serialization.Encoding.PEM)) == {"key-pinned": tls["key_pin"]}
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    assert pins_from_pem(public) == {"key-pinned": tls["key_pin"]}
    with pytest.raises(CatalogGenerationError, match="not a PEM"):
        pins_from_pem(b"not pem")


def test_a_certificate_is_pinned_as_the_gateway_reads_it():
    """A certificate a strict parser refuses (an encoded default) gets the pin the
    gateway computes from its bytes; one whose bytes cannot be read is refused."""
    import ssl

    from cryptography.hazmat.primitives.asymmetric import ec

    from cmcp_runtime.catalog.generate import pins_from_pem
    from cmcp_runtime.mcp import tls_pinning
    from tests.unit.test_tls_key_pinning import _cert, _explicit_default, _resigned

    der = _resigned(_cert(ec.generate_private_key(ec.SECP256R1())), _explicit_default)
    pem = ssl.DER_cert_to_PEM_cert(der).encode()
    assert pins_from_pem(pem + pem) == {  # a chain: its first certificate
        "key-pinned": tls_pinning.key_fingerprint_from_der(der),
        "cert-pinned": tls_pinning.fingerprint_from_der(der)}
    broken = b"-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n"
    with pytest.raises(CatalogGenerationError, match="not a readable certificate"):
        pins_from_pem(broken)


def test_cli_pin(tls, tmp_path):
    done = CliRunner().invoke(cli, ["catalog", "pin", tls["cert_file"]])
    assert done.exit_code == 0
    assert f"key-pinned:   {tls['key_pin']}" in done.output
    assert f"cert-pinned:  {tls['fingerprint']}" in done.output
    junk = tmp_path / "junk.pem"
    junk.write_text("nope")
    bad = CliRunner().invoke(cli, ["catalog", "pin", str(junk)])
    assert bad.exit_code == 1 and "not a PEM" in bad.output


# ── Every refusal of a servers file, and how observing can fail ───────────────


@pytest.mark.parametrize(
    "old, new, message",
    [
        ("  - name: Weather\n", "  - name: ''\n", "name must be a non-empty string"),
        ("    url: https://weather.example.com/mcp\n",
         "    url: https://weather.example.com/mcp\n    transport: stdio\n",
         "transport must be streamable-http or http-sse"),
        ("    command: npx\n", "    command: npx\n    transport: streamable-http\n",
         "a command server's transport is stdio"),
        ("    args: [-y, server-filesystem, /data]\n", "    args: -y\n",
         "args must be a list of strings"),
        ("    command: npx\n", "    command: npx\n    binary_digest: md5:abc\n",
         "binary_digest must be sha256"),
        ("    url: https://weather.example.com/mcp\n",
         "    url: https://weather.example.com/mcp\n    spiffe_id: http://x\n",
         "spiffe_id must start with spiffe://"),
        ("    exclude: [weather.debug]\n", "    exclude: weather.debug\n",
         "exclude must be a list of tool names"),
        ("    tools:\n      weather.history: {sensitivity_level: confidential}\n",
         "    tools: [weather.history]\n", "tools must map a tool name to overrides"),
        ("      weather.history: {sensitivity_level: confidential}\n",
         "      weather.history: 5\n", "weather.history must be a mapping"),
        ("    requires_baa: false\n    exclude", "    requires_baa: maybe\n    exclude",
         "requires_baa must be true or false"),
    ],
)
def test_each_refusal_of_a_servers_file(tmp_path, old, new, message):
    assert GOOD.count(old) == 1, old
    path = tmp_path / "servers.yaml"
    path.write_text(GOOD.replace(old, new))
    with pytest.raises(CatalogGenerationError, match=message):
        load_servers_file(path)


async def test_a_listing_refused_by_the_reader_keeps_its_reason(tools_server, monkeypatch):
    from cmcp_runtime.catalog import generate as module

    async def refuse(fetch_page):
        raise CatalogGenerationError("the listing is too large")

    monkeypatch.setattr(module, "collect_tools", refuse)
    with pytest.raises(CatalogGenerationError, match="^the listing is too large$"):
        await module.observe(_spec(tools_server[0]))


def test_a_tls_server_that_presents_no_certificate_is_refused(monkeypatch):
    from cmcp_runtime.catalog import generate as module

    class _Socket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def getpeercert(self, binary_form=False):
            return None

    class _Context:
        def wrap_socket(self, raw, server_hostname=None):
            return _Socket()

    monkeypatch.setattr(module.socket, "create_connection", lambda *a, **k: _Socket())
    monkeypatch.setattr(tls_pinning, "default_ssl_context", lambda: _Context())
    with pytest.raises(CatalogGenerationError, match="no peer certificate"):
        module._peer_certificate("tools.example.com", 443)


class _FakeStdio:
    """A stdio server that fails as told: on start, by answering nothing, or
    unmeasured."""

    fail = "start"

    def __init__(self, spawn, **_kw):
        self.measured_digest = None if self.fail == "unmeasured" else "sha256:" + "a" * 64

    async def start(self):
        if self.fail == "start":
            raise OSError("no such program")

    async def list_tools(self):
        return None if self.fail == "silent" else [{"name": "x.y", "inputSchema": {}}]

    async def close(self):
        pass


@pytest.mark.parametrize("fail, message", [
    ("start", "could not start or list: no such program"),
    ("silent", "did not answer tools/list"),
    ("unmeasured", "the binary could not be measured"),
])
async def test_a_stdio_server_that_cannot_be_observed(stdio_script, monkeypatch, fail, message):
    from cmcp_runtime.catalog import generate as module

    monkeypatch.setattr(module, "StdioServer", type("Fake", (_FakeStdio,), {"fail": fail}))
    with pytest.raises(CatalogGenerationError, match=message):
        await module.observe(_stdio(stdio_script))


async def test_a_spiffe_id_is_written_with_the_server(tools_server):
    [entry, *_] = await _generate(_spec(tools_server[0], spiffe_id="spiffe://example.org/tools"))
    assert entry["server"]["spiffe_id"] == "spiffe://example.org/tools"


async def test_a_tool_without_a_name_is_refused(tools_server):
    url, handler = tools_server
    handler.tools = [WEATHER, {"description": "nameless", "inputSchema": {}}]
    with pytest.raises(CatalogGenerationError, match="invalid tool name"):
        await _generate(_spec(url))
