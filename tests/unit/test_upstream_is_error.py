"""A tool that runs and reports failure (MCP ``isError: true``) is not a success.

The gateway forwards its content unchanged, but the caller sees the flag, and
the audit records it with the call.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from starlette.testclient import TestClient

from cmcp_runtime.audit.chain import AuditChain
from cmcp_runtime.catalog.loader import (
    ApprovedDefinition,
    CatalogEntry,
    ServerIdentity,
    ToolCatalog,
)
from cmcp_runtime.config import AttestationConfig, Config, EnforcementMode
from cmcp_runtime.mcp.proxy import CallResult, _CallFinalizationState
from cmcp_runtime.mcp.streamable_http import upstream_is_error
from cmcp_runtime.policy.evaluator import PolicyDecision, PolicyEvaluator
from cmcp_runtime.session.state import SessionState
from tests.unit.conftest import wire_mock_gateway

#: tool name -> the tools/call result the test server returns for it.
RESULTS = {
    "weather.ok": {"content": [{"type": "text", "text": "8.1 °C, light rain"}]},
    "weather.broken": {"content": [{"type": "text", "text": "No place called 'Atlantis' was found."}],
                       "isError": True},
    "weather.stringy": {"content": [{"type": "text", "text": "x"}], "isError": "true"},
    "weather.false": {"content": [{"type": "text", "text": "x"}], "isError": False},
}


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        body = json.dumps({"jsonrpc": "2.0", "id": request["id"],
                           "result": RESULTS[request["params"]["name"]]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def upstream():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/mcp"
    server.shutdown()


def _entry(name: str, url: str) -> CatalogEntry:
    return CatalogEntry(
        tool_name=name,
        server=ServerIdentity(display_name="Weather", url=url, tls_fingerprint="SHA256:" + "A" * 43 + "=",
                              spiffe_id=None, transport="http-sse", rotation_mode="key-pinned"),
        approved_definition=ApprovedDefinition(description="weather", input_schema={"type": "object"},
                                               output_schema=None),
        definition_hash="sha256:" + "0" * 64, compliance_domain="public", requires_baa=False,
        sensitivity_level="public", added_at="2026-11-22T00:00:00Z", approved_by="test",
    )


def _proxy(url: str):
    """A proxy whose forwarding is real: calls reach the test server."""
    from cmcp_runtime.mcp.proxy import CMCPProxy

    evaluator = MagicMock(spec=PolicyEvaluator)
    evaluator.evaluate.return_value = PolicyDecision(
        allowed=True, enforcement_mode=EnforcementMode.ENFORCING, rule_matched=None, advice={},
        evaluation_ms=0.1, would_have_denied=False)
    evaluator.bundle_hash = "sha256:" + "0" * 64
    evaluator.enforcement_mode = EnforcementMode.ENFORCING
    catalog = ToolCatalog(entries={n: _entry(n, url) for n in RESULTS}, catalog_hash="sha256:" + "1" * 64)
    config = Config(attestation=AttestationConfig(enforcement_mode=EnforcementMode.ENFORCING))
    chain = AuditChain("sess-1")
    with patch("cmcp_runtime.mcp.proxy.MCPGateway"), patch("cmcp_runtime.mcp.proxy.MCPResponseScanner"):
        proxy = CMCPProxy(catalog, evaluator, SessionState(session_id="sess-1"), chain, config)
        wire_mock_gateway(proxy)
    del proxy._forward_to_upstream  # the real one, not the mock
    return proxy, chain


def test_only_a_true_is_error_counts():
    assert upstream_is_error({"isError": True}) is True
    for result in ({"isError": "true"}, {"isError": 1}, {"isError": False}, {}, None, [], "isError"):
        assert upstream_is_error(result) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("tool, expected", [
    ("weather.ok", False), ("weather.broken", True), ("weather.stringy", False), ("weather.false", False),
])
async def test_forwarding_reads_the_flag_and_keeps_the_content(upstream, tool, expected):
    proxy, _ = _proxy(upstream)
    state = _CallFinalizationState()
    text = await proxy._forward_to_upstream("c1", _entry(tool, upstream), tool, {}, finalization=state)
    assert text == RESULTS[tool]["content"][0]["text"]
    assert state.upstream_is_error is expected


@pytest.mark.asyncio
async def test_a_failed_tool_is_flagged_in_the_result_and_the_audit(upstream):
    proxy, chain = _proxy(upstream)
    result = await proxy.call_tool("c1", "weather.broken", {"location": "Atlantis"})
    assert result.allowed is True  # the call was permitted and ran
    assert result.upstream_is_error is True
    entry = [e for e in chain.entries if e.entry_type == "tool_call"][-1]
    assert entry.detail == {"upstream_is_error": True}


@pytest.mark.asyncio
async def test_a_working_tool_is_not_flagged(upstream):
    proxy, chain = _proxy(upstream)
    result = await proxy.call_tool("c1", "weather.ok", {"location": "Paris"})
    assert result.upstream_is_error is False
    entry = [e for e in chain.entries if e.entry_type == "tool_call"][-1]
    assert entry.detail is None


def _server(result):
    from cmcp_runtime.mcp.server import MCPServer

    proxy = MagicMock()
    proxy._catalog = MagicMock()
    proxy._catalog.entries = {}
    proxy.call_tool = AsyncMock(return_value=result)
    with patch("cmcp_runtime.mcp.server.StatelessKernel"):
        return TestClient(MCPServer(proxy).app, raise_server_exceptions=False)


def _call(client):
    return client.post("/mcp", json={"jsonrpc": "2.0", "method": "tools/call", "id": 1,
                                     "params": {"name": "weather.broken", "arguments": {}}})


@pytest.mark.parametrize("flag, shown", [(True, True), (False, False)])
def test_the_caller_sees_is_error_as_mcp_reports_it(flag, shown):
    result = CallResult(call_id="c1", tool_name="weather.broken", allowed=True, would_have_denied=False,
                        response="No place called 'Atlantis' was found.", deny_reason=None, latency_us=5,
                        audit_entry_hash="sha256:" + "0" * 64, upstream_is_error=flag)
    reply = _call(_server(result))
    assert reply.status_code == 200
    body = reply.json()["result"]
    assert body["content"] == [{"type": "text", "text": "No place called 'Atlantis' was found."}]
    assert ("isError" in body) is shown and body.get("isError", True) is True


def test_only_a_real_flag_marks_the_reply():
    """A result without a real boolean flag (as from an older caller) is not an error."""
    loose = MagicMock(allowed=True, deny_reason=None, response="ok", audit_entry_hash="sha256:" + "0" * 64,
                      would_have_denied=False, latency_us=1)
    assert "isError" not in _call(_server(loose)).json()["result"]


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", [True, False])
async def test_the_stdio_path_reads_the_flag_too(upstream, flag):
    proxy, _ = _proxy(upstream)
    entry = MagicMock()
    entry.server.is_stdio = True
    stdio = MagicMock()
    stdio.call_with_flag = AsyncMock(return_value=("it failed", flag))
    proxy._stdio_for = AsyncMock(return_value=stdio)
    proxy._check_provenance = AsyncMock(return_value=MagicMock(meets=lambda _required: True))
    state = _CallFinalizationState()
    assert await proxy._forward_to_upstream("c1", entry, "broken", {}, finalization=state) == "it failed"
    assert state.upstream_is_error is flag
