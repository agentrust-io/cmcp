"""What the official MCP client sees when the gateway refuses a call.

A refusal must reach the client as a tool execution error (``isError``), which
the client hands to the model, and an unknown tool as an MCP protocol error. It
must never look like a broken transport: before this, a policy deny was an HTTP
403, which MCP clients raise as a connection failure and the stdio bridge
flattened to "cMCP gateway returned HTTP 403".
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

import anyio
import httpx
import pytest
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared import exceptions as mcp_exceptions
from tests.unit.test_mcp_proxy import _make_evaluator, _make_proxy

from cmcp_runtime.mcp.server import CMCP_META_KEY, MCPServer

# MCPError in the 2.x SDK, McpError in 1.x; cMCP supports both.
MCPError: Any = getattr(mcp_exceptions, "MCPError", None) or mcp_exceptions.McpError
TOKEN = "refusal-test-token"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _serve(app: Any) -> Iterator[str]:
    """Serve *app* on a free local port; yields its base URL."""
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _gateway(allow: bool) -> Iterator[str]:
    """A real gateway whose policy allows or denies every call to the one catalogued tool."""
    proxy, _, _ = _make_proxy(evaluator=_make_evaluator(allow=allow))
    proxy._catalog.entries["test.tool"].approved_definition.input_schema = {"type": "object"}
    for base in _serve(MCPServer(proxy=proxy, bearer_token=TOKEN).app):
        yield base + "/mcp"


@pytest.fixture
def gateway() -> Iterator[str]:
    yield from _gateway(allow=False)


@pytest.fixture
def allowing_gateway() -> Iterator[str]:
    yield from _gateway(allow=True)


async def _over_http(
    url: str, calls: list[tuple[str, dict[str, Any]]], token: str = TOKEN
) -> list[Any]:
    client = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
    out: list[Any] = []
    async with (
        client,
        streamable_http_client(url, http_client=client) as streams,
        ClientSession(streams[0], streams[1]) as session,
    ):
        await session.initialize()
        for name, arguments in calls:
            try:
                out.append(await session.call_tool(name, arguments))
            except MCPError as exc:
                out.append(exc)
    return out


@pytest.mark.asyncio
async def test_a_denied_call_reaches_the_model_as_a_tool_error(gateway: str) -> None:
    [result] = await _over_http(gateway, [("test.tool", {})])
    dumped = result.model_dump(by_alias=True)
    assert dumped["isError"] is True
    assert [c["text"] for c in dumped["content"]] == ["Refused by policy"]


@pytest.mark.asyncio
async def test_an_unknown_tool_is_a_protocol_error_not_a_transport_failure(gateway: str) -> None:
    [error, after] = await _over_http(gateway, [("no.such.tool", {}), ("test.tool", {})])
    assert isinstance(error, MCPError)
    assert error.error.code == -32602
    # The session survived: a transport failure would have ended it.
    assert after.model_dump(by_alias=True)["isError"] is True


@pytest.mark.asyncio
async def test_the_stdio_bridge_passes_a_refusal_through(gateway: str) -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "from cmcp_runtime.cli import main; main()", "client-bridge",
              "--gateway-url", gateway],
        cwd=os.getcwd(),
        env={**os.environ, "CMCP_BEARER_TOKEN": TOKEN},
    )
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        with anyio.fail_after(30):
            result = await session.call_tool("test.tool", {})
    dumped = result.model_dump(by_alias=True)
    assert dumped["isError"] is True
    assert [c["text"] for c in dumped["content"]] == ["Refused by policy"]


@pytest.mark.asyncio
async def test_ping_and_an_unsupported_method_leave_the_session_usable(gateway: str) -> None:
    """A ping is answered, and a method the gateway does not serve is a JSON-RPC
    error (-32601) with HTTP 200. Before, a ping went unanswered and the method
    got HTTP 404, which the TypeScript SDK raises as a transport error."""
    client = create_mcp_http_client(headers={"Authorization": f"Bearer {TOKEN}"})
    async with (
        client,
        streamable_http_client(gateway, http_client=client) as streams,
        ClientSession(streams[0], streams[1]) as session,
    ):
        await session.initialize()
        await session.send_ping()
        with pytest.raises(MCPError) as caught:
            await session.list_resources()
        assert caught.value.error.code == -32601
        result = await session.call_tool("test.tool", {})
    assert result.model_dump(by_alias=True)["isError"] is True  # same session, still working


def _cmcp(result: Any) -> dict[str, Any]:
    """The gateway's details as an MCP SDK client sees them: under _meta. The
    Python SDK 2.x drops unknown result members, so _cmcp never reaches it."""
    meta: dict[str, Any] = result.model_dump(by_alias=True)["_meta"][CMCP_META_KEY]
    return meta


@pytest.mark.asyncio
async def test_a_refusals_details_reach_an_sdk_client(gateway: str) -> None:
    [result] = await _over_http(gateway, [("test.tool", {})])
    meta = _cmcp(result)
    assert meta["error_code"] == "POLICY_DENY"
    assert isinstance(meta["call_id"], str) and isinstance(meta["audit_entry_hash"], str)


@pytest.mark.asyncio
async def test_a_successful_calls_details_reach_an_sdk_client(allowing_gateway: str) -> None:
    [result] = await _over_http(allowing_gateway, [("test.tool", {})])
    assert result.model_dump(by_alias=True)["isError"] is False
    meta = _cmcp(result)
    assert isinstance(meta["call_id"], str) and isinstance(meta["audit_entry_hash"], str)
    assert "error_code" not in meta


@pytest.mark.asyncio
async def test_a_tools_own_failure_reaches_an_sdk_client_without_an_error_code() -> None:
    """A permitted call whose tool ran and reported failure (MCP isError) is a
    tool error with no error_code: unlike a refusal (the test above), the
    gateway did not stop it."""
    proxy, _, _ = _make_proxy(evaluator=_make_evaluator(allow=True))
    proxy._catalog.entries["test.tool"].approved_definition.input_schema = {"type": "object"}

    async def forward(call_id: str, entry: Any, tool_name: str, arguments: dict[str, Any],
                      finalization: Any = None) -> str:
        # As the HTTP and stdio transports do for a result with isError: true.
        finalization.upstream_is_error = arguments.get("fail", False)
        return "the tool's own text"

    proxy._forward_to_upstream = forward
    for base in _serve(MCPServer(proxy=proxy, bearer_token=TOKEN).app):
        failed, worked = await _over_http(base + "/mcp", [("test.tool", {"fail": True}), ("test.tool", {})])
    for result, is_error in ((failed, True), (worked, False)):
        assert result.model_dump(by_alias=True)["isError"] is is_error
        meta = _cmcp(result)
        assert "error_code" not in meta and isinstance(meta["call_id"], str)


@pytest.mark.asyncio
async def test_a_kill_switch_receipt_reaches_an_sdk_client(tmp_path: Any) -> None:
    from tests.unit.test_kill_switch_durable import _AGENT_ID, _BEARER_TOKEN, _ctx, _operator

    from cmcp_runtime.cli import build_server
    from cmcp_runtime.kill_switch import KillSwitchBlockStore

    for base in _serve(build_server(_ctx(KillSwitchBlockStore(tmp_path / "audit.db"))).app):
        async with httpx.AsyncClient() as http:
            tripped = await http.post(f"{base}/kill-switch/trip", headers=_operator(), json={
                "reason": "test", "authorized_by": "oncall"})
        assert tripped.status_code == 200, tripped.text
        [result] = await _over_http(f"{base}/mcp", [("any.tool", {})], token=_BEARER_TOKEN)
    assert result.model_dump(by_alias=True)["isError"] is True
    meta = _cmcp(result)
    assert meta["error_code"] == "KILL_SWITCH_TRIPPED" and meta["agent_id"] == _AGENT_ID
    assert isinstance(meta["call_id"], str) and isinstance(meta["receipt"], dict)
