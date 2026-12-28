"""MCP 2026-07-28 Streamable HTTP request and response helpers."""

from __future__ import annotations

import base64
import json
import re
from typing import Any

import httpx

from cmcp_runtime import __version__

PROTOCOL_VERSION = "2026-07-28"
_META_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
_META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _header_value(value: str) -> str:
    """Encode a value using MCP's Base64 sentinel when plain ASCII is unsafe."""
    safe = (
        value == value.strip()
        and all(char == "\t" or 0x20 <= ord(char) <= 0x7E for char in value)
        and not (value.startswith("=?base64?") and value.endswith("?="))
    )
    if safe:
        return value
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"=?base64?{encoded}?="


def upstream_is_error(result: Any) -> bool:
    """Whether an MCP tools/call result reports a tool execution error: exactly
    ``"isError": true``, as the MCP schema types it. Shared by the HTTP and
    stdio transports, so both read a result alike."""
    return isinstance(result, dict) and result.get("isError") is True


def request_meta() -> dict[str, Any]:
    """The ``_meta`` every 2026-07-28 request carries in place of the removed
    ``initialize`` handshake: the revision, this client, and its capabilities.
    Shared by the HTTP and stdio transports, so both speak the same revision."""
    return {
        _META_VERSION: PROTOCOL_VERSION,
        _META_CLIENT_INFO: {"name": "cmcp-runtime", "version": __version__},
        _META_CLIENT_CAPABILITIES: {},
    }


def build_request(
    request_id: str,
    method: str,
    params: dict[str, Any],
    *,
    name: str | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Build a modern stateless MCP request and its mirrored HTTP headers."""
    body_params = dict(params)
    body_params["_meta"] = request_meta()
    body = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": body_params,
    }
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
        "Mcp-Method": method,
    }
    if name is not None:
        headers["Mcp-Name"] = _header_value(name)
    return body, headers


def parameter_headers(
    input_schema: dict[str, Any], arguments: dict[str, Any]
) -> dict[str, str]:
    """Mirror statically reachable ``x-mcp-header`` tool parameters."""
    headers: dict[str, str] = {}
    seen: set[str] = set()

    def visit(schema: dict[str, Any], value: Any) -> None:
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            return
        instance = value if isinstance(value, dict) else {}
        for property_name, child in properties.items():
            if not isinstance(child, dict):
                continue
            annotation = child.get("x-mcp-header")
            if annotation is not None:
                if (
                    not isinstance(annotation, str)
                    or not _HEADER_TOKEN.fullmatch(annotation)
                    or annotation.lower() in seen
                    or child.get("type") not in ("string", "integer", "boolean")
                ):
                    raise ValueError(f"invalid x-mcp-header annotation: {annotation!r}")
                seen.add(annotation.lower())
                if property_name in instance and instance[property_name] is not None:
                    raw = instance[property_name]
                    expected = child["type"]
                    if expected == "boolean" and isinstance(raw, bool):
                        rendered = "true" if raw else "false"
                    elif expected == "integer" and isinstance(raw, int) and not isinstance(raw, bool):
                        if abs(raw) > 2**53 - 1:
                            raise ValueError("x-mcp-header integer exceeds JavaScript safe range")
                        rendered = str(raw)
                    elif expected == "string" and isinstance(raw, str):
                        rendered = raw
                    else:
                        raise ValueError(
                            f"x-mcp-header value for {property_name!r} does not match {expected}"
                        )
                    headers[f"Mcp-Param-{annotation}"] = _header_value(rendered)
            visit(child, instance.get(property_name))

    visit(input_schema, arguments)
    return headers


def _matches_response_id(body: dict[str, Any], request_id: str) -> bool:
    # This gateway sends string IDs. JSON numbers, booleans and null must not
    # become a matching string through coercion in either response format.
    response_id = body.get("id")
    return isinstance(response_id, str) and response_id == request_id


def parse_response(response: httpx.Response, request_id: str) -> dict[str, Any]:
    """Parse a JSON or request-scoped SSE response and return the final reply."""
    media_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type == "application/json":
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("MCP JSON response is not an object")
        if not _matches_response_id(body, request_id):
            raise ValueError("MCP JSON response ID does not match request")
        return body
    if media_type != "text/event-stream":
        raise ValueError(f"unsupported MCP response content type: {media_type or 'missing'}")

    data_lines: list[str] = []
    for line in response.text.splitlines() + [""]:
        if line == "":
            if data_lines:
                event = json.loads("\n".join(data_lines))
                data_lines.clear()
                if (
                    isinstance(event, dict)
                    and _matches_response_id(event, request_id)
                    and ("result" in event or "error" in event)
                ):
                    return event
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            data_lines.append(value[1:] if value.startswith(" ") else value)
    raise ValueError("MCP SSE stream ended without a matching final response")
