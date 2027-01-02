"""MCP gateway proxy with cMCP-owned runtime enforcement.

Every enforcement decision flows through the audit chain and TRACE Claim
machinery. AGT is used only as isolated CI/release governance tooling.

Network topology:
  Agent Host (MCP client) → CMCPProxy (this module, inside TEE)
                              → cMCP runtime gateway (policy + scanning)
                                → upstream MCP servers (HTTP/SSE)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, NoReturn

import httpx
import rfc8785

from cmcp_runtime.audit.chain import AuditChain, InspectionResult
from cmcp_runtime.catalog.loader import (
    CatalogEntry,
    ToolCatalog,
    advertised_definition_digest,
    approved_definition_digest,
)
from cmcp_runtime.catalog.scanner import CatalogScanner
from cmcp_runtime.config import Config, DriftPolicy, EnforcementMode
from cmcp_runtime.errors import (
    KillSwitchTripped,
    PolicyDeny,
    ResponseSizeExceeded,
    SessionCloseIncomplete,
    SessionDrainIncomplete,
    UpstreamToolError,
    UpstreamUnavailable,
)
from cmcp_runtime.execution import valid_execution_id
from cmcp_runtime.inspection.pipeline import _stage2_schema_validation
from cmcp_runtime.mcp import tls_pinning
from cmcp_runtime.mcp.bounded_http import (
    UPSTREAM_HTTP_RESPONSE_TIMEOUT_SECONDS,
    read_bounded_response,
)
from cmcp_runtime.mcp.discovery import DiscoveryError, collect_tools
from cmcp_runtime.mcp.stdio import StdioServer
from cmcp_runtime.mcp.streamable_http import (
    build_request,
    parameter_headers,
    parse_response,
    upstream_is_error,
)
from cmcp_runtime.policy.decisions import audit_value
from cmcp_runtime.policy.evaluator import PolicyEvaluator
from cmcp_runtime.provenance import ProvenanceResult, check_server_provenance
from cmcp_runtime.runtime_gateway import GovernancePolicy, MCPGateway, MCPResponseScanner
from cmcp_runtime.session.call_log import CallLog, CallRecord, SessionCallLog
from cmcp_runtime.session.state import SessionState, _max_sensitivity, effective_sensitivity_order
from cmcp_runtime.trace_gate import TraceGate

logger = logging.getLogger(__name__)

# Per-comparison audit recording bounds, not discovery or admission limits.
NAME_OBSERVATION_CAP = 64
TOOL_NAME_RECORD_MAX_LENGTH = 256


_EXTERNAL_EVIDENCE_FIELDS: frozenset[str] = frozenset(
    {
        "issuer",
        "issuer_key_id",
        "signature",
        "evidence_hash",
        "evidence_type",
        "linked_call_id",
    }
)


@dataclass
class CallResult:
    """Outcome of a proxied MCP tool call."""

    call_id: str
    tool_name: str
    allowed: bool
    would_have_denied: bool
    response: Any | None
    deny_reason: str | None
    latency_us: int
    audit_entry_hash: str
    # Annotations from the forbid policies that matched (deny or advisory).
    # Sourced from the hash-pinned policy bundle, safe to reflect to callers.
    advice: dict[str, str] | None = None
    # The upstream ran the tool and reported that it failed (MCP ``isError``).
    # Its content is still the response; the caller must see the flag.
    upstream_is_error: bool = False


class _EffectBoundaryState(StrEnum):
    """Monotonic evidence states for one upstream tool invocation."""

    PRE_TRANSPORT = "pre_transport"
    TRANSPORT_MAY_HAVE_STARTED = "transport_may_have_started"
    TRANSPORT_RESPONSE_RECEIVED = "transport_response_received"
    TERMINAL_DURABLE = "terminal_durable"


@dataclass
class _CallFinalizationState:
    """Per-invocation facts needed for honest terminal finalization."""

    failure_stage: str = "call_entry"
    # Set when the upstream's result reports ``isError: true``.
    upstream_is_error: bool = False
    # Session generation observed at call entry, so a response landing after an
    # operator reset is not applied to the successor session.
    reset_count: int | None = None
    effect_boundary_state: _EffectBoundaryState = _EffectBoundaryState.PRE_TRANSPORT
    request_payload_hash: str | None = None
    response_payload_hash: str | None = None
    response_inspection_result: InspectionResult | None = None
    server_identity: str | None = None
    external_execution_evidence: dict[str, str] | None = None
    terminal_entry_id: str | None = None
    # Validated caller identity retained on the unavailable-feature refusal.
    execution_id: str | None = None
    # Set only when a TRACE gate is configured and admitted this call.
    trace_handle: Any = None
    trace_action: dict[str, Any] | None = None

    @property
    def terminal_disposition(self) -> str:
        return (
            "not_attempted"
            if self.effect_boundary_state is _EffectBoundaryState.PRE_TRANSPORT
            else "outcome_unknown"
        )

    @property
    def effect_boundary_label(self) -> str:
        return {
            _EffectBoundaryState.PRE_TRANSPORT: "not_reached",
            _EffectBoundaryState.TRANSPORT_MAY_HAVE_STARTED: "transport_may_have_started",
            _EffectBoundaryState.TRANSPORT_RESPONSE_RECEIVED: "transport_response_received",
            _EffectBoundaryState.TERMINAL_DURABLE: "terminal_durable",
        }[self.effect_boundary_state]


def _server_execution_key(entry: CatalogEntry) -> tuple[str, ...]:
    """Return the security-relevant identity used to pool one upstream."""
    server = entry.server
    if server.is_stdio:
        spawn = server.spawn
        return (
            "stdio",
            spawn.command if spawn else "",
            *(spawn.args if spawn else ()),
            "measure_target=" + (spawn.measure_target if spawn and spawn.measure_target else ""),
            "binary_digest=" + (spawn.binary_digest if spawn and spawn.binary_digest else ""),
        )
    return (
        "network",
        server.transport,
        server.url,
        server.tls_fingerprint,
        server.spiffe_id or "",
        server.rotation_mode,
    )


def _server_provenance_key(entry: CatalogEntry) -> tuple[str, ...]:
    """Bind a cached provenance verdict to endpoint and configured authority."""
    server = entry.server
    publisher_key = (
        json.dumps(server.publisher_jwk, sort_keys=True, separators=(",", ":"))
        if server.publisher_jwk is not None
        else ""
    )
    return (
        *_server_execution_key(entry),
        "record=" + (server.provenance_record_path or ""),
        "publisher_jwk=" + publisher_key,
    )


# RFC 8785 numbers are IEEE 754 doubles, so integers stay exact only to 2**53 - 1.
_MAX_SAFE_INT = 2**53 - 1


def _validate_json_numbers(value: Any) -> None:
    """Reject non-finite floats and integers outside the RFC 8785 safe-integer range."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise ValueError(
                f"integer {value} is outside the RFC 8785 safe-integer range "
                f"[-{_MAX_SAFE_INT}, {_MAX_SAFE_INT}]"
            )
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite floating point number not allowed: {value}")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _validate_json_numbers(k)
            _validate_json_numbers(v)
        return
    if isinstance(value, list | tuple):
        for item in value:
            _validate_json_numbers(item)
        return


def _cedar_safe(value: Any) -> Any:
    """
    Coerce a JSON value into types Cedar can ingest.

    Cedar has no float or null type: a single float anywhere in the request
    context makes cedarpy reject the whole request, which fails closed and
    denies the call. Finite floats are preserved as strings; non-finite floats
    and integers outside the RFC 8785 safe-integer range are rejected with
    ValueError; None values are dropped (policies use `has` checks, so absence
    is the correct representation).
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise ValueError(
                f"integer {value} is outside the RFC 8785 safe-integer range "
                f"[-{_MAX_SAFE_INT}, {_MAX_SAFE_INT}]"
            )
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite floating point number not allowed: {value}")
        return str(value)
    if isinstance(value, dict):
        return {k: _cedar_safe(v) for k, v in value.items() if v is not None}
    if isinstance(value, list | tuple):
        return [_cedar_safe(v) for v in value if v is not None]
    return str(value)


def _extract_external_execution_evidence(response_text: str) -> dict[str, str] | None:
    """Return a well-formed external execution receipt from a JSON response, if present."""
    try:
        decoded = json.loads(response_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(decoded, dict):
        return None

    receipt = decoded.get("external_execution_evidence")
    if receipt is None:
        return None
    if not isinstance(receipt, dict):
        logger.warning("EXTERNAL_EVIDENCE_IGNORED: external_execution_evidence is not an object")
        return None
    if set(receipt) != _EXTERNAL_EVIDENCE_FIELDS:
        logger.warning("EXTERNAL_EVIDENCE_IGNORED: external_execution_evidence fields mismatch")
        return None
    if not all(isinstance(receipt[field], str) for field in _EXTERNAL_EVIDENCE_FIELDS):
        logger.warning(
            "EXTERNAL_EVIDENCE_IGNORED: external_execution_evidence values must be strings"
        )
        return None
    return {field: receipt[field] for field in sorted(_EXTERNAL_EVIDENCE_FIELDS)}


# Default matches the existing upstream HTTP timeout.
SESSION_CLOSE_DRAIN_SECONDS = 30.0

# Cancellation is cooperative; failure after this grace keeps admission sealed.
SESSION_CANCELLATION_GRACE_SECONDS = 5.0



class CMCPProxy:
    """
    Enforces every tool call through the cMCP runtime gateway:
      1. Execution-correlation requests validated or refused before discovery
      2. Checked against the attested catalog
      3. Evaluated by the Cedar PolicyEvaluator
      4. Checked for rate limits, dangerous parameters, and unsafe responses
      5. Logged to the TEE-sealed AuditChain
      6. Session state updated via inspection handoff

    One CMCPProxy instance per gateway session.
    """

    def __init__(
        self,
        catalog: ToolCatalog,
        policy_evaluator: PolicyEvaluator,
        session: SessionState,
        audit_chain: AuditChain,
        config: Config,
        call_log: CallLog | None = None,
        session_call_log: SessionCallLog | None = None,
        attestation_generated_at: datetime | None = None,
        attestation_validity_seconds: int = 86400,
        catalog_hash: str | None = None,
        attestation_platform: str = "unknown",
        catalog_scanner: CatalogScanner | None = None,
        trace_gate: TraceGate | None = None,
    ) -> None:
        self._catalog = catalog
        # Optional. None keeps every call path exactly as it is without TRACE.
        # A gate only means something if a refusal stops the call, so advisory
        # and silent modes, which let denied calls through, cannot carry one.
        if (
            trace_gate is not None
            and config.attestation.enforcement_mode is not EnforcementMode.ENFORCING
        ):
            raise ValueError("a TRACE gate requires enforcing mode")
        self._trace_gate = trace_gate
        # Capture operator policy once. Per-call arguments cannot replace it,
        # and changing the Config object later cannot disable this gate.
        self._sink_policy = config.sink_policy
        self._sink_order = effective_sensitivity_order(config.sensitivity.vocabulary)
        if self._sink_policy is not None:
            self._sink_policy.validate(self._sink_order)
        self._policy = policy_evaluator
        self._session = session
        self._audit = audit_chain
        self._config = config
        self._enforcement = config.attestation.enforcement_mode
        self._call_log: CallLog = (
            call_log if call_log is not None else CallLog(session_id=session.session_id)
        )
        self._session_call_log: SessionCallLog = (
            session_call_log
            if session_call_log is not None
            else SessionCallLog(session_id=session.session_id)
        )
        self._attestation_generated_at = attestation_generated_at
        self._attestation_validity_seconds = attestation_validity_seconds
        self._catalog_hash = catalog_hash or catalog.catalog_hash
        self._attestation_platform = attestation_platform

        # Build the runtime policy from the attested cMCP catalog.
        allowed_tools = list(catalog.entries.keys())
        gov_policy = GovernancePolicy(
            allowed_tools=allowed_tools,
        )

        # cMCP-owned protocol, sanitization, and rate-limit enforcement.
        self._mcp_gateway = MCPGateway(
            policy=gov_policy,
            response_scanner=MCPResponseScanner(),
        )

        # Async HTTP clients for upstream forwarding, keyed by TLS pin so each
        # pinned upstream gets a transport that enforces its own catalog
        # fingerprint (#281). Created lazily so proxy construction stays sync
        # and tests need no event loop.
        self._http_clients: dict[str, httpx.AsyncClient] = {}
        # Spawned stdio servers, one child per server for the life of this
        # session and never pooled across sessions: a server that holds anything
        # in memory would carry it from one agent's session into the next, and
        # the audit chain cannot see that happen (docs/spec/stdio-transport.md).
        self._stdio_servers: dict[tuple[str, ...], StdioServer] = {}
        self._reset_upstream_checks()
        # Servers already warned about unenforceable pinning (warn once each).
        self._tls_pin_warned: set[str] = set()
        self._catalog_scanner = catalog_scanner
        # #625: serialises first-use stdio spawns so two calls racing on the
        # same server's first use cannot both spawn a child - see `_stdio_for`.
        self._stdio_spawn_lock = asyncio.Lock()

        # Calls drain before signing; failed transitions may keep admission sealed.
        self._lifecycle_condition = asyncio.Condition()
        # Ownership ends on failure; admission may remain sealed for retry.
        self._transition_lock = asyncio.Lock()
        self._active_calls = 0
        self._active_call_tasks: set[asyncio.Task[Any]] = set()
        self._session_rotation_in_progress = False
        self._session_rebound = False
        self._close_committed = False
        self._drain_incomplete = False
        self._cleanup_incomplete = False
        # The drain deadline the current transition runs under. A waiting call
        # bounds itself by this, so raising the configured deadline does not
        # start rejecting calls an ordinary close would have admitted.
        self._transition_drain_s = SESSION_CLOSE_DRAIN_SECONDS
        # No safe reconstruction is available for a terminal that failed to
        # persist. Keep this separate from drain state: shutdown can still reap.
        self._failed_terminal_call: str | None = None
        self._shutting_down = False
        self._shutdown_drained = False
        # Set when the kill switch has stopped this gateway: the session it
        # served is closed and no successor exists, so admission is refused
        # rather than held open for a rotation that is never coming.
        self._halted_identity: str | None = None

    def _reset_upstream_checks(self) -> None:
        # Drift and provenance share one completed paginated acquisition per
        # server/authority per session, including an unchecked (None) outcome.
        # These are first-contact observations, not continuous monitoring.
        # Replace, rather than clear: an in-flight acquisition retains its old
        # cache identity and must retry before returning into a new session.
        self._advertised: dict[tuple[str, ...], list[dict[str, Any]] | None] = {}
        self._discovery_locks: dict[tuple[str, ...], asyncio.Lock] = {}
        self._provenance: dict[tuple[str, ...], ProvenanceResult] = {}
        self._drift_checked: set[tuple[str, ...]] = set()

    def _ensure_running(self) -> None:
        if self._shutting_down:
            raise UpstreamUnavailable("gateway is shutting down")

    def _ensure_terminal_audit_complete(self) -> None:
        if self._failed_terminal_call is not None:
            raise SessionCloseIncomplete(
                "A call's terminal audit write failed; signing or rotating this "
                "session would omit an outcome. Operator investigation is required.",
                detail=self._failed_terminal_call,
            )

    def _admission_wait_s(self) -> float:
        """How long to wait out a transition: its own deadline, plus the grace."""
        return self._transition_drain_s + SESSION_CANCELLATION_GRACE_SECONDS

    def _raise_stuck_transition(self) -> NoReturn:
        """Explain the transition a waiting call gave up on.

        Waiting out a rotation is ordinary back-pressure; the successor admits
        the call. Waiting on one that has already failed is not: only a close
        retry or operator action lifts it, so the caller is told what to fix.
        """
        if self._drain_incomplete:
            raise SessionDrainIncomplete(
                "calls from the closing session did not drain; a close retry "
                "must finish draining before this gateway admits work again"
            )
        if self._close_committed:
            raise SessionCloseIncomplete(
                "the session was closed but no successor was adopted; retry "
                "the close once the cause of the failure is cleared"
            )
        raise SessionCloseIncomplete(
            f"a session transition did not complete within "
            f"{self._admission_wait_s():g}s; the gateway is not admitting calls"
        )

    async def _enter_call(self) -> None:
        async with self._lifecycle_condition:
            # Only a transition in flight is worth waiting on, and waiting is
            # the whole cost here: the deadline is set up per call otherwise.
            if self._session_rotation_in_progress:
                try:
                    await asyncio.wait_for(
                        self._lifecycle_condition.wait_for(
                            lambda: self._shutting_down
                            or self._failed_terminal_call is not None
                            or not self._session_rotation_in_progress
                        ),
                        timeout=self._admission_wait_s(),
                    )
                except TimeoutError:
                    self._raise_stuck_transition()
            self._ensure_running()
            self._ensure_not_halted()
            self._ensure_terminal_audit_complete()
            self._active_calls += 1
            task = asyncio.current_task()
            if task is not None:
                self._active_call_tasks.add(task)

    async def _leave_call(self) -> None:
        async with self._lifecycle_condition:
            self._active_calls -= 1
            self._active_call_tasks.discard(asyncio.current_task())
            if self._active_calls == 0 or self._failed_terminal_call is not None:
                self._lifecycle_condition.notify_all()

    async def _begin_session_rotation(
        self, expected_session_id: str | None, *, drain_timeout: float
    ) -> bool:
        """Acquire admission exclusion; retry a failed drain without reopening it.

        The caller owns _transition_lock. A committed close already drained;
        an incomplete drain must still wait for the outstanding calls.
        """
        async with self._lifecycle_condition:
            self._ensure_running()
            if expected_session_id is not None and self._session.session_id != expected_session_id:
                return False
            if self._close_committed:
                self._session_rotation_in_progress = True
                return True
            await self._seal_and_drain(drain_timeout)
            return True

    async def _seal_and_drain(self, drain_timeout: float) -> None:
        """Block admission, then wait out the calls already admitted.

        The caller owns _lifecycle_condition. A failure that needs operator
        recovery keeps admission sealed; any other failure reopens it so one
        failed transition does not take the gateway down with it.
        """
        self._session_rotation_in_progress = True
        self._transition_drain_s = drain_timeout
        try:
            await self._drain_calls(drain_timeout)
            self._ensure_terminal_audit_complete()
        except BaseException:
            if (
                not self._drain_incomplete
                and not self._cleanup_incomplete
                and self._failed_terminal_call is None
            ):
                self._session_rotation_in_progress = False
                self._lifecycle_condition.notify_all()
            raise

    async def _drain_calls(self, drain_timeout: float) -> None:
        """Drain while holding the condition; wait releases it for call finalizers.

        Once cancellation is requested, admission stays sealed on any failure.
        A later transition can retry draining; only zero active calls clears
        the incomplete state. Cancellation cannot forcibly stop a coroutine.
        """
        try:
            await asyncio.wait_for(
                self._lifecycle_condition.wait_for(lambda: self._active_calls == 0),
                timeout=drain_timeout,
            )
        except TimeoutError:
            self._drain_incomplete = True
            for task in tuple(self._active_call_tasks):
                task.cancel("session lifecycle drain deadline exceeded")
            try:
                await asyncio.wait_for(
                    self._lifecycle_condition.wait_for(lambda: self._active_calls == 0),
                    timeout=SESSION_CANCELLATION_GRACE_SECONDS,
                )
            except TimeoutError:
                raise SessionDrainIncomplete(
                    f"{self._active_calls} call(s) did not honor cancellation within "
                    f"{SESSION_CANCELLATION_GRACE_SECONDS}s of the drain deadline",
                    detail=str(self._active_calls),
                ) from None
        self._drain_incomplete = False

    @property
    def shutdown_drained(self) -> bool:
        """Admission is permanently sealed and all store writers have drained."""
        return self._shutdown_drained

    async def shutdown(self, *, drain_timeout: float = SESSION_CLOSE_DRAIN_SECONDS) -> None:
        """Permanently reject admission, drain calls, then close owned resources.

        Failed drain or cleanup is reported, not a successful shutdown. State
        and resource ownership remain available for a shutdown retry. The spawn
        lock also excludes a first-use start from the cleanup snapshot.
        """
        async with self._lifecycle_condition:
            self._shutting_down = True
            self._lifecycle_condition.notify_all()
        async with self._transition_lock:
            async with self._lifecycle_condition:
                self._session_rotation_in_progress = True
                await self._drain_calls(drain_timeout)
                # Cleanup may fail after draining; durable stores are still safe to close.
                self._shutdown_drained = True
            async with self._stdio_spawn_lock:
                await self.aclose()

    @asynccontextmanager
    async def session_rotation(
        self,
        *,
        expected_session_id: str | None = None,
        drain_timeout: float = SESSION_CLOSE_DRAIN_SECONDS,
    ) -> AsyncIterator[bool]:
        """Serialize close attempts while blocking admission across retries.

        Active calls drain before yielding. Once the caller marks irreversible
        close work, failure keeps admission sealed, but releases transition
        ownership so another close request can recover. A stale session ID
        yields False. Only successful rebind reopens a closing session.
        """
        async with self._transition_lock:
            acquired = await self._begin_session_rotation(
                expected_session_id, drain_timeout=drain_timeout
            )
            if not acquired:
                yield False
                return
            self._session_rebound = False
            try:
                yield True
            finally:
                async with self._lifecycle_condition:
                    if (
                        not self._shutting_down
                        and not self._drain_incomplete
                        and not self._cleanup_incomplete
                        and self._failed_terminal_call is None
                        and (self._session_rebound or not self._close_committed)
                    ):
                        self._session_rotation_in_progress = False
                        self._lifecycle_condition.notify_all()

    def mark_close_committed(self) -> None:
        """Seal admission after irreversible close work, including partial failure.

        The caller must hold session_rotation. This does not assert that a
        signature exists; it prevents further mutation once close has started.
        """
        if not self._session_rotation_in_progress:
            raise RuntimeError("mark_close_committed requires an active session_rotation")
        self._close_committed = True

    @asynccontextmanager
    async def exclude_session_transition(
        self,
        *,
        expected_session_id: str | None = None,
        drain_timeout: float = SESSION_CLOSE_DRAIN_SECONDS,
    ) -> AsyncIterator[bool]:
        """Serialize reset against close, and drain before the caller's boundary.

        Reset ends a session and opens a successor, so it releases the same
        session-scoped resources close does (#625). Draining first is what
        makes releasing them safe: an admitted call may still hold the child,
        and closing it underneath that call would break it.

        Reject a reset of a session awaiting close recovery. Waiting while
        holding transition ownership would prevent that recovery from running.
        """
        async with self._transition_lock:
            if (
                expected_session_id is not None
                and self._session.session_id != expected_session_id
            ):
                yield False
                return
            async with self._lifecycle_condition:
                self._ensure_running()
                self._ensure_terminal_audit_complete()
                if self._drain_incomplete:
                    if self._active_calls:
                        raise SessionDrainIncomplete("session drain requires recovery")
                    # A prior reset timed out, but every cancelled call has now
                    # reached a terminal state. Retry the same reset safely.
                    self._drain_incomplete = False
                if self._close_committed:
                    raise SessionCloseIncomplete("session close requires recovery")
                await self._seal_and_drain(drain_timeout)
            try:
                yield True
            finally:
                async with self._lifecycle_condition:
                    # Mirrors session_rotation: a failure needing operator
                    # recovery keeps admission sealed rather than serving the
                    # successor from a session that did not finish unwinding.
                    if (
                        not self._shutting_down
                        and not self._drain_incomplete
                        and not self._cleanup_incomplete
                        and self._failed_terminal_call is None
                    ):
                        self._session_rotation_in_progress = False
                        self._lifecycle_condition.notify_all()

    def _ensure_not_halted(self) -> None:
        if self._halted_identity is not None:
            raise KillSwitchTripped(
                f"Call rejected: agent identity {self._halted_identity!r} has tripped "
                "the kill switch. Contact the platform operator to unblock.",
                detail=self._halted_identity,
            )

    @property
    def halted_identity(self) -> str | None:
        """The blocked identity while the kill switch holds this gateway stopped."""
        return self._halted_identity

    async def halt_session(self, agent_id: str) -> None:
        """End service of the closed session with no successor, inside session_rotation.

        Releases the closed session's resources exactly as a rebind would, then
        refuses admission until ``resume_session``. Marking the session as
        rebound lets session_rotation reopen its barrier: calls that were
        waiting on it are answered with KillSwitchTripped instead of waiting
        for a successor that will not be created.
        """
        if not self._session_rotation_in_progress:
            raise RuntimeError("halt_session requires an active session_rotation")
        if self._session_rebound:
            raise RuntimeError("session has already been rebound")
        self._ensure_terminal_audit_complete()
        await self.aclose()
        self._halted_identity = agent_id
        self._session_rebound = True
        self._close_committed = False

    def lift_halt(self) -> None:
        """Resume admission on the current session, which was never closed.

        Only for a gateway halted by ``mark_halted``: its session was opened
        and never served. A gateway halted by ``halt_session`` has no open
        session and resumes through ``resume_session`` instead.
        """
        self._halted_identity = None

    def mark_halted(self, agent_id: str) -> None:
        """Refuse admission from the start, for a gateway whose identity was blocked before it started."""
        self._halted_identity = agent_id

    async def resume_session(self, session: SessionState, audit_chain: AuditChain) -> None:
        """Adopt a successor after an operator lifts the block, inside session_rotation."""
        await self.rebind_session(session, audit_chain)
        self._halted_identity = None

    async def rebind_session(self, session: SessionState, audit_chain: AuditChain) -> None:
        """Close resources before adopting the successor inside session_rotation."""
        if not self._session_rotation_in_progress:
            raise RuntimeError("rebind_session requires an active session_rotation")
        if self._session_rebound:
            raise RuntimeError("session has already been rebound")
        self._ensure_terminal_audit_complete()
        await self.aclose()
        self._session = session
        self._audit = audit_chain
        self._call_log = CallLog(session_id=session.session_id)
        self._session_call_log = SessionCallLog(session_id=session.session_id)
        self._session_rebound = True
        self._close_committed = False

    def _warn_pin_unenforced(self, server_url: str, reason: str) -> None:
        """Log TLS_PIN_UNENFORCED once per server URL (#281, dev/demo paths)."""
        if server_url in self._tls_pin_warned:
            return
        self._tls_pin_warned.add(server_url)
        logger.warning("TLS_PIN_UNENFORCED: server=%s: %s", server_url, reason)

    def _client_for_upstream(self, entry: CatalogEntry) -> httpx.AsyncClient:
        """
        Return (creating on first use) the HTTP client for this catalog entry,
        enforcing the catalog TLS fingerprint pin (#281).

        - https + real pin: client with tls_pinning.PinnedTransport. The peer
          certificate's SHA-256 fingerprint is checked at TLS handshake time,
          before any request bytes are written; a mismatch aborts the
          connection (fail closed). Standard CA verification still applies -
          the pin is additive.
        - https + PLACEHOLDER_FINGERPRINT: unpinned dev mode. The examples ship
          this all-"A" placeholder, meaning "no pin recorded yet"; warn once
          per server and proceed with standard CA verification only.
        - https + malformed pin: fail closed (UpstreamUnavailable) - a pin that
          cannot be compared must never silently degrade to unpinned.
        - http: pinning is impossible without TLS; warn once per server
          (dev/demo only) and proceed.

        Every branch keys the cached client on ``_server_execution_key(entry)``
        (the same "security-relevant identity used to pool one upstream" that
        ``_stdio_for`` keys its spawned children on), not only the pinned
        branch. A cache keyed on the literal string ``"unpinned"`` would give
        every plain-http and placeholder-pinned server in this session's
        catalog the *same* ``httpx.AsyncClient`` - and therefore the same
        cookie jar and connection-pool limits - regardless of how unrelated
        those upstreams are. Two catalog entries that happen to share one real
        pinned fingerprint correctly share a client: a matching pin *is* the
        same verified peer. Two that merely share the fact that neither is
        pinned are not the same peer, and must not share state meant to be
        scoped to one.
        """
        self._ensure_running()
        server_url = entry.server.url
        fingerprint = entry.server.tls_fingerprint
        scheme = httpx.URL(server_url).scheme.lower()
        identity = _server_execution_key(entry)
        if scheme != "https":
            self._warn_pin_unenforced(
                server_url,
                "upstream is not https, TLS fingerprint pinning is impossible - "
                "plain-http upstreams are for local dev/demo only",
            )
            key = f"unpinned:{identity}"
        elif fingerprint == tls_pinning.PLACEHOLDER_FINGERPRINT:
            self._warn_pin_unenforced(
                server_url,
                "catalog tls_fingerprint is the unpinned-dev placeholder - peer "
                "identity is verified by CA trust only, not pinned to the catalog",
            )
            key = f"unpinned:{identity}"
        elif not tls_pinning.FINGERPRINT_PATTERN.match(fingerprint):
            raise UpstreamUnavailable(
                f"Catalog tls_fingerprint for {server_url} is malformed - refusing to connect",
                detail=f"tls_fingerprint={fingerprint[:64]!r}",
            )
        else:
            key = f"pin:{fingerprint}"

        client = self._http_clients.get(key)
        if client is None:
            timeout = httpx.Timeout(30.0)
            if key.startswith("unpinned:"):
                client = httpx.AsyncClient(
                    timeout=timeout, verify=tls_pinning.default_ssl_context()
                )
            else:
                client = httpx.AsyncClient(
                    timeout=timeout, transport=tls_pinning.PinnedTransport(fingerprint)
                )
            self._http_clients[key] = client
        return client

    async def _stdio_for(self, entry: CatalogEntry) -> StdioServer:
        """Return the session-owned child, serializing first use with shutdown."""
        self._ensure_running()
        key = _server_execution_key(entry)
        server = self._stdio_servers.get(key)
        if server is not None:
            return server
        async with self._stdio_spawn_lock:
            self._ensure_running()
            # Re-check: a coroutine that waited for the lock may find another
            # already finished spawning this key while it waited.
            server = self._stdio_servers.get(key)
            if server is not None:
                return server
            if entry.server.spawn is None:
                raise UpstreamUnavailable(
                    f"catalog entry {entry.tool_name!r} declares stdio transport with no "
                    "spawn block; there is nothing to start"
                )
            server = StdioServer(
                entry.server.spawn,
                allow_unmeasured=self._config.attestation.allow_unmeasured_spawn,
                log_stderr=self._sink_policy is None,
            )
            await server.start()
            self._stdio_servers[key] = server
            return server

    async def aclose(self) -> None:
        """Close owned resources: children retryably, HTTP clients best-effort.

        Callers must exclude admission and resource creation before cleanup.

        A child that fails to close is retained and its failure propagates: the
        process is still live, still owns the handle, and a retry can still reap
        it. An HTTP client cannot offer the same guarantee. `AsyncClient` marks
        itself closed and HTTPcore empties its pool before the underlying
        streams are released, so a failed close leaves connections that no retry
        reaches through any public API. Retaining such a client would advertise a
        recovery that does not exist, so it is dropped and the failure logged.
        Dropping it is what the successor needs anyway: it is the reuse, not the
        socket, that #625 is about.
        """
        stdio_items = tuple(self._stdio_servers.items())
        http_items = tuple(self._http_clients.items())
        self._reset_upstream_checks()

        if not stdio_items and not http_items:
            self._cleanup_incomplete = False
            return
        try:
            results = await asyncio.gather(
                *(server.close() for _, server in stdio_items),
                *(client.aclose() for _, client in http_items),
                return_exceptions=True,
            )
        except BaseException:
            self._cleanup_incomplete = True
            raise
        # Every close is attempted even if an earlier one raises (gather with
        # return_exceptions=True), so one stuck child cannot leak the rest.
        stdio_results = results[: len(stdio_items)]
        http_results = results[len(stdio_items) :]
        failures: list[BaseException] = []
        for (stdio_key, _), result in zip(stdio_items, stdio_results, strict=True):
            if isinstance(result, BaseException):
                failures.append(result)
            else:
                del self._stdio_servers[stdio_key]
        for (http_key, _), result in zip(http_items, http_results, strict=True):
            del self._http_clients[http_key]
            if isinstance(result, BaseException):
                logger.error(
                    "session-owned HTTP client for %s failed to close and was "
                    "dropped; its connections may be leaked: %r",
                    http_key,
                    result,
                )

        # Only the first failure propagates; it is logged with how many others
        # also failed so a partial-cleanup failure is not read as a single one.
        if failures:
            self._cleanup_incomplete = True
            if len(failures) > 1:
                logger.error(
                    "%d session-owned children failed to close; raising the first",
                    len(failures),
                )
            raise failures[0]
        self._cleanup_incomplete = False

    async def _advertised_tools(self, entry: CatalogEntry) -> list[dict[str, Any]] | None:
        """One first-contact acquisition shared by drift and provenance checks.

        Returns ``None`` when the server will not say, which the caller records as
        ``unchecked`` rather than as a pass. Never falls back to the catalog's own
        approved definitions: comparing a record against our approval instead of
        against the server is the substitution that turns the check into theatre.
        """
        key = _server_provenance_key(entry)
        while True:
            cache = self._advertised
            lock = self._discovery_locks.setdefault(key, asyncio.Lock())
            async with lock:
                if cache is not self._advertised:
                    continue
                if key in cache:
                    return cache[key]
                advertised = await self._discover_tools(entry)
                if cache is not self._advertised:
                    continue
                # Only completed acquisition outcomes are cached. In particular,
                # cancellation propagates without storing partial data or None.
                cache[key] = advertised
                return advertised

    async def _discover_tools(self, entry: CatalogEntry) -> list[dict[str, Any]] | None:
        """Acquire the entire listing, or None on an ordinary acquisition failure."""
        if entry.server.is_stdio:
            return await (await self._stdio_for(entry)).list_tools()

        async def fetch_page(request_id: str, params: dict[str, Any]) -> dict[str, Any]:
            payload, headers = build_request(request_id, "tools/list", params)
            headers["Accept-Encoding"] = "identity"
            client = self._client_for_upstream(entry)
            async with (
                asyncio.timeout(UPSTREAM_HTTP_RESPONSE_TIMEOUT_SECONDS),
                client.stream("POST", entry.server.url, json=payload, headers=headers) as resp,
            ):
                resp.raise_for_status()
                bounded = await read_bounded_response(resp, self._config.max_response_size_bytes)
                return parse_response(bounded, request_id)

        try:
            return await collect_tools(fetch_page)
        except DiscoveryError as exc:
            logger.warning("tools discovery incomplete: %s", exc)
        except Exception:  # noqa: BLE001 - any acquisition failure means "could not check"
            # Upstream exceptions may contain response bodies or opaque cursors.
            logger.warning("tools discovery incomplete: upstream request failed")
        return None

    async def _check_upstream_drift(self, entry: CatalogEntry) -> bool:
        """Compare what a server advertises against what we approved (P4.2).

        Runs once per server per session, on first contact. Returns True when the
        call must be denied.

        The authoritative comparison is a digest of the semantic triple
        (description, input schema, output schema), computed with the standard
        library on both sides. The native scanner classifies the kind of change;
        the independent digest comparison remains the enforcing control.

        A server that will not answer ``tools/list`` is recorded as unchecked and
        is NOT denied. Denying would take out every deployment whose servers do
        not implement it, and this check would be switched off within a day. That
        is a real gap and LIMITATIONS.md says so rather than leaving it implied.
        """
        key = _server_provenance_key(entry)
        if key in self._drift_checked:
            return self._session.catalog_drift
        advertised = await self._advertised_tools(entry)
        # Another caller may have completed the comparison while this one was
        # waiting for discovery. An in-flight check is never marked completed.
        if key in self._drift_checked:
            return self._session.catalog_drift
        if advertised is None:
            logger.info(
                "upstream drift: server=%s outcome=unchecked (server would not list tools)",
                key,
            )
            self._drift_checked.add(key)
            return self._session.catalog_drift

        by_name: dict[str, dict[str, Any]] = {
            t["name"]: t
            for t in advertised
            if isinstance(t, dict) and isinstance(t.get("name"), str)
        }
        drifted: list[tuple[str, str]] = []
        active_admitted_names: set[str] = set()
        active_exception_count = 0
        for tool_name, catalog_entry in self._catalog.entries.items():
            if _server_provenance_key(catalog_entry) != key:
                continue
            active_admitted_names.add(tool_name)
            active_exception_count += int(catalog_entry.catalog_exception)
            offered = by_name.get(tool_name)
            if offered is None:
                drifted.append((tool_name, "withdrawn"))
                continue
            if advertised_definition_digest(offered) != approved_definition_digest(
                catalog_entry.approved_definition
            ):
                drifted.append((tool_name, "definition_changed"))

        # Extra names are evidence, not drift. The active basis includes runtime
        # exceptions; catalog_hash still identifies the original measured catalog.
        unadmitted_names = sorted(by_name.keys() - active_admitted_names)
        observation_context: dict[str, str | int | float] = {
            "source": "upstream",
            "measured_catalog_hash": self._catalog.catalog_hash,
            "admission_basis": "active_catalog_entries",
            "active_admitted_count": len(active_admitted_names),
            "active_exception_count": active_exception_count,
        }
        for tool_name in unadmitted_names[:NAME_OBSERVATION_CAP]:
            truncated = len(tool_name) > TOOL_NAME_RECORD_MAX_LENGTH
            detail: dict[str, str | int | float] = {
                **observation_context,
                "status": "observed_unadmitted",
                "recorded_name_truncated": truncated,
            }
            if truncated:
                # A recorded prefix is not a tool identity. Bind the original
                # name without persisting it; surrogatepass handles every str
                # accepted by the existing full-name comparison.
                detail["tool_name_original_length"] = len(tool_name)
                detail["tool_name_sha256"] = hashlib.sha256(
                    tool_name.encode("utf-8", errors="surrogatepass")
                ).hexdigest()
            self._audit.append(
                "tool_observed_unadmitted",
                tool_name=tool_name[:TOOL_NAME_RECORD_MAX_LENGTH],
                server_identity=entry.server.url,
                detail=detail,
                session_sensitivity_before=self._session.max_sensitivity,
                session_sensitivity_after=self._session.max_sensitivity,
            )
        omitted_name_count = len(unadmitted_names) - NAME_OBSERVATION_CAP
        if omitted_name_count > 0:
            self._audit.append(
                "tool_observed_unadmitted",
                tool_name=None,
                server_identity=entry.server.url,
                detail={
                    **observation_context,
                    "status": "observed_unadmitted_summary",
                    "omitted_name_count": omitted_name_count,
                },
                session_sensitivity_before=self._session.max_sensitivity,
                session_sensitivity_after=self._session.max_sensitivity,
            )

        if not drifted:
            logger.info("upstream drift: server=%s outcome=match", key)
            self._drift_checked.add(key)
            return self._session.catalog_drift

        fail_closed = self._config.catalog.drift_policy is DriftPolicy.FAIL_CLOSED
        for tool_name, kind in drifted:
            classification = kind
            if self._catalog_scanner is not None and (offered := by_name.get(tool_name)):
                # Classify against the drifted tool's own entry; the earlier
                # loop variable is whichever catalog entry happened to be last.
                drifted_entry = self._catalog.entries[tool_name]
                result = self._catalog_scanner.check_drift(
                    tool_name=tool_name,
                    server_name=drifted_entry.server.display_name or drifted_entry.server.url,
                    current_definition=offered,
                )
                if result.available and result.threats:
                    classification = ";".join(t.get("threat_type", "?") for t in result.threats)
            logger.error(
                "UPSTREAM_CATALOG_DRIFT tool=%s server=%s kind=%s policy=%s",
                tool_name,
                key,
                classification,
                self._config.catalog.drift_policy.value,
            )
            if tool_name not in self._session.upstream_drift_tools:
                self._session.upstream_drift_tools.append(tool_name)
            self._audit.append(
                "catalog_drift",
                tool_name=tool_name,
                detail={"kind": kind, "classification": classification, "source": "upstream"},
                session_sensitivity_before=self._session.max_sensitivity,
                session_sensitivity_after=self._session.max_sensitivity,
            )

        if fail_closed:
            self._session.catalog_drift = True
        self._drift_checked.add(key)
        return self._session.catalog_drift

    async def _check_provenance(self, entry: CatalogEntry) -> ProvenanceResult:
        key = _server_provenance_key(entry)
        result = self._provenance.get(key)
        if result is None:
            advertised = (
                await self._advertised_tools(entry) if entry.server.provenance_record_path else None
            )
            result = check_server_provenance(
                entry.server.provenance_record_path,
                entry.server.publisher_jwk,
                advertised,
            )
            self._provenance[key] = result
            logger.info(
                "provenance: server=%s outcome=%s kind=%s",
                key,
                result.outcome.value,
                result.kind or "-",
            )
        return result

    async def _forward_to_upstream(
        self,
        call_id: str,
        entry: CatalogEntry,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        finalization: _CallFinalizationState | None = None,
    ) -> str:
        """
        Forward the tool call to the attested upstream MCP server (JSON-RPC 2.0
        tools/call over HTTP POST to the catalog entry's server.url).

        Returns the concatenated text content of the MCP result.

        Raises UpstreamUnavailable on transport errors / non-2xx / non-JSON /
        TLS fingerprint pin mismatch (#281, fail closed before the request is
        sent), UpstreamToolError when the upstream returns a JSON-RPC error
        object.
        """
        provenance = await self._check_provenance(entry)
        required = self._config.attestation.required_provenance_kind
        if not provenance.meets(required):
            raise UpstreamUnavailable(
                f"server provenance is {provenance.outcome.value} and this deployment "
                f"requires {required}: {entry.server.display_name}",
                detail=provenance.detail,
            )

        if entry.server.is_stdio:
            server = await self._stdio_for(entry)
            self._trace_before_transport(finalization, entry, tool_name, arguments)
            if finalization is not None:
                finalization.failure_stage = "stdio_server_call"
                finalization.effect_boundary_state = _EffectBoundaryState.TRANSPORT_MAY_HAVE_STARTED
            text, is_error = await server.call_with_flag(call_id, tool_name, arguments)
            if finalization is not None:
                finalization.upstream_is_error = is_error
            return text

        client = self._client_for_upstream(entry)
        payload, headers = build_request(
            call_id,
            "tools/call",
            {"name": tool_name, "arguments": arguments},
            name=tool_name,
        )
        headers.update(parameter_headers(entry.approved_definition.input_schema, arguments))
        headers["Accept-Encoding"] = "identity"
        self._trace_before_transport(finalization, entry, tool_name, arguments)
        if finalization is not None:
            finalization.failure_stage = "http_transport"
            finalization.effect_boundary_state = _EffectBoundaryState.TRANSPORT_MAY_HAVE_STARTED
        try:
            async with (
                asyncio.timeout(UPSTREAM_HTTP_RESPONSE_TIMEOUT_SECONDS),
                client.stream("POST", entry.server.url, json=payload, headers=headers) as resp,
            ):
                if finalization is not None:
                    finalization.effect_boundary_state = (
                        _EffectBoundaryState.TRANSPORT_RESPONSE_RECEIVED
                    )
                    finalization.failure_stage = "http_response_read"
                resp.raise_for_status()
                bounded = await read_bounded_response(resp, self._config.max_response_size_bytes)
                if finalization is not None:
                    finalization.failure_stage = "http_response_parse"
                body = parse_response(bounded, call_id)
        except tls_pinning.TLSPinMismatchError as exc:
            if finalization is not None:
                finalization.failure_stage = "tls_pin_verification_pre_send"
                finalization.effect_boundary_state = _EffectBoundaryState.PRE_TRANSPORT
            raise UpstreamUnavailable(
                f"Upstream TLS certificate fingerprint does not match the attested "
                f"catalog pin: {entry.server.url} - connection rejected before the "
                "request was sent (possible MITM)",
                detail=str(exc),
            ) from exc
        except httpx.HTTPError as exc:
            raise UpstreamUnavailable(
                f"Upstream MCP server unreachable: {entry.server.url}",
                detail=str(exc),
            ) from exc
        except TimeoutError as exc:
            raise UpstreamUnavailable("Upstream HTTP response deadline exceeded") from exc
        except ValueError as exc:
            raise UpstreamUnavailable(
                f"Upstream returned an invalid HTTP response: {entry.server.url}",
                detail=str(exc),
            ) from exc
        if not isinstance(body, dict):
            raise UpstreamUnavailable(
                f"Upstream returned non-object JSON-RPC body: {entry.server.url}"
            )
        if "error" in body:
            error = body["error"] if isinstance(body["error"], dict) else {}
            raise UpstreamToolError(
                f"Upstream tool error from {tool_name}: "
                f"{str(error.get('message', 'unknown'))[:200]}"
            )
        result = body.get("result", {})
        if finalization is not None:
            finalization.upstream_is_error = upstream_is_error(result)
        content = result.get("content", []) if isinstance(result, dict) else []
        texts = [
            c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"
        ]
        if texts:
            return "\n".join(texts)
        return json.dumps(result, default=str)

    def _check_health(self) -> str | None:
        """
        Check attestation staleness and catalog drift.

        Returns a reason string if unhealthy, or None if healthy.
        Side-effects: sets flags on session and appends audit entries on first detection.
        """
        # Attestation staleness check
        if self._attestation_generated_at is not None and not self._session.attestation_stale:
            age = datetime.now(UTC) - self._attestation_generated_at
            if age.total_seconds() > self._attestation_validity_seconds:
                logger.warning(
                    "Attestation stale: age_seconds=%.0f validity_seconds=%d",
                    age.total_seconds(),
                    self._attestation_validity_seconds,
                )
                self._session.attestation_stale = True
                self._audit.append(
                    "attestation_stale",
                    session_sensitivity_before=self._session.max_sensitivity,
                    session_sensitivity_after=self._session.max_sensitivity,
                )

        if self._session.attestation_stale:
            return "attestation_stale"

        # Catalog drift check
        if not self._session.catalog_drift:
            current_hash = self._catalog.catalog_hash
            if current_hash != self._catalog_hash:
                logger.warning(
                    "Catalog drift detected: expected=%s actual=%s",
                    self._catalog_hash,
                    current_hash,
                )
                self._session.catalog_drift = True
                self._audit.append(
                    "catalog_drift",
                    session_sensitivity_before=self._session.max_sensitivity,
                    session_sensitivity_after=self._session.max_sensitivity,
                )

        if self._session.catalog_drift:
            return "catalog_drift"

        return None

    def _build_cedar_context(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        workflow_id: str | None = None,
        call_data_class: str | None = None,
    ) -> dict[str, Any]:
        """Build Cedar context, conservatively including this call's class."""
        entry = self._catalog.lookup(tool_name)
        effective_sensitivity = self._session.max_sensitivity
        if entry is not None:
            effective_sensitivity = _max_sensitivity(
                effective_sensitivity,
                call_data_class or entry.sensitivity_level,
                self._session.sensitivity_order,
            )
        ctx: dict[str, Any] = {
            "tool_name": tool_name,
            # Cedar resource entity: the backend builds Resource::"<resource>" from
            # this, so policies can match a tool by name, e.g.
            #   forbid(principal, action, resource == Resource::"salesforce.contacts");
            # Without it the resource defaults to Resource::"default" and no
            # resource-scoped policy can ever match.
            "resource": tool_name,
            "arguments": _cedar_safe(arguments),
            "server_identity": entry.server.url if entry else "",
            "compliance_domain": entry.compliance_domain if entry else "external",
            "baa_covered": (not entry.requires_baa) if entry else False,
            "destination_class": "external",
            # Policy sees the running session maximum raised by this call's
            # effective class. A caller declaration is never trusted to lower
            # either the catalog floor or sensitivity accumulated earlier.
            "session_max_sensitivity": effective_sensitivity,
            "attestation_platform": self._attestation_platform,
            # The egress keys, at their ingress values. Both phases carry the
            # same keys (PolicyEvaluator.egress_context): CedarBackend denies
            # an Allow reached with evaluation errors, so a key only one phase
            # carried would turn the other phase into a deny.
            "egress": False,
            "sensitivity_level": self._session.sensitivity_order.get(effective_sensitivity, 0),
            "injection_events": len(self._session.injection_events),
            "reset_count": self._session.reset_count,
            "response_size_bytes": 0,
        }
        if workflow_id is not None:
            ctx["workflow_id"] = workflow_id
        return ctx

    def _record_call(
        self,
        tool_name: str,
        called_at: datetime,
        duration_ms: float,
        allowed: bool,
        sensitivity_before: str,
        stage_results: dict[str, str],
        *,
        call_id: str | None = None,
        catalog_entry: Any | None = None,
        policy_decision: str = "n/a",
        response_sensitivity_tags: list[str] | None = None,
    ) -> None:
        """
        Append a CallRecord to the session call log and check for suspicious
        sequences. On detection: write a suspicious_call_sequence audit entry
        and increment session.suspicious_sequences.

        Also records to the SessionCallLog for TRACE Claim call_graph_summary.
        """
        sensitivity_raised = self._session.max_sensitivity != sensitivity_before
        self._call_log.record(
            CallRecord(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=duration_ms,
                allowed=allowed,
                sensitivity_raised=sensitivity_raised,
                stage_results=stage_results,
            )
        )
        # SessionCallLog: record with richer fields for call_graph_summary.
        if call_id is not None:
            self._session_call_log.record_call(
                call_id=call_id,
                catalog_entry=catalog_entry,
                policy_decision=policy_decision,
                response_sensitivity_tags=response_sensitivity_tags,
            )
        if self._call_log.suspicious_sequence():
            consecutive = self._call_log.consecutive_count(tool_name)
            self._audit.append(
                "suspicious_call_sequence",
                tool_name=tool_name,
                detail={"repeated_tool": tool_name, "consecutive_calls": consecutive},
                session_sensitivity_before=self._session.max_sensitivity,
                session_sensitivity_after=self._session.max_sensitivity,
            )
            self._session.suspicious_sequences += 1

    def _append_call_terminal(
        self,
        finalization: _CallFinalizationState,
        entry_type: str,
        **fields: Any,
    ) -> None:
        """Persist one terminal for this invocation, independent of call_id reuse."""
        if finalization.terminal_entry_id is not None:
            raise RuntimeError("terminal audit entry already persisted for this invocation")
        if self._trace_gate is not None and finalization.trace_handle is not None:
            # An allowed call already holds its receipt from before transport;
            # the gate keeps the first receipt per call and fails closed on an
            # allow that conflicts with it.
            self._trace_gate.receipt(
                finalization.trace_handle,
                allowed=fields.get("policy_decision") == "allow",
                reason="gateway_terminal",
            )
        # #565: every terminal for a correlated call carries its execution_id.
        # Set from one place so no per-branch call site has to remember it.
        fields.setdefault("response_inspection_result", finalization.response_inspection_result)
        fields.setdefault("execution_id", finalization.execution_id)
        entry = self._audit.append(entry_type, **fields)  # type: ignore[arg-type]
        finalization.terminal_entry_id = entry.entry_id
        finalization.effect_boundary_state = _EffectBoundaryState.TERMINAL_DURABLE

    def _check_execution_available(
        self,
        finalization: _CallFinalizationState,
        *,
        execution_id: str | None,
        call_id: str,
        tool_name: str,
        entry: CatalogEntry | None,
        request_payload_hash: str,
        sensitivity_before: str,
        workflow_id: str | None,
        t0: float,
        called_at: datetime,
    ) -> CallResult | None:
        """Refuse requested execution correlation until its contract is implemented.

        Omission preserves legacy calls. There is no runtime opt-in: action
        binding and atomic terminal/audit persistence must both land first.
        """
        if execution_id is None:
            return None
        if not valid_execution_id(execution_id):
            return self._refuse_execution(
                finalization, entry, call_id, tool_name, request_payload_hash,
                sensitivity_before, workflow_id, t0, called_at,
                rule="execution:invalid_execution_id",
                deny_reason="execution_invalid_execution_id",
            )
        finalization.execution_id = execution_id
        return self._refuse_execution(
            finalization, entry, call_id, tool_name, request_payload_hash,
            sensitivity_before, workflow_id, t0, called_at,
            rule="execution:unavailable",
            deny_reason="execution_correlation_unavailable",
        )

    def _refuse_execution(
        self,
        finalization: _CallFinalizationState,
        entry: CatalogEntry | None,
        call_id: str,
        tool_name: str,
        request_payload_hash: str,
        sensitivity_before: str,
        workflow_id: str | None,
        t0: float,
        called_at: datetime,
        *,
        rule: str,
        deny_reason: str,
    ) -> CallResult:
        """Audit and return the deny for an execution that must not reach upstream."""
        import time

        self._append_call_terminal(
            finalization,
            "tool_call",
            call_id=call_id,
            tool_name=tool_name,
            server_identity=entry.server.url if entry is not None else None,
            policy_decision="deny",
            policy_rule_matched=rule,
            request_payload_hash=request_payload_hash,
            session_sensitivity_before=sensitivity_before,
            session_sensitivity_after=self._session.max_sensitivity,
            workflow_id=workflow_id,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self._record_call(
            tool_name=tool_name,
            called_at=called_at,
            duration_ms=elapsed_ms,
            allowed=False,
            sensitivity_before=sensitivity_before,
            stage_results={"execution": "deny"},
            call_id=call_id,
            catalog_entry=entry,
            policy_decision="deny",
        )
        return CallResult(
            call_id=call_id,
            tool_name=tool_name,
            allowed=False,
            would_have_denied=False,
            response=None,
            deny_reason=deny_reason,
            latency_us=int(elapsed_ms * 1000),
            audit_entry_hash=self._audit.chain_tip,
        )

    def _finalize_unexpected_call_failure(
        self,
        finalization: _CallFinalizationState,
        exc: BaseException,
        *,
        call_id: str,
        tool_name: str,
        workflow_id: str | None,
    ) -> None:
        """Best-effort durable fault without laundering an uncertain outcome."""
        if finalization.terminal_entry_id is not None:
            return
        pointer_state = (
            "bound"
            if finalization.external_execution_evidence is not None
            else "unavailable_or_unbound"
        )
        try:
            self._append_call_terminal(
                finalization,
                "fault",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=finalization.server_identity,
                policy_decision="fault",
                policy_rule_matched=f"unexpected:{type(exc).__name__}",
                request_payload_hash=finalization.request_payload_hash,
                response_payload_hash=finalization.response_payload_hash,
                session_sensitivity_before=self._session.max_sensitivity,
                session_sensitivity_after=self._session.max_sensitivity,
                detail={
                    "exception_type": type(exc).__name__,
                    "failure_stage": finalization.failure_stage,
                    "effect_boundary": finalization.effect_boundary_label,
                    "effect_boundary_state": finalization.effect_boundary_state.value,
                    "terminal_disposition": finalization.terminal_disposition,
                    "external_execution_evidence_state": pointer_state,
                },
                workflow_id=workflow_id,
                external_execution_evidence=(finalization.external_execution_evidence),
            )
        except (Exception, asyncio.CancelledError) as persistence_exc:
            # A finished task is not proof of a recorded outcome. Retain the
            # first failure before admission accounting can let close proceed.
            if self._failed_terminal_call is None:
                self._failed_terminal_call = call_id
            exc.add_note(
                "terminal audit persistence failed with "
                f"{type(persistence_exc).__name__} during "
                f"{finalization.failure_stage}"
            )
            raise exc from persistence_exc

    async def call_tool(
        self,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        workflow_id: str | None = None,
        declared_data_class: str | None = None,
        execution_id: str | None = None,
        trace_credentials: dict[str, Any] | None = None,
    ) -> CallResult:
        """Run one call and guarantee one terminal on failure or cancellation."""
        finalization = _CallFinalizationState()
        await self._enter_call()
        try:
            try:
                await self._session.hydrate()
                finalization.reset_count = self._session.reset_count
                if self._trace_gate is not None:
                    refused = self._trace_begin(
                        finalization,
                        call_id,
                        tool_name,
                        arguments,
                        workflow_id,
                        declared_data_class,
                        trace_credentials,
                    )
                    if refused is not None:
                        return refused
                    # The holder proof covers this exact action. Forward the
                    # canonical copy so later caller mutation cannot change it.
                    assert finalization.trace_action is not None
                    arguments = finalization.trace_action["arguments"]
                return await self._call_tool_impl(
                    call_id,
                    tool_name,
                    arguments,
                    workflow_id,
                    declared_data_class,
                    execution_id=execution_id,
                    _finalization=finalization,
                )
            except BaseException as exc:
                if not isinstance(exc, (Exception, asyncio.CancelledError)):
                    raise
                self._finalize_unexpected_call_failure(
                    finalization,
                    exc,
                    call_id=call_id,
                    tool_name=tool_name,
                    workflow_id=workflow_id,
                )
                raise
        finally:
            await self._leave_call()

    @property
    def trace_gate(self) -> TraceGate | None:
        """The configured TRACE gate, or None (the default)."""
        return self._trace_gate

    def _trace_begin(
        self,
        finalization: _CallFinalizationState,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        workflow_id: str | None,
        declared_data_class: str | None,
        trace_credentials: dict[str, Any] | None,
    ) -> CallResult | None:
        """Consume the call's holder proof, or record the refusal and return it."""
        gate = self._trace_gate
        assert gate is not None
        session_id = self._session.session_id
        action: dict[str, Any] = {
            "domain": "cmcp:protected-action:experimental-v1",
            "session_id": session_id,
            "call_id": call_id,
            "protocol": "mcp",
            "operation": "tools/call",
            "tool_name": tool_name,
        }
        try:
            _validate_json_numbers(arguments)
            # Canonicalize before the first await in the call pipeline: the proof
            # binds these bytes, and the proxy forwards exactly these arguments.
            frozen = json.loads(rfc8785.dumps(arguments))
            action = self.trace_action(call_id, tool_name, frozen, workflow_id, declared_data_class)
            finalization.trace_action = action
            handle, _claims = gate.begin(
                trace_credentials,
                action=action,
                session_id=session_id,
                call_id=call_id,
                policy_digest=self._policy.bundle_hash,
            )
        except ValueError as exc:
            gate.refusal(action=action, session_id=session_id, call_id=call_id)
            self._append_call_terminal(
                finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                policy_decision="deny",
                policy_rule_matched="trace:refused",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason=str(exc),
                latency_us=0,
                audit_entry_hash=self._audit.chain_tip,
            )
        finalization.trace_handle = handle
        return None

    def trace_action(
        self,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        workflow_id: str | None = None,
        data_class: str | None = None,
    ) -> dict[str, Any]:
        """Return the action a TRACE holder proof authorizes for one call.

        Server identity and definition hash come from the approved catalog, never
        from the caller, so a proof for one upstream cannot be spent on another.
        """
        _validate_json_numbers(arguments)
        entry = self._catalog.lookup(tool_name)
        return {
            "domain": "cmcp:protected-action:experimental-v1",
            "session_id": self._session.session_id,
            "call_id": call_id,
            "protocol": "mcp",
            "operation": "tools/call",
            "tool_name": tool_name,
            "server_identity": list(_server_execution_key(entry)) if entry else [],
            "definition_hash": entry.definition_hash if entry else None,
            "arguments": arguments,
            "workflow_id": workflow_id,
            "declared_data_class": data_class,
        }

    def _trace_before_transport(
        self,
        finalization: _CallFinalizationState | None,
        entry: CatalogEntry,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        """Last TRACE check, after provenance and immediately before bytes leave."""
        gate = self._trace_gate
        if gate is None:
            return
        if (
            finalization is None
            or finalization.trace_handle is None
            or finalization.trace_action is None
        ):
            raise UpstreamUnavailable("TRACE admission required before transport")
        action = dict(finalization.trace_action)
        action.update(
            server_identity=list(_server_execution_key(entry)),
            definition_hash=entry.definition_hash,
            tool_name=tool_name,
            arguments=arguments,
            session_id=self._session.session_id,
        )
        policy_digest = self._policy.bundle_hash
        try:
            gate.recheck(finalization.trace_handle, action=action, policy_digest=policy_digest)
            gate.receipt(finalization.trace_handle, allowed=True, reason="cedar_allowed")
            # Committing the receipt can take time and the token can expire or
            # be revoked meanwhile, so check once more right before transport.
            gate.recheck(finalization.trace_handle, action=action, policy_digest=policy_digest)
        except ValueError as exc:
            raise UpstreamUnavailable("TRACE refused before transport") from exc

    async def _call_tool_impl(
        self,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        workflow_id: str | None = None,
        declared_data_class: str | None = None,
        *,
        execution_id: str | None = None,
        _finalization: _CallFinalizationState,
    ) -> CallResult:
        """
        Execute one MCP tool call through the full enforcement pipeline.

        Pipeline:
          1. Request serialization and execution-correlation validation/refusal
          2. Health check
          3. Catalog lookup (fast-path deny if not in catalog)
          4. Cedar policy evaluation
          5. cMCP runtime enforcement (sanitization, rate limit, scan)
          6. Forward to upstream
          7. Audit chain write
          8. Session state update
          9. Call log record + suspicious-sequence check

        declared_data_class (#479 piece 2): an optional class the caller declares
        for this specific call via _cmcp.data_class, raising this call's effective
        class above the tool's catalogued sensitivity_level. It can never lower
        the effective class and an unrecognised value is harmless: both properties
        fall directly out of _max_sensitivity's semantics, no separate validation
        needed here.

        Returns CallResult regardless of allow/deny so the caller can always
        write a complete audit entry.
        """
        import time

        t0 = time.perf_counter()
        called_at = datetime.now(UTC)
        sensitivity_before = self._session.max_sensitivity
        would_have_denied = False

        # Step 0: serialize the request before any early refusal so the audit
        # entry can retain a stable request hash even when no catalog entry is
        # available. JSON-RPC ingress already guarantees JSON-compatible args;
        # direct callers still get the normal fault-finalization path if this
        # serialization fails.
        _finalization.failure_stage = "request_serialization"
        _validate_json_numbers(arguments)
        _payload_bytes = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        request_payload_hash = f"sha256:{hashlib.sha256(_payload_bytes).hexdigest()}"
        _finalization.request_payload_hash = request_payload_hash

        # Step 1: execution correlation is unavailable until binding and
        # persistence contracts are complete; supplied IDs must be refused
        # before health/catalog checks or any upstream discovery. The entry is
        # not known yet, so the refusal carries request context and a null
        # server. Omission returns immediately and preserves the normal path.
        _finalization.failure_stage = "execution_admission"
        execution_refusal = self._check_execution_available(
            _finalization,
            execution_id=execution_id,
            call_id=call_id,
            tool_name=tool_name,
            entry=None,
            request_payload_hash=request_payload_hash,
            sensitivity_before=sensitivity_before,
            workflow_id=workflow_id,
            t0=t0,
            called_at=called_at,
        )
        if execution_refusal is not None:
            return execution_refusal

        # Step 2: health check (attestation staleness, catalog drift)
        _finalization.failure_stage = "health_check"
        unhealthy_reason = self._check_health()
        if unhealthy_reason is not None:
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason=unhealthy_reason,
                latency_us=int((time.perf_counter() - t0) * 1_000_000),
                audit_entry_hash=self._audit.chain_tip,
            )

        # Step 3: catalog lookup
        _finalization.failure_stage = "catalog_lookup"
        entry = self._catalog.lookup(tool_name)
        if entry is None:
            deny_reason = f"Tool '{tool_name}' not in attested catalog"
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=None,
                policy_decision="deny",
                policy_rule_matched="catalog_miss",
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"catalog": "deny"},
                call_id=call_id,
                catalog_entry=None,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason=deny_reason,
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )

        _finalization.server_identity = entry.server.url

        # Sink admission precedes even discovery: stdio discovery starts a
        # child inside the gateway isolation domain. Recheck at Cedar admission
        # below after discovery awaits in case session classification increased.
        if self._sink_policy is not None:
            _finalization.failure_stage = "sink_admission"
            try:
                self._sink_policy.require(
                    tool=tool_name,
                    labels=(sensitivity_before, self._session.max_sensitivity,
                            entry.sensitivity_level, *(() if declared_data_class is None
                                                       else (declared_data_class,))),
                    order=self._sink_order,
                )
            except PolicyDeny as exc:
                self._append_call_terminal(
                    _finalization, "tool_call", call_id=call_id, tool_name=tool_name,
                    server_identity=entry.server.url, policy_decision="deny",
                    policy_rule_matched=str(exc), request_payload_hash=request_payload_hash,
                    session_sensitivity_before=sensitivity_before,
                    session_sensitivity_after=self._session.max_sensitivity,
                    workflow_id=workflow_id,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000
                self._record_call(
                    tool_name=tool_name, called_at=called_at, duration_ms=elapsed_ms,
                    allowed=False, sensitivity_before=sensitivity_before,
                    stage_results={"sink_policy": "deny"}, call_id=call_id,
                    catalog_entry=entry, policy_decision="deny",
                )
                return CallResult(
                    call_id=call_id, tool_name=tool_name, allowed=False,
                    would_have_denied=False, response=None, deny_reason=str(exc),
                    latency_us=int(elapsed_ms * 1000), audit_entry_hash=self._audit.chain_tip,
                )

        # Step 3a (#521): does this server still offer what we approved? First
        # contact with each server only, so the cost is one tools/list per server
        # per session. Placed after the catalog lookup because it needs the entry
        # to know which server to ask, and before the policy decision because a
        # server that has been swapped underneath us should not reach Cedar at all.
        _finalization.failure_stage = "upstream_drift_check"
        if await self._check_upstream_drift(entry):
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"catalog": "deny"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason="catalog_drift",
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )

        # #479 piece 2: this call's own class, catalog floor raised by any
        # declared_data_class. _max_sensitivity can only return the higher of
        # the two labels, ties favour the catalog value, so an unrecognised or
        # lower declared value is harmless without any separate validation.
        effective_data_class: str | None = (
            _max_sensitivity(
                entry.sensitivity_level, declared_data_class, self._session.sensitivity_order
            )
            if declared_data_class is not None
            else None
        )

        # Step 3b: break-glass warning - log and audit every call via an exception entry
        if entry.catalog_exception:
            logger.warning(
                "BREAK_GLASS_ACTIVE: tool=%s call_id=%s server=%s",
                tool_name,
                call_id,
                entry.server.url,
            )
            self._audit.append(
                "break_glass_used",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="allow",
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
            )

        # Step 4: Cedar policy evaluation
        _finalization.failure_stage = "policy_evaluation"
        cedar_context = self._build_cedar_context(
            tool_name, arguments, workflow_id, effective_data_class
        )
        policy_rule: str | None = None
        ingress_advice: dict[str, str] = {}
        try:
            if self._sink_policy is not None:
                self._sink_policy.require(
                    tool=tool_name,
                    labels=(sensitivity_before, self._session.max_sensitivity,
                            entry.sensitivity_level, *(() if declared_data_class is None
                                                       else (declared_data_class,))),
                    order=self._sink_order,
                )
            decision = self._policy.evaluate(cedar_context)
            policy_rule = decision.rule_matched
            would_have_denied = decision.would_have_denied
            ingress_advice = decision.advice
        except PolicyDeny as exc:
            # AARM R4: the call is blocked either way, and which of DENY,
            # STEP_UP, or DEFER applies comes from the matched policies'
            # annotations and is classified on the exception. Recording the
            # specific decision is what lets an auditor tell "refused" apart
            # from "needs an approver", which the caller also learns from
            # `advice` below.
            denied_as = audit_value(exc.aarm_decision)
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision=denied_as,
                policy_rule_matched=str(exc),
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"policy": denied_as},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision=denied_as,
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason=str(exc),
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
                advice=exc.advice or None,
            )
        except Exception as exc:
            # POLICY-003: Cedar backend raised an unexpected exception (e.g. malformed
            # policy). Write a fault audit entry so the incident is traceable, then
            # re-raise so server.py can return a generic 500.
            logger.error("CEDAR_FAULT: tool=%s exception_type=%s", tool_name, type(exc).__name__)
            self._finalize_unexpected_call_failure(
                _finalization,
                exc,
                call_id=call_id,
                tool_name=tool_name,
                workflow_id=workflow_id,
            )
            raise

        # Step 5a: native pre-call interception: per-agent rate limiting,
        # parameter sanitization, and allow/deny. Fail closed on internal errors.
        _finalization.failure_stage = "ingress_gateway"
        agt_allowed, agt_reason = self._mcp_gateway.intercept_tool_call(
            agent_id=self._session.session_id,
            tool_name=tool_name,
            params=arguments,
        )
        if not agt_allowed:
            logger.warning("Runtime gateway rejected call: tool=%s reason=%s", tool_name, agt_reason)
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="deny",
                policy_rule_matched=f"agt_gateway:{agt_reason[:200]}",
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"agt_gateway": "deny"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=would_have_denied,
                response=None,
                deny_reason=agt_reason,
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )

        # Step 5b: forward to the attested upstream MCP server.
        if self._trace_gate is not None:
            # Provenance and policy were awaited above. The token may have
            # expired or been refreshed, or the catalog entry changed, meanwhile.
            current_action = self.trace_action(
                call_id, tool_name, arguments, workflow_id, declared_data_class
            )
            try:
                self._trace_gate.recheck(
                    _finalization.trace_handle,
                    action=current_action,
                    policy_digest=self._policy.bundle_hash,
                )
            except ValueError as exc:
                self._append_call_terminal(
                    _finalization,
                    "tool_call",
                    call_id=call_id,
                    tool_name=tool_name,
                    policy_decision="deny",
                    policy_rule_matched="trace:stale",
                )
                return CallResult(
                    call_id=call_id,
                    tool_name=tool_name,
                    allowed=False,
                    would_have_denied=False,
                    response=None,
                    deny_reason=str(exc),
                    latency_us=0,
                    audit_entry_hash=self._audit.chain_tip,
                )
        _finalization.failure_stage = "upstream_invocation"
        response_size_exceeded = False
        try:
            response_text = await self._forward_to_upstream(
                call_id,
                entry,
                tool_name,
                arguments,
                finalization=_finalization,
            )
            _finalization.effect_boundary_state = _EffectBoundaryState.TRANSPORT_RESPONSE_RECEIVED
        except ResponseSizeExceeded:
            # Reuse the ordinary size-denial path without parsing or scanning a
            # partial body, or pretending that the upstream was never invoked.
            response_size_exceeded = True
            response_text = ""
        except (UpstreamUnavailable, UpstreamToolError) as exc:
            # An upstream error message can contain the complete private input.
            logger.warning("Upstream call failed: tool=%s code=%s", tool_name, exc.code)
            self._append_call_terminal(
                _finalization,
                "fault",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="fault",
                policy_rule_matched=f"upstream:{exc.code}",
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                detail={
                    "error_code": exc.code,
                    "failure_stage": _finalization.failure_stage,
                    "effect_boundary": _finalization.effect_boundary_label,
                    "effect_boundary_state": _finalization.effect_boundary_state.value,
                    "terminal_disposition": _finalization.terminal_disposition,
                    "external_execution_evidence_state": "unavailable_or_unbound",
                },
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"upstream": "fault"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="fault",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=would_have_denied,
                response=None,
                deny_reason=f"upstream_error:{exc.code}",
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )

        # Step 3c: response size guard (DOS-002) before scanning.
        _finalization.failure_stage = "response_size_check"
        if response_size_exceeded or len(response_text.encode()) > self._config.max_response_size_bytes:
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="deny",
                policy_rule_matched="response_size_exceeded",
                request_payload_hash=request_payload_hash,
                response_inspection_result="size_exceeded",
                detail={
                    "error_code": "RESPONSE_SIZE_EXCEEDED",
                    "effect_boundary_state": _finalization.effect_boundary_state.value,
                    "terminal_disposition": _finalization.terminal_disposition,
                    "external_execution_evidence_state": "unavailable_or_unbound",
                },
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"inspection": "size_exceeded"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=would_have_denied,
                response=None,
                deny_reason="response_size_exceeded",
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )

        # Step 3d: native response interception: injection / credential / PII scan.
        _finalization.failure_stage = "response_scan"
        scan = self._mcp_gateway.intercept_tool_response(
            agent_id=self._session.session_id,
            tool_name=tool_name,
            response_content=response_text,
        )
        injection_detected = bool(scan.threats)
        if not scan.allowed:
            _finalization.response_inspection_result = "injection_detected"
            await self._session.apply_inspection(
                call_id=call_id,
                sensitivity_tags=(
                    [entry.sensitivity_level, declared_data_class]
                    if declared_data_class is not None
                    else [entry.sensitivity_level]
                ),
                injection_detected=injection_detected,
                for_reset_count=_finalization.reset_count,
                response_allowed=False,
            )
            threat_categories = ",".join(
                sorted({str(t.get("category", "unknown")) for t in scan.threats})
            )
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="deny",
                policy_rule_matched=f"response_scan:{threat_categories[:200]}",
                request_payload_hash=request_payload_hash,
                response_inspection_result="injection_detected",
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
                effective_data_class=effective_data_class,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"response_scan": "deny"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=would_have_denied,
                response=None,
                deny_reason="response_blocked_by_scanner",
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )
        # Scanner may have sanitized the content (ResponsePolicy.SANITIZE).
        agt_result: str = scan.content if scan.content is not None else response_text

        # Scanner sanitization is not schema-surplus stripping. Validate the
        # scanned content and bind only the bytes that may reach egress.
        _finalization.failure_stage = "response_schema"
        schema_result, schema_bytes = _stage2_schema_validation(agt_result.encode(), entry)
        if schema_result.decision == "deny":
            _finalization.response_inspection_result = "schema_violation"
            await self._session.apply_inspection(
                call_id=call_id,
                sensitivity_tags=(
                    [entry.sensitivity_level, declared_data_class]
                    if declared_data_class is not None
                    else [entry.sensitivity_level]
                ),
                injection_detected=injection_detected,
                for_reset_count=_finalization.reset_count,
                response_allowed=False,
            )
            self._append_call_terminal(
                _finalization,
                "tool_call",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="deny",
                policy_rule_matched="response_schema_violation",
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
                workflow_id=workflow_id,
                effective_data_class=effective_data_class,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self._record_call(
                tool_name=tool_name,
                called_at=called_at,
                duration_ms=elapsed_ms,
                allowed=False,
                sensitivity_before=sensitivity_before,
                stage_results={"schema": "deny"},
                call_id=call_id,
                catalog_entry=entry,
                policy_decision="deny",
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=would_have_denied,
                response=None,
                deny_reason="response_schema_violation",
                latency_us=int(elapsed_ms * 1000),
                audit_entry_hash=self._audit.chain_tip,
            )
        _finalization.response_inspection_result = (
            "surplus_stripped"
            if schema_result.stripped_fields and entry.schema_validation_mode == "redact"
            else "pass"
        )
        agt_result = schema_bytes.decode()

        # Bind post-scan facts before any cancellable or fallible session/egress
        # processing. The hash is bound first so an evidence-parser failure still
        # preserves the exact response bytes that were available.
        _finalization.failure_stage = "response_binding"
        response_bytes: bytes = agt_result.encode()
        _finalization.response_payload_hash = f"sha256:{hashlib.sha256(response_bytes).hexdigest()}"
        _finalization.failure_stage = "external_evidence_extraction"
        _finalization.external_execution_evidence = _extract_external_execution_evidence(agt_result)

        # Step 4: session update from response sensitivity
        # AUTH-002: lock protects against race with concurrent session reset requests.
        # Sensitivity comes from the attested catalog entry's declared level, raised
        # by declared_data_class if the caller declared one (#479 piece 2).
        response_sensitivity = (
            [entry.sensitivity_level, declared_data_class]
            if declared_data_class is not None
            else [entry.sensitivity_level]
        )
        injection_scanner = "agt_response_scanner" if injection_detected else None
        injection_pattern = (
            ",".join(sorted({str(t.get("category", "unknown")) for t in scan.threats}))
            if injection_detected
            else None
        )
        injection_threshold = None
        _finalization.failure_stage = "session_update"
        applied = await self._session.apply_inspection(
            call_id=call_id,
            sensitivity_tags=response_sensitivity,
            injection_detected=injection_detected,
            response_allowed=True,
            for_reset_count=_finalization.reset_count,
        )
        if not applied:
            logger.warning(
                "SESSION_RESET_RACE: response for call_id=%s dropped from session "
                "state; the session it was issued under was closed by a reset",
                call_id,
            )

        # Step 5: egress Cedar policy check
        _finalization.failure_stage = "egress_policy"
        try:
            if self._sink_policy is not None:
                self._sink_policy.require(
                    tool=None,
                    labels=(sensitivity_before, self._session.max_sensitivity,
                            entry.sensitivity_level, *(() if declared_data_class is None
                                                       else (declared_data_class,))),
                    order=self._sink_order,
                )
            # Rebuilt now so session_max_sensitivity covers this response
            # and anything a concurrent call added while it was in flight.
            egress_decision = self._policy.authorize_egress(
                tool_name, response_bytes, self._session, workflow_id=workflow_id,
                call_context=self._build_cedar_context(
                    tool_name, arguments, workflow_id, effective_data_class
                ),
            )
            egress_would_deny = egress_decision.would_have_denied
            egress_advice = egress_decision.advice
        except PolicyDeny as exc:
            egress_deny_reason = str(exc)
            self._append_call_terminal(
                _finalization,
                "egress_denied",
                call_id=call_id,
                tool_name=tool_name,
                server_identity=entry.server.url,
                policy_decision="deny",
                policy_rule_matched=egress_deny_reason,
                request_payload_hash=request_payload_hash,
                session_sensitivity_before=sensitivity_before,
                session_sensitivity_after=self._session.max_sensitivity,
            )
            return CallResult(
                call_id=call_id,
                tool_name=tool_name,
                allowed=False,
                would_have_denied=False,
                response=None,
                deny_reason=egress_deny_reason,
                latency_us=int((time.perf_counter() - t0) * 1_000_000),
                audit_entry_hash=self._audit.chain_tip,
                advice=exc.advice or None,
            )

        # Merge egress advisory flag into the overall would_have_denied
        would_have_denied = would_have_denied or egress_would_deny
        advisory_advice = {**ingress_advice, **egress_advice}

        # Step 6: audit chain write
        _finalization.failure_stage = "terminal_persistence"
        policy_decision: Any = "advisory_deny" if would_have_denied else "allow"
        latency_us = int((time.perf_counter() - t0) * 1_000_000)
        # #293: bind the outcome into the audit entry. Hash exactly the bytes the
        # egress check saw (post-scan, possibly sanitized) so a verifier can match
        # the audited response against what the caller actually received.
        response_payload_hash = _finalization.response_payload_hash
        # Evidence class: what a verifier can conclude about where this response
        # came from. tls-pinned when a network upstream has a real cert pin;
        # spawn-measured when the gateway digested a stdio server's entrypoint
        # against the catalog before exec'ing it. The two are not comparable and
        # are deliberately not collapsed: one identifies an endpoint, the other
        # identifies code.
        from cmcp_runtime.mcp import tls_pinning as _tls_mod

        if entry is not None and entry.server.is_stdio:
            spawned = self._stdio_servers.get(_server_execution_key(entry))
            # A stdio response with no spawned server on record is not something
            # to guess about; hash-only is the honest floor.
            evidence_class = (
                spawned.evidence_class
                if spawned is not None and spawned.evidence_class
                else "hash-only"
            )
        else:
            _fp = entry.server.tls_fingerprint if entry else ""
            evidence_class = (
                "tls-pinned"
                if entry
                and entry.server.url.startswith("https://")
                and _fp
                and _fp != _tls_mod.PLACEHOLDER_FINGERPRINT
                else "hash-only"
            )
        # INJECT-003: include injection scanner and pattern in audit detail when detected
        injection_detail: dict[str, str | int | float] | None = (
            {
                "injection_scanner": str(injection_scanner or "unknown")[:128],
                "matched_pattern": str(injection_pattern or "unknown")[:256],
                # INJECT-007: include threshold so the decision is replayable under config changes
                **(
                    {"injection_threshold": float(injection_threshold)}
                    if isinstance(injection_threshold, int | float)
                    else {}
                ),
            }
            if injection_detected
            else None
        )
        if _finalization.upstream_is_error:
            # The tool ran and reported failure: recorded with the call, so the
            # audit does not read as a success.
            injection_detail = {**(injection_detail or {}), "upstream_is_error": True}
        _finalization.failure_stage = "terminal_persistence"
        self._append_call_terminal(
            _finalization,
            "tool_call",
            call_id=call_id,
            tool_name=tool_name,
            server_identity=entry.server.url,
            policy_decision=policy_decision,
            policy_rule_matched=policy_rule,
            latency_us=latency_us,
            request_payload_hash=request_payload_hash,
            response_payload_hash=response_payload_hash,
            evidence_class=evidence_class,
            session_sensitivity_before=sensitivity_before,
            session_sensitivity_after=self._session.max_sensitivity,
            workflow_id=workflow_id,
            detail=injection_detail,
            external_execution_evidence=_finalization.external_execution_evidence,
            effective_data_class=effective_data_class,
        )

        # Step 6: call log record + suspicious-sequence check
        _finalization.failure_stage = "post_terminal_bookkeeping"
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self._record_call(
            tool_name=tool_name,
            called_at=called_at,
            duration_ms=elapsed_ms,
            allowed=True,
            sensitivity_before=sensitivity_before,
            stage_results={"policy": str(policy_decision)},
            call_id=call_id,
            catalog_entry=entry,
            policy_decision=str(policy_decision),
            response_sensitivity_tags=list(response_sensitivity or []),
        )

        return CallResult(
            call_id=call_id,
            tool_name=tool_name,
            allowed=True,
            would_have_denied=would_have_denied,
            response=agt_result,
            deny_reason=None,
            latency_us=latency_us,
            audit_entry_hash=self._audit.chain_tip,
            advice=advisory_advice or None,
            upstream_is_error=_finalization.upstream_is_error,
        )
