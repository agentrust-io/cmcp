# Error Code Registry

When cMCP refuses a request or fails, it returns a short code such as `POLICY_DENY` that says why. This page is the full list, with the HTTP status and log level for each code and the page that defines it. Use it to look up an error you have seen or to handle errors in your own code.

This is the normative registry for all error codes used across the cMCP Runtime. Every error code MUST be registered here before it is referenced in code, configuration, or other spec documents. Implementations MUST NOT emit error codes that do not appear in this registry.

## How a refused `tools/call` is returned

MCP separates two kinds of failure, and cMCP follows it. Both are sent with HTTP 200, because MCP clients treat any other status on the MCP endpoint as a broken connection.

- **The call was refused or failed** (policy deny, the kill switch, a response refused after inspection, an upstream failure, a gateway that cannot serve calls): a tool execution error. The result has `isError: true` and a short text for the model, such as `Refused by policy`; the internal reason is never included (INJECT-003). The `error_code`, `call_id`, `audit_entry_hash`, and any `advice` or `receipt` are under `result._cmcp`, where a successful call carries its metadata, and the same under `result._meta["io.agentrust/cmcp"]`, where MCP SDK clients keep them (the Python SDK 2.x drops `_cmcp`).
- **The request itself was wrong** (an unknown tool, invalid params) or the gateway faulted: a JSON-RPC error, `-32602` or `-32603`, with the `error_code` in `error.data`.

A permitted call whose tool ran and reported its own failure (its result had `isError: true`) is neither: the gateway did not stop it. It reaches the caller as the tool reported it, `isError: true` with the tool's own content, and its `_cmcp` / `_meta` carry no `error_code`, as for a successful call. A tool error with no `error_code` is therefore the tool's failure; one with an `error_code` is the gateway's refusal or a failure it reports.

In the table, "200, tool error" and "200, JSON-RPC error" name these two shapes. What each refusal carries:

| refused because | shape | carries |
|---|---|---|
| policy, inspection, an upstream failure, a gateway that cannot serve calls | tool error, `result._cmcp` | `error_code`, `call_id`, `session_id` when there is a session, `audit_entry_hash` when the call was audited, `advice` when the policy bundle gives some |
| the kill switch (`KILL_SWITCH_TRIPPED`) | tool error, `result._cmcp` | `error_code`, `call_id`, `agent_id`, and `receipt` (the signed refusal receipt) when there is a session; no `audit_entry_hash`: the call is refused before it is audited, and the receipt is its evidence |
| an unknown tool (`TOOL_NOT_IN_CATALOG`) | JSON-RPC error `-32602` | `error.data`: `error_code`, `call_id` |
| malformed params (`MCP_INVALID_PARAMS`) | JSON-RPC error `-32602` | `error.data`: `error_code` only; the call is refused before it exists, so there is no `call_id` |
| a gateway fault (`TEE_FAULT`) | JSON-RPC error `-32603` | `error.data`: `error_code`, `call_id` |
| a malformed request (`MCP_INVALID_REQUEST`) | JSON-RPC error `-32600`, HTTP 400 | `error.data`: `error_code` |

Which code a refusal carries is deliberate. A refusal the agent can act on, and that tells it nothing it does not already know, carries its own code: `RESPONSE_SIZE_EXCEEDED`, `ATTESTATION_STALE`, `CATALOG_DRIFT_DETECTED`, `UPSTREAM_UNAVAILABLE`, `UPSTREAM_TOOL_ERROR`, `KILL_SWITCH_TRIPPED`, and `TOOL_NOT_IN_CATALOG`. Every other refusal is sent as `POLICY_DENY`: a Cedar decision, a policy signed by a revoked key (`POLICY_SIGNING_KEY_REVOKED`), and a response stopped by inspection, whose specific code (`RESPONSE_INJECTION_DETECTED`, `RESPONSE_SCHEMA_VIOLATION_STRICT`) is recorded in the audit chain only ("audit only" in the table). A prompt-injected agent must not learn what caught it. "Reserved, not sent" marks a code defined for a refusal that cMCP reports in another way today: a refusal for session sensitivity comes from the Cedar policy, as `POLICY_DENY`.

## Runtime Errors

| error_code | HTTP status | log level | description | spec reference |
|---|---|---|---|---|
| `MEASUREMENT_UNAVAILABLE` | 500 / startup | FATAL (production); WARN (dev mode) | Code/configuration/policy measurement or a TPM/NV operation failed; production startup aborts. `CMCP_DEV_MODE` warns and continues without established gateway measurement. Inspect diagnostic detail and recovery guidance; do not infer TPM replacement or rotate a signing key solely from this code | [failure-modes.md](failure-modes.md#measurement-unavailable-at-startup) |
| `ATTESTATION_REPORT_UNAVAILABLE` | 503 | FATAL | TEE provider did not return an attestation report within timeout | [failure-modes.md FM-1](failure-modes.md) |
| `ATTESTATION_PROVIDER_UNSUPPORTED` | 500 | FATAL | No supported TEE provider detected and `CMCP_DEV_MODE` is not set | [attestation.md §1.1](attestation.md) |
| `POLICY_HASH_MISMATCH` | 500 | FATAL | Measured policy bundle hash does not match deployment manifest | [failure-modes.md FM-4](failure-modes.md) |
| `POLICY_RELOAD_PINNED_HASH` | 500 | FATAL | `policy_reload_interval_seconds > 0` configured alongside a pinned `CMCP_POLICY_HASH`. Every reload is validated against that hash, so a changed bundle could never be installed; refused at startup rather than appearing to work | [policy-hot-reload.md](policy-hot-reload.md) |
| `POLICY_SIGNATURE_INVALID` | 500 | FATAL | A policy bundle's manifest signature is absent, malformed, or does not verify under the pinned `CMCP_POLICY_SIGNING_KEY`; or its `version` did not increase, which would allow a genuinely signed older bundle to be replayed | [policy-hot-reload.md](policy-hot-reload.md) |
| `POLICY_SIGNING_KEY_INVALID` | 500 | FATAL | `CMCP_POLICY_SIGNING_KEY` or `CMCP_POLICY_SUCCESSOR_SIGNING_KEY` is not a 32-byte Ed25519 public key, the two are equal, or a successor is set without a current key | [configuration.md](../configuration.md) |
| `POLICY_SIGNING_KEY_REVOKED` | startup; at runtime audit only, sent as `POLICY_DENY` | FATAL at startup, WARN at runtime | A policy bundle verifies only under a revoked policy signing key and is refused; or the policy in force was signed by a key revoked since it was installed, so every tool call is refused in every enforcement mode until a bundle signed by a trusted key is installed; or every pinned key is revoked | [policy-hot-reload.md](policy-hot-reload.md#revocation-without-a-restart) |
| `POLICY_KEY_REVOCATION_INVALID` | none (logged) | WARN | A statement in `signing-key-revocations.json` was refused: malformed, not signed by the current or successor key, or naming a key other than the current one. It is skipped; other statements and the bundle reload still proceed | [policy-hot-reload.md](policy-hot-reload.md#revocation-without-a-restart) |
| `CONFORMANCE_PROFILE_UNSATISFIED` | 500 | FATAL | A named `conformance_profile` requires something the deployment has not configured; `aarm` requires an Agent Manifest binding (AARM R6) | [STATUS.md](https://github.com/agentrust-io/cmcp/blob/main/STATUS.md) |
| `CATALOG_HASH_MISMATCH` | 500 | FATAL | Measured catalog hash does not match deployment manifest | [attestation.md §5](attestation.md) |
| `CATALOG_RESTART_REQUIRED` | startup | FATAL | Runtime catalog mutation was configured, but routing authority remains immutable until a newly pinned gateway restart | [catalog-lifecycle.md](catalog-lifecycle.md) |
| `AGENT_MANIFEST_BINDING_FAILED` | 500 | FATAL | Signed Agent Manifest signature, authenticated subject, policy hash, or catalog hash did not match the runtime session inputs | [session-policy.md](session-policy.md) |
| `TOOL_NOT_IN_CATALOG` | 200, JSON-RPC error -32602 | WARN | Agent requested a tool not present in the attested catalog | [cedar-policy.md](cedar-policy.md) |
| `POLICY_DENY` | 200, tool error | INFO | Cedar policy evaluation returned deny for this call | [cedar-policy.md](cedar-policy.md) |
| `KILL_SWITCH_TRIPPED` | 200, tool error | WARN | The calling agent is blocked by the kill switch; the refusal carries the signed receipt in `_cmcp.receipt` | [kill-switch.md](../tutorials/kill-switch.md) |
| `CATALOG_TOOL_NAME_COLLISION` | 500 | FATAL | Two catalog entries register the same `tool_name` | [tool-identity.md](tool-identity.md) |
| `CATALOG_DRIFT_DETECTED` | 200, tool error | ERROR | Upstream server changed a tool definition since catalog was sealed | [attestation.md §5](attestation.md) |
| `UPSTREAM_UNAVAILABLE` | 200, tool error | WARN | The upstream MCP server could not be reached, so the call did not complete | [failure-modes.md](failure-modes.md) |
| `UPSTREAM_TOOL_ERROR` | 200, tool error | WARN | The upstream MCP server answered the call with a JSON-RPC error; also sent for any other upstream failure. Not sent for a tool result with `isError: true`, which reaches the caller as the tool reported it, with no `error_code` | [failure-modes.md](failure-modes.md) |
| `MCP_PARSE_FAILURE` | 400 | WARN | Incoming MCP JSON-RPC message failed to parse | [failure-modes.md FM-5](failure-modes.md) |
| `MCP_INVALID_REQUEST` | 400 | WARN | Parsed JSON is not a valid JSON-RPC request shape | [failure-modes.md FM-5](failure-modes.md) |
| `MCP_INVALID_PARAMS` | 200, JSON-RPC error -32602 | WARN | A `tools/call` whose `name` is not a string, whose `arguments` are not an object, or whose arguments exceed the depth, key-count or string-length caps | [failure-modes.md FM-5](failure-modes.md) |
| `RESPONSE_SIZE_EXCEEDED` | 200, tool error | WARN | Tool response exceeds `max_response_size_bytes` | [response-inspection.md Stage 1](response-inspection.md) |
| `RESPONSE_INJECTION_DETECTED` | audit only; sent as `POLICY_DENY` | ERROR | Response inspection detected indirect injection pattern | [response-inspection.md Stage 4](response-inspection.md) |
| `RESPONSE_SCHEMA_VIOLATION_STRICT` | audit only; sent as `POLICY_DENY` | WARN | Tool response contains fields outside approved `output_schema` (strict mode) | [response-inspection.md Stage 2](response-inspection.md) |
| `SESSION_SENSITIVITY_POLICY_DENY` | reserved, not sent | INFO | Call denied due to session sensitivity state | [session-policy.md](session-policy.md) |
| `SESSION_RESET_REQUIRED` | reserved, not sent | INFO | Agent attempted call that requires session reset first | [session-policy.md](session-policy.md) |
| `SESSION_STATE_STORE_UNAVAILABLE` | startup | FATAL | A configured `session_state_path` could not be opened, so the gateway would run without the cross-instance session-state persistence the operator configured | [configuration.md](../configuration.md) |
| `SEALED_KEY_DIGEST_MISMATCH` | startup | FATAL | `attestation.seal_signing_key` is on and no sealed key exists for this gateway digest, or the TPM refused to unseal under it. The code, policy or configuration changed without `cmcp key reseal` | [attestation.md §4.2](attestation.md) |
| `SEALED_KEY_TPM_CHANGED` | startup | FATAL | The sealed key does not belong to this TPM: another host, the TPM was cleared, or the store was altered. A TPM that fails to answer is `SEALED_KEY_UNAVAILABLE` instead | [attestation.md §4.2](attestation.md) |
| `SEALED_KEY_MISSING` | startup | FATAL | This TPM has a sealed-key gate but there is no sealed key store for it. Restore the store or run `cmcp key rotate` | [attestation.md §4.2](attestation.md) |
| `SEALED_KEY_PUBLIC_KEY_MISMATCH` | startup | FATAL | The stored public key does not match the secret the TPM unsealed | [attestation.md §4.2](attestation.md) |
| `SEALED_KEY_LOCKED` | startup | FATAL | Another process holds the sealed key store | [attestation.md §4.2](attestation.md) |
| `SEALED_KEY_UNAVAILABLE` | startup | FATAL | The TPM, tpm2-pytss or the sealed key store could not be used, or the gateway could not be measured | [attestation.md §4.2](attestation.md) |
| `TEE_FAULT` | 200, JSON-RPC error -32603 | ERROR | TEE process fault during call execution | [failure-modes.md FM-3](failure-modes.md) |
| `ATTESTATION_STALE` | 200, tool error | WARN | Attestation report validity period has expired | [attestation.md §3](attestation.md) |
| `BREAK_GLASS_ACTIVE` | 200 | WARN | Call allowed via catalog exception (break-glass procedure active) | [tool-identity.md](tool-identity.md) |

## Verification Library Errors

The following error codes are defined and documented in [verification-library.md](verification-library.md). They are listed here for cross-reference completeness; the verification library spec is authoritative for their semantics.

| error_code |
|---|
| `UNSUPPORTED_PROVIDER` |
| `SIGNATURE_INVALID` |
| `PUBLIC_KEY_NOT_BOUND` |
| `POLICY_HASH_MISMATCH` |
| `CATALOG_HASH_MISMATCH` |
| `AGENT_MANIFEST_MISMATCH` |
| `ATTESTATION_STALE` |
| `CHAIN_BROKEN` |
| `CLAIM_MALFORMED` |
| `EXTERNAL_EVIDENCE_VERIFICATION_FAILED` |

> Note: `POLICY_HASH_MISMATCH`, `CATALOG_HASH_MISMATCH`, and `ATTESTATION_STALE` appear in both tables. The Runtime emits them during startup or request handling; the verification library emits them during offline or client-side verification. The semantics are consistent across both contexts.
