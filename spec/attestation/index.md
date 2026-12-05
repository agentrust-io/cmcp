# Attestation Specification

**Document status:** Draft v0.1\
**Applies to:** cMCP Runtime, all TEE providers\
**Related issues:** #5, #6, #23, #33, #38

Attestation is a signed report from the hardware saying what software is running and how the machine is set up. This page sets out how cMCP collects that report, how it chains its log of decisions so that later edits show, how it keeps the evidence fresh, how it handles signing keys, and how it pins the list of approved tools. It is written for people building or checking a verifier; for a guided walk-through, start with the [TEE attestation tutorial](https://cmcp.agentrust-io.com/tutorials/tee-attestation/index.md).

______________________________________________________________________

## Overview

The cMCP Runtime produces TRACE Claims: signed, hardware-attested proof artifacts that allow a verifier to confirm that a specific set of MCP tool calls was evaluated against a specific policy bundle inside a verified TEE, without trusting the operator. This document is the authoritative specification for how attestation evidence is collected, how the audit chain is constructed, how freshness is enforced, how keys are managed, and how tool catalog integrity is maintained.

______________________________________________________________________

## Section 1 - Provider Detection

### 1.1 Auto-Detection Algorithm

At runtime startup, the process probes for TEE providers in the following fixed order. The first provider whose conditions are satisfied is selected. Only one provider is active per runtime instance.

```
probe_order = ["tpm", "sev-snp", "tdx"]
```

The detection loop:

```
for provider in probe_order:
    if detect(provider):
        active_provider = provider
        break
else:
    if DEVELOPMENT_MODE:
        active_provider = "software-only"
    else:
        FATAL: no TEE provider found, refusing to start
```

Production deployments must not start if no hardware TEE is available. The `DEVELOPMENT_MODE` flag (environment variable `CMCP_DEV_MODE=1`) enables the software-only fallback exclusively for local development and CI pipelines.

### 1.2 Per-Provider Detection Conditions

#### TPM (Medium Assurance)

Detection conditions (all of):

- `/dev/tpm0` or `/dev/tpmrm0` exists. A TPM reachable only through a configured TCTI with no local device node, such as a `swtpm` socket, is not detected.
- The backend the report uses reads PCRs 0 through 7 from the SHA-256 bank: eight digests of 32 bytes each. The backend is `tpm2-pytss` ESAPI on the default TCTI when that package is installed, `tpm2_pcrread` otherwise; detection and the report use the same one. A TPM that reads only SHA-1 is not detected.

When a device node exists but the read fails, the reason is logged in development mode and named in the startup error otherwise; a device node this user cannot read and write is named as a possible cause.

What goes in `attestation_report.measurement`:

```
measurement = SHA-256(PCR0 || PCR1 || PCR2 || PCR3 || PCR4 || PCR5 || PCR6 || PCR7)
```

Each PCR value is the raw 32-byte SHA-256 digest read from the TPM. Concatenation is in bank index order (0 through 7), no separators. The result is a 32-byte SHA-256 digest encoded as lowercase hex. The PCR bank used is SHA-256. If the SHA-256 read fails after detection and the SHA-1 bank reads, the report concatenates the raw 20-byte SHA-1 values instead, logs a warning, and is downgraded to `provider: "software-only"` with `attestation_report.measurement_note: "sha1-bank-fallback"`.

Quote generation: the gateway calls `TPM2_Quote` with `qualifying_data` set to the first 32 bytes of the §3.3 nonce: the `JWK_thumbprint(tee_public_key)`: because TPM `qualifying_data` carries a single digest. A verifier re-derives the thumbprint from `cnf.jwk.x` and checks it against the quote's `qualifying_data`. The quote and its signature are stored in `attestation_report.raw_evidence` (base64-encoded) for verifier use. A report without a quote, from the `tpm2_pcrread` backend or after a quote that failed, is an unsigned PCR read: it is downgraded to `provider: "software-only"` with `measurement_note: "tpm-pcr-read-unsigned"`.

A gateway outside development mode refuses to start on any `software-only` report, whichever provider produced it (section 1.3).

#### SEV-SNP (High Assurance)

Detection conditions (all of):

- `/dev/sev-guest` exists and is readable by the runtime process, AND
- The processor vendor string (CPUID leaf 0) equals `"AuthenticAMD"`.

What goes in `attestation_report.measurement`:

```
measurement = SNP_REPORT.measurement
```

`SNP_REPORT.measurement` is the 48-byte launch measurement field from the AMD SEV-SNP attestation report, encoded as lowercase hex (96 characters). It is obtained by calling `ioctl(fd, SNP_GET_REPORT, &req)` on `/dev/sev-guest` with the 64-byte `report_data` field set to the §3.3 nonce (`JWK_thumbprint(tee_public_key) || random_salt`, which fills the field exactly).

The full SNP report structure is stored in `attestation_report.raw_evidence` (base64-encoded) for verifier use.

#### TDX (High Assurance)

Detection conditions (all of):

- `/dev/tdx-guest` exists and is readable by the runtime process, AND
- The processor vendor string (CPUID leaf 0) equals `"GenuineIntel"`.

What goes in `attestation_report.measurement`:

```
measurement = {
  "mrtd": TDREPORT.TDINFO.MRTD,
  "rtmr0": TDREPORT.TDINFO.RTMR[0],
  "rtmr1": TDREPORT.TDINFO.RTMR[1],
  "rtmr2": TDREPORT.TDINFO.RTMR[2],
  "rtmr3": TDREPORT.TDINFO.RTMR[3]
}
```

Each value is a 48-byte SHA-384 digest encoded as lowercase hex (96 characters). `MRTD` is the measurement of the initial TD contents. `RTMR0`-`RTMR3` are the runtime measurement registers. The TD report is obtained via `ioctl(fd, TDX_CMD_GET_REPORT0, &req)` with the 64-byte `reportdata` set to the §3.3 nonce (`JWK_thumbprint(tee_public_key) || random_salt`, which fills the field exactly).

The full TD report and quote are stored in `attestation_report.raw_evidence` for verifier use.

### 1.3 Software-Only Development Fallback

When `CMCP_DEV_MODE=1` is set and no hardware TEE is detected:

```
{
  "attestation_report": {
    "provider": "software-only",
    "measurement": "DEVELOPMENT_ONLY_NOT_FOR_PRODUCTION",
    "raw_evidence": null
  },
  "attestation_assurance": "none"
}
```

Rules:

- Outside development mode the gateway refuses to start on a `software-only` report, including one a hardware provider downgraded (section 1.2), with `ATTESTATION_NOT_HARDWARE_BACKED`. A TPM read through `tpm2_pcrread` alone stops earlier, with `MEASUREMENT_UNAVAILABLE`: extending the gateway measurement into the NV index needs `tpm2-pytss`.
- TRACE Claims with `attestation_assurance: "none"` must not be used for compliance purposes.
- The runtime logs a prominent warning at startup: `"WARNING: running in software-only mode. TRACE Claims have no hardware attestation and cannot be used for compliance."`.
- Signing still occurs (the ephemeral Ed25519 key is generated in normal process memory), but the signature only proves the claim was not tampered with after issuance -- it provides no hardware-backed assurance of the enclave's integrity.

______________________________________________________________________

## Section 2 - Audit Chain

### 2.1 Signing Key Generation

At enclave startup, before accepting any connections:

1. Generate an ephemeral Ed25519 keypair inside the TEE using a CSPRNG seeded from the hardware entropy source (TPM `TPM2_GetRandom`, SEV-SNP `RDRAND` + kernel `/dev/urandom` mix-in, or the TDX equivalent).
1. The private key is held only in enclave memory (or equivalent protected region). It is never written to disk, never logged, never exported via any API.
1. The public key is encoded as a 32-byte Ed25519 public key in base64url (no padding). This value is placed in the `tee_public_key` field of every TRACE Claim issued by this runtime instance.
1. When the enclave exits (graceful shutdown or crash), the private key is zeroed from memory via a secure-erase routine before the memory region is released.

The attestation report's `report_data` (nonce) is bound to this key, ensuring the hardware-attested report and the signing key are cryptographically linked (see Section 3.3).

**Sealed key (TPM tier, opt-in).** With `attestation.seal_signing_key`, steps 1 and 3 run once, on the first start on a TPM. Later starts get the same key back from a seed the TPM unseals under the gateway digest (Section 4.2). The private key is still held only in process memory; what is on disk is a blob only that TPM can open.

### 2.2 Audit Entry Format

Each MCP tool call interception produces one audit entry. The canonical format is:

```
{
  "entry_id": "<uuid-v4>",
  "timestamp_utc": "<ISO8601, e.g. 2025-09-15T14:23:01.452Z>",
  "call_id": "<uuid-v4, matches the MCP call correlation ID>",
  "tool_name": "<string, e.g. 'github_search_repos'>",
  "server_identity": "<string, SPIFFE ID or TLS fingerprint, e.g. 'spiffe://acme.example/mcp/github'>",
  "policy_decision": "<'allow' | 'deny' | 'redact'>",
  "policy_rule_matched": "<string, Cedar policy ID that matched, e.g. 'policy_id::allow_github_read'>",
  "payload_hash_sha256": "<lowercase hex, SHA-256 of canonical JSON of the tool call input>",
  "response_hash_sha256": "<lowercase hex, SHA-256 of canonical JSON of the tool response, or 'N/A' if denied before response>",
  "tool_drift_detected": false,
  "prev_entry_hash": "<lowercase hex, SHA-256 of previous entry, or 'GENESIS' for first entry>",
  "entry_hash": "<lowercase hex, SHA-256 of this entry minus the entry_hash field>"
}
```

Field notes:

- `policy_decision: "redact"` means the call was allowed but the response was partially redacted before forwarding to the agent. A separate audit entry is not created for the redacted fields; instead the `response_hash_sha256` is the hash of the post-redaction response.
- `tool_drift_detected: true` is set when the tool's live definition does not match the catalog's `approved_definition` (see Section 5.2). This field is omitted when false.
- Payload and response hashes use canonical JSON (RFC 8785) to ensure deterministic hashing regardless of key ordering or whitespace.

### 2.3 Hash Chaining Algorithm

```
canonical_entry = canonical_json(entry_without_entry_hash)
entry_hash = lowercase_hex(SHA-256(canonical_entry))
```

"Entry without entry_hash" means the entry object with the `entry_hash` key removed before serialization. The `prev_entry_hash` key is included in the canonical form.

For the first entry in a session:

```
prev_entry_hash = "GENESIS"
```

Chain invariants:

- `audit_chain_root` in the TRACE Claim = `entry_hash` of the first entry.
- `audit_chain_tip` in the TRACE Claim = `entry_hash` of the most recent entry at the time the TRACE Claim is generated.
- The chain is append-only. No entry may be modified or deleted after it is written.
- The chain lives entirely inside the enclave's memory (or encrypted persistent storage for long-running runtime instances). No external process can append to or modify the chain.

A verifier reconstructing the chain recomputes each `entry_hash` from the entry body and checks that each `prev_entry_hash` equals the `entry_hash` of the preceding entry, confirming append-only integrity across the full session.

### 2.4 Audit Log Export

Audit logs are exported as a signed bundle to prevent selective disclosure:

1. Verifier sends a signed API request to the runtime's export endpoint: `POST /v1/audit/export` with a body containing `{"session_id": "<uuid>", "verifier_nonce": "<base64url>"}`. The request must be signed with a verifier key whose public key is pre-configured in the runtime's policy bundle.
1. The runtime assembles the full ordered array of all audit entries for the session.
1. The runtime computes `bundle_hash = SHA-256(canonical_json(entries_array))`.
1. The runtime signs `bundle_hash || verifier_nonce` with the enclave's Ed25519 private key.
1. The response is:

```
{
  "session_id": "<uuid>",
  "entries": [],
  "bundle_hash": "<lowercase hex>",
  "verifier_nonce": "<base64url, echoed>",
  "signature": "<base64url, Ed25519 signature over SHA-256(bundle_hash_bytes || verifier_nonce_bytes)>"
}
```

The verifier:

1. Recomputes `bundle_hash` over the received `entries` array.
1. Verifies it matches the `bundle_hash` field.
1. Verifies the signature using the `tee_public_key` from the TRACE Claim.
1. Reconstructs the hash chain across all entries to confirm append-only integrity.

Partial exports are not supported. A verifier requesting a subset of entries receives a denial; they must request the full session log and filter locally.

______________________________________________________________________

## Section 3 - Attestation Freshness

### 3.1 Validity Window

The TRACE Claim includes:

```
{
  "attestation_generated_at": "2025-09-15T00:00:00Z",
  "attestation_validity_seconds": 86400
}
```

Default: `attestation_validity_seconds = 86400` (24 hours). Configurable via `cmcp-config.yaml`:

```
attestation:
  validity_seconds: 86400   # 24 hours, minimum 3600 (1 hour)
```

Verifier check:

```
now_utc - parse_iso8601(attestation_generated_at) < attestation_validity_seconds
```

If this check fails, the TRACE Claim is considered stale. Verifiers must reject stale claims for compliance purposes. They may log them for forensic review.

### 3.2 Refresh Procedure

Attestation refresh without service interruption:

1. While the enclave is running, call the TEE's attestation API again with a fresh timestamp and the same §3.3 nonce (`JWK_thumbprint(tee_public_key) || random_salt`).
1. Replace `attestation_report` in the runtime's in-memory state with the new report.
1. Update `attestation_generated_at` to the current UTC timestamp.
1. All subsequent TRACE Claims use the new `attestation_report` and new `attestation_generated_at`.
1. TRACE Claims already issued during the current session retain their original `attestation_generated_at`. They are valid for their own validity window and are not retroactively stale.
1. The signing key does not change during a refresh. The key is bound to the enclave instance, not the attestation report's timestamp.

Session duration constraint:

```
attestation:
  max_session_duration: 86400  # equals validity_seconds by default
```

Sessions cannot outlive the attestation. If a session reaches `max_session_duration`, the runtime closes it and requires the agent to reconnect. On reconnect, the agent receives a TRACE Claim with a fresh attestation.

### 3.3 Replay Prevention

The `attestation_report.report_data` field contains a 64-byte nonce that binds the hardware-generated report to the gateway's TEE key:

```
nonce = JWK_thumbprint(tee_public_key) (32 bytes) || random_salt (32 bytes)
```

- `JWK_thumbprint(tee_public_key)`: the RFC 7638 JWK Thumbprint of the Ed25519 public key: SHA-256 over the canonical JSON of the required OKP members in lexicographic order (`crv`, `kty`, `x`). This is re-derivable by any verifier from `cnf.jwk.x`.
- `random_salt`: 32 random bytes generated once per enclave startup, so two enclave instances produce distinct nonces even with the same key (e.g. blue-green deploy). On SEV-SNP, TDX and Azure CVM this half carries the gateway measurement instead; see §3.3.2.
- The 64-byte value is passed as the `report_data` / `user_data` / `reportdata` / `qualifying_data` field when requesting the hardware attestation report. The field name varies by provider; the semantic is the same: a caller-supplied value included in the signed measurement.

In a canonical TRACE Claim this value is serialized as `trace.runtime.nonce` (unpadded base64url), not as a separate `trace.runtime.report_data` field. SNP, Azure CVM and TDX verification decode that exact 64-byte nonce and compare it with the platform evidence. An absent or malformed nonce fails hardware appraisal rather than skipping the binding check. On Azure the comparison is against the AK-signed quote's `extraData`, which commits `SHA-256(nonce)`; the paravisor controls the SNP report's own `REPORT_DATA`.

Verifier check (key binding, CRYPTO-001):

```
expected_fingerprint = JWK_thumbprint(base64url_decode(cnf.jwk.x))
actual_nonce = base64url_decode(trace.runtime.nonce)
assert actual_nonce[:32] == expected_fingerprint
```

A TRACE Claim whose `cnf.jwk` public key was substituted after attestation fails this check, because the embedded `report_data` (hardware-signed) will not match the re-derived thumbprint. A claim produced by a different enclave instance carries a different key (and salt), so it fails too.

#### 3.3.2 Measurement binding (SEV-SNP, TDX, Azure CVM)

On platforms whose hardware report carries only a **launch** measurement, the 32-byte salt is replaced by the gateway measurement digest:

```
nonce = JWK_thumbprint(tee_public_key) (32 bytes) || gateway_measurement.digest (32 bytes)
```

`gateway_measurement.digest` is the SHA-256 over the installed code, the policy bundle and the effective configuration defined for the TPM tier (see `docs/spec/tpm-security-model.md`). It is already a raw 32-byte SHA-256, so it occupies the second half unreshaped and a verifier compares it against a digest it recomputes, not against a hash of one.

**Why the launch measurement is not sufficient.** `SNP_REPORT.measurement` and TDX's `MRTD` are fixed at boot. They do not move when the Cedar bundle reloads mid-session, so without this binding the policy actually in force is committed to nothing. TPM startup uses a separate `TPM_NT_EXTEND` NV path; these platforms have no such index. That comparison is architectural, not a claim of current parity: the TPM pair is startup-scoped today and is neither refreshed on reload nor carried in ordinary TRACE claims.

**Applies to** the `sev-snp`, `tdx` and `azure-cvm-sev-snp` providers. The `tpm` provider keeps the random salt of §3.3 and collects its NV pair separately. The pair's pre-value may reflect an append-only history within one index incarnation, but a stateless verifier does not approve that history or rule out owner-authorized redefinition.

**Freshness.** The salt is gone but freshness is not: the gateway generates a new signing key on every start, so `report_data[:32]` still differs between two starts of byte-identical code, policy and config. A sealed, persistent key (Section 4.2) gives that difference up. On the TPM tier the salt still changes `report_data`, but the TPM quote signs only `report_data[:32]`, so the salt does not reach what the TPM signs; Section 4.2 states the limit.

**Refreshed on every policy-bundle reload.** `report_data` holds one value and no history, so a report produced before a bundle reload still looks well-formed on its own, and nothing in it says whether it is current. The gateway re-attests on **every** reload, including a reload that finds the bundle unchanged: the same digest signed now and that digest signed an hour ago are different assertions, and only the latest report reaches a verifier. The hook is `PolicyEvaluator._maybe_reload` calling `refresh_measurement_binding`, fired whenever `PolicyStore.reload_if_stale` reports that the bundle was re-read.

The cost is bounded by `policy_reload_interval_seconds`, not by request rate, because `reload_if_stale` stamps its clock before the attempt. It is zero in the default configuration, where reloading is off.

A gateway that fails to refresh is caught verifier-side, not runtime-side:

```
expected = gateway_measurement_digest_supplied_by_the_verifier
actual_nonce = base64url_decode(trace.runtime.nonce)
assert actual_nonce[32:64] == expected
```

The digest is compared directly, not re-hashed: it is already a raw 32-byte SHA-256. This is the one way the check differs from the AUDIT-006 one below it, which commits `SHA-256(chain_root)`.

`cmcp_verify.verify_trace_claim` implements this as step 7c, enabled by passing `expected_gateway_measurement` (raw 32 bytes, hex, or `sha256:`-prefixed hex). It is opt-in because the expected value has to be an out-of-band trust input, like `ApprovedHashes` or `trusted_ark_pem`: a check that read the expected digest out of the claim would be asking the claim to vouch for itself. A mismatch is `MEASUREMENT_NOT_BOUND` and is fatal in software-only mode too, since the digest is computed the same way there and a mismatch is a real disagreement about what is running.

A re-attestation that fails is logged and the previous report is kept rather than the gateway refusing traffic; the stale binding fails the check above, so the weakness is detectable rather than silent.

**Which report carries it.** This binding is on the gateway's **startup** report. A TRACE Claim for a session carries the per-session report instead when one was produced (AUDIT-006), and that report commits the audit-chain root in the same bytes. The startup report reaches a claim only where no per-session report was produced. Committing both gateway identity and session activity in one 64-byte field is not possible as the layout stands, and #552 scopes the audit-chain-root binding out.

**Not the per-session report.** AUDIT-006 (§3.3.1 and below) puts `SHA-256(chain_root)` in `report_data[32:64]` of the *per-session* report. This section governs the *startup* report. The two are different reports and do not contend for the field.

**Session binding** is carried separately, by `gateway.session_id` inside the Ed25519-signed claim body: not by the nonce. The hardware report is generated once per enclave instance at startup, before any session exists, so it cannot bind a specific `session_id`. Because the signature covers `session_id`, a claim cannot be presented under a different session without breaking verification. See §3.3.1.

#### 3.3.1 Session binding

The signed claim body includes `gateway.session_id`. Any change to it invalidates the Ed25519 signature, so a valid claim for session A cannot be replayed as session B. For the cross-organizational case (Phase 2), the gateway and server TEEs each produce a claim carrying the **same** `session_id`; the shared identifier links the two independently-signed, independently-key-bound claims.

______________________________________________________________________

## Section 4 - Key Management

### 4.1 Phase 1: Ephemeral Keys

The default on every provider. The runtime uses a single ephemeral Ed25519 keypair per enclave instance. Properties:

- Generated at enclave startup (see Section 2.1).
- Exists only in enclave memory. Never exported, never persisted.
- Destroyed (zeroed) when the enclave exits.
- No rotation policy needed: the key's lifetime equals the enclave's lifetime.

Verification of historical TRACE Claims: a verifier holds a TRACE Claim containing `tee_public_key`. They verify the claim's `signature` using that embedded public key. No external key registry is required. The embedded public key plus the hardware attestation report (which binds the key via the `report_data` nonce) together prove:

- The key was generated inside a specific TEE instance with a specific measurement.
- All TRACE Claims signed by that key were produced by that TEE instance.
- The operator never had access to the private key.

Because the public key is embedded in the claim and attested by the hardware report, there is no need for a separate key transparency log in Phase 1.

### 4.2 Persistent Keys on the TPM Tier

Opt-in with `attestation.seal_signing_key`, on the `tpm` provider only, which has to be named explicitly. It keeps one key across restarts, so a relying party can pin it with `cmcp verify --trusted-key`. The implementation is `cmcp_runtime.tee.seal` (#462).

**What the key is sealed under.** The Ed25519 seed is sealed with `TPM2_Create` under `TPM2_PolicyNV(gate == digest)`, where `digest` is the gateway measurement digest and the gate is an ordinary owner NV index (`0x01500433`, next to the measurement index). It is not sealed to the measurement index itself: that index is a `TPM_NT_EXTEND` chain that moves on every start, so a policy over it matches one start only. It is not sealed to PCRs either (see "Not covered" below).

**One start.** The public key is read from the store first, since the attestation nonce and the certify pair around the measurement extend commit it. After measurement and attestation, the gateway validates policy, catalog and identity and opens the configured stores. Only then does it provision or unseal. To unseal, it writes the computed digest into the gate, unseals, and overwrites the gate with a sentinel. Between starts the gate holds the sentinel, so a process with TPM access has to write the gate itself, with owner authorization, to unseal.

**State.** The store (`attestation.sealed_key_dir`) holds the public key and the blobs: the one for the current digest and the one before it. Nothing in it is secret. A lock file keeps a second process off the same store, and a second store on the same TPM cannot provision because the gate already exists, so there is one sealed gateway per TPM. The storage parent is recreated from a fixed template on each use and never made persistent, and the sessions that carry the seed are salted with it and encrypt that parameter.

**Provisioning.** A key is minted only on a TPM with no gate and no store. Any other state is an unseal or a startup error with its own code: `SEALED_KEY_DIGEST_MISMATCH` (no blob for this digest, or the TPM refused with `TPM_RC_POLICY` or `TPM_RC_POLICY_FAIL`; any other TPM failure is `SEALED_KEY_UNAVAILABLE`), `SEALED_KEY_TPM_CHANGED` (the TPM answers `TPM_RC_HANDLE` for the gate index, or `TPM_RC_INTEGRITY` when loading the blob under its storage parent: another host, after `TPM2_Clear`, or an altered store; a TPM that fails any other way is `SEALED_KEY_UNAVAILABLE`), `SEALED_KEY_MISSING` (a gate with no store), `SEALED_KEY_PUBLIC_KEY_MISMATCH`, `SEALED_KEY_LOCKED` and `SEALED_KEY_UNAVAILABLE`. Nothing is minted to recover from them: minting on a mismatch would hand a changed gateway a working key, and sealing would enforce nothing.

**When the digest changes.** The digest covers code, policy and configuration, so an upgrade, a policy reload and a policy signing key revocation all change it. The key stays the same through every one of them; only `cmcp key rotate` makes a new one.

- Policy reload: after a verified reload the running gateway seals the key it holds to the new digest. It takes code and configuration from the startup measurement and recomputes only policy, from one read of the bundle that it seals only if its canonical hash is the bundle the reload accepted; a bundle changed after verification is not sealed to. A refused or failed reseal is logged; the gateway keeps serving, and the next start refuses until `cmcp key reseal` is run.
- Upgrade: with the gateway stopped, `cmcp key reseal` seals the same key to the new build's digest, which `cmcp measure` prints. The previous blob is kept, so a rollback still starts.
- Rotation: `cmcp key rotate` replaces the key on purpose and drops every blob, and it is the recovery for a lost store, and for a provisioning that stopped after defining the gate but before its first write, which it finishes only for that exact template. Relying parties pinning the old key must be told.

This replaces the rule that stood here before: that an upgrade mints a fresh key sealed to the new measurement. Minting on a measurement change is the same as minting on a mismatch.

**What it guarantees.** The blob is useless on any other TPM. A gateway whose measured inputs differ from the sealed digest, with its measurement code intact, does not get the key and does not start. The key survives restarts, so claims from a restart pass a pin to the first key and claims from a re-provisioned key fail it.

**What it does not.** Anyone who can issue owner-authorized TPM commands can write an approved digest into the gate and unseal; on Azure, guest root can. A modified gateway that reports the approved digest gets the key. The extend index has the same limits. The key is sealed data, so a verifier cannot confirm from evidence that it is sealed, and no claim field says so. With the key persistent, two starts produce quotes over the same qualifying data: the provider passes `report_data[:32]`, the key thumbprint, to `TPM2_Quote`, and the random salt in `report_data[32:64]` changes `report_data` but not what the TPM signs. The `TPM2_NV_Certify` pair binds the full nonce but is not carried in ordinary TRACE claims. Binding the full nonce into the quote would change what producers and verifiers check, so it is a separate decision.

**Not covered.** `TPM2_PolicyPCR` over boot state is deferred to P4 (`tpm-security-model.md`): with the TCG event log at 0 bytes on cloud vTPMs, PCR values after a firmware or kernel update cannot be predicted, so a PCR-bound key could not be resealed ahead of the reboot and every host update would be an outage. Also not covered: configurable owner authorization, `TPM2_PolicyAuthorize` tickets, a maximum key age, key transparency, and the other tiers.

### 4.3 Compromise Response

If an enclave instance is suspected to be compromised:

1. Shut down the enclave immediately. This destroys the in-memory private key. A sealed key (Section 4.2) also survives on disk as a blob: run `cmcp key rotate` before restarting, which replaces the key and drops every blob of the old one.
1. Invalidate all active sessions that were served by the compromised enclave.
1. TRACE Claims issued by the compromised enclave (identifiable by their `tee_public_key`) should be flagged in the incident log. They cannot be cryptographically revoked (the signature remains valid), but their provenance is suspect.
1. Verifiers should be notified of the compromised `tee_public_key` value so they can reject or quarantine claims bearing it.
1. Start a new enclave instance. The new instance generates a fresh keypair, or with a sealed key unseals the one `cmcp key rotate` made.
1. Conduct a post-incident review of all audit entries from the compromised enclave period using the signed bundle export mechanism (Section 2.4).

There is no online revocation mechanism for either kind of key. Revocation is handled out-of-band via incident notification to verifiers.

______________________________________________________________________

## Section 5 - Tool Catalog Hash Pinning

### 5.1 Catalog Format

The tool catalog is a JSON document versioned in the repository alongside the runtime configuration. It defines the set of approved tools and their expected definitions.

Top-level structure:

```
{
  "catalog_version": "1",
  "updated_at": "2025-09-15T00:00:00Z",
  "entries": [
    {
      "tool_name": "github_search_repos",
      "server_identity": {
        "tls_fingerprint": "sha256//AbCdEf...",
        "spiffe_id": "spiffe://acme.example/mcp/github"
      },
      "approved_definition": {
        "description": "Search GitHub repositories by keyword.",
        "input_schema": {
          "type": "object",
          "properties": {
            "query": { "type": "string" },
            "max_results": { "type": "integer", "default": 10 }
          },
          "required": ["query"]
        },
        "output_schema": {
          "type": "array",
          "items": { "type": "object" }
        }
      },
      "definition_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ]
}
```

`definition_hash` for each entry:

```
definition_hash = lowercase_hex(SHA-256(canonical_json(approved_definition)))
```

`canonical_json` uses RFC 8785 (sorted keys, no insignificant whitespace). Older cMCP versions used Python's ASCII-escaped JSON serialization for these hashes and TRACE claim signatures. Existing claims or pinned catalog and definition hashes containing non-ASCII text, certain numbers, or keys ordered differently by JCS may therefore change. Stored `definition_hash` values must be regenerated first, then the catalog pin recomputed, and affected signed TRACE Claims reissued as a separate step; see the upgrade sequence in Section 5.4. Stored audit-chain entry hashes are unchanged by this transition. Although RFC 8785 Appendix B Note 1 permits integers outside the IEEE 754 safe-integer range when implementations agree, the runtime's `rfc8785` library enforces the I-JSON safe-integer range (`-(2^53 - 1)` through `2^53 - 1`); a catalog whose `approved_definition` or entry fields contain an integer of `2^53` or more (for example `"maximum": 9223372036854775807`) is refused at load time with `ConfigError`.

### 5.2 Catalog Hash Computation

The catalog hash that goes into `tool_catalog.hash` in the TRACE Claim:

```
sorted_entries = sort(entries, key=tool_name, order=unicode_code_point_ascending)
catalog_hash = lowercase_hex(SHA-256(canonical_json(sorted_entries)))
```

Only the `entries` array (sorted) is hashed, not the `catalog_version` or `updated_at` fields. This ensures the catalog hash is stable across metadata-only updates.

Compare `tool_name` as a sequence of Unicode code points, without locale collation, case folding, or normalization. At the first differing code point, the smaller numeric value sorts first; a proper prefix sorts before the longer name. This entry-array order preserves the Python runtime's existing behavior. It is separate from RFC 8785's UTF-16 ordering of object member names: JCS does not reorder array elements. Implementations using UTF-16 strings must compare decoded code points rather than relying on their default string comparator. For example, `tool_\uff5a` sorts before `tool_\U00010000` under this rule; UTF-16 code-unit ordering would reverse them and change the catalog hash. The two-entry interoperability control is in `tests/unit/test_catalog_jcs_hashes.py`. This clarification does not authorize changing existing catalog pins or bypassing the canonical-byte transition requirements described above.

At enclave startup, the runtime:

1. Loads the catalog document from the configured path.
1. Computes `catalog_hash` as above.
1. Stores the hash in the enclave's immutable measurement context (or records it for inclusion in every TRACE Claim).
1. Builds an in-memory index: `{tool_name -> catalog_entry}` for O(1) lookup during call interception.

### 5.3 Delta Detection

When the runtime receives a `notifications/tools/list_changed` notification from an upstream MCP server:

```
procedure handle_tools_list_changed(server_identity):
    new_definitions = fetch tools/list from server_identity
    for each tool in new_definitions:
        catalog_entry = catalog_index.get(tool.name)
        if catalog_entry is None:
            // Unknown tool not in catalog
            action = DENY_UNKNOWN_TOOL
            emit_alert(tool.name, "tool_not_in_catalog")
            continue
        live_hash = SHA-256(canonical_json(tool.definition))
        if live_hash != catalog_entry.definition_hash:
            catalog_entry.status = DRIFTED
            emit_alert(tool.name, "tool_definition_drifted", {
                "expected_hash": catalog_entry.definition_hash,
                "live_hash": live_hash
            })
```

Drift handling modes (configurable per tool or globally):

**fail-closed (default):**

```
catalog:
  drift_mode: fail-closed
```

All calls to a drifted tool are denied. The policy decision is `deny` and `policy_rule_matched` is `"system::catalog_drift_failclosed"`. The audit entry includes `"tool_drift_detected": true`. The tool remains denied until the catalog is updated via the authorized procedure (Section 5.4) and the enclave is restarted.

**alert-only:**

```
catalog:
  drift_mode: alert
```

Calls to a drifted tool are allowed (subject to normal policy evaluation), but every audit entry for that tool includes `"tool_drift_detected": true`. An alert is emitted to the configured alerting channel. This mode is intended for observability during catalog rollout, not for production compliance use.

A tool that appears in `tools/list` from a server but is absent from the catalog is always denied regardless of `drift_mode`, because the catalog is the authoritative allowlist.

### 5.4 Catalog Update Procedure

The catalog does not support hot-reload in Phase 1. Updates require:

1. Edit the catalog document: add, modify, or remove `entries`.
1. Recompute `definition_hash` for every entry whose `approved_definition` was modified. When upgrading across the RFC 8785 transition, also recompute it for every stored entry whose canonical bytes change under RFC 8785, even if its `approved_definition` is unchanged (see the upgrade sequence below). The loader recomputes each hash and refuses an entry whose stored `definition_hash` differs, with `definition_hash mismatch`.
1. Commit the updated catalog to version control. This creates an auditable record of who approved the change and when.
1. Only after every stored `definition_hash` is correct, compute the new `catalog_hash` locally, update the pinned `CMCP_CATALOG_HASH`, and record the value in the commit message or PR description for pre-deployment verification. The catalog hash covers the stored `definition_hash` fields, so a value computed before step 2 is stale.
1. Deploy the new runtime configuration. This requires an enclave restart.
1. On restart, the gateway loads the new catalog and checks it against the pinned `CMCP_CATALOG_HASH`. Subsequent TRACE Claims will contain the new `tool_catalog.hash`. The catalog is not part of the gateway measurement, which covers code, policy and configuration, so no hardware report or NV index commits it; a verifier checks it through `tool_catalog.hash` and its approved hashes.
1. Verify: after startup, call `GET /v1/status` which returns the active `catalog_hash`. Confirm it matches the expected value from step 4.

There is no partial catalog update. The entire catalog is replaced atomically at restart. This prevents a TOCTOU window between loading individual tool definitions.

#### Upgrade sequence across the RFC 8785 (JCS) transition

Operators moving from a release that hashed ASCII-escaped Python JSON to RFC 8785 must run these in order:

1. **Regenerate every affected `definition_hash`.** An unchanged `approved_definition` can hash differently under RFC 8785 when it contains non-ASCII text, numbers that JCS formats differently (for example `1.0`, `1e-07`, or `1e16`), or object keys whose UTF-16 code-unit order differs from code-point order. Its legacy stored hash then fails `load_catalog` with `definition_hash mismatch`. Recompute the hash of every stored entry with `rfc8785` (see `docs/tutorials/tool-catalog-authoring.md`) and replace the stored value. Entries whose canonical bytes are unchanged keep the same hash, so recomputing all of them is safe.
1. **Recompute and repin the catalog hash.** With step 1 complete, compute `catalog_hash` as in Section 5.2 and update `CMCP_CATALOG_HASH` (and any attestation policy pin of `tool_catalog.hash`), then complete the remaining procedure steps above (commit, deploy, restart, verify). Do not compute the pin before step 1.
1. **Reissue and re-sign affected TRACE Claims, separately.** Repinning updates only the tool catalog. It cannot change a TRACE Claim that was already issued and signed: that claim's signature covers the legacy canonical bytes, and a verifier running RFC 8785 rejects it whenever those bytes differ. Each affected claim (non-ASCII text, affected numbers, or reordered keys in the signed body) must be re-emitted and re-signed under RFC 8785 with the signing key that matches its `cnf.jwk`; if that key is no longer available, the claim stays a legacy record that does not verify under RFC 8785. Digests computed over a claim's canonical bytes, such as `prev_claim_hash` links and kill-switch receipt `claim_digest` values, change with it. Claims whose canonical bytes are identical under both serializations remain valid. Neither the catalog procedure nor an enclave restart performs this step.

______________________________________________________________________

## Appendix A - TRACE Claim Fields Reference

Full set of fields relevant to attestation:

```
{
  "trace_version": "1",
  "session_id": "<uuid-v4>",
  "timestamp_utc": "<ISO8601>",
  "tee_public_key": "<base64url Ed25519 public key>",
  "attestation_report": {
    "provider": "<'tpm' | 'sev-snp' | 'tdx' | 'software-only'>",
    "measurement": "<provider-specific, see Section 1>",
    "report_data": "<base64url nonce = JWK_thumbprint(tee_public_key) || random_salt>",
    "raw_evidence": "<base64url, full hardware attestation report>"
  },
  "attestation_assurance": "<'medium' | 'high' | 'none'>",
  "attestation_generated_at": "<ISO8601>",
  "attestation_validity_seconds": 86400,
  "policy_bundle": {
    "hash": "<SHA-256 of policy bundle>",
    "enforcement_mode": "<'enforcing' | 'advisory' | 'silent'>",
    "policy_version": "<semver>"
  },
  "tool_catalog": {
    "hash": "<SHA-256 of sorted catalog entries>"
  },
  "call_summary": {
    "total": 42,
    "allowed": 39,
    "denied": 3,
    "tools_invoked": ["github_search_repos", "jira_create_issue"]
  },
  "audit_chain_root": "<entry_hash of first audit entry>",
  "audit_chain_tip": "<entry_hash of most recent audit entry>",
  "signature": "<base64url, Ed25519 signature over SHA-256(canonical_json(claim_without_signature))>"
}
```

`attestation_assurance` values by provider: `tpm` = `"medium"`, `sev-snp` = `"high"`, `tdx` = `"high"`, `software-only` = `"none"`.

______________________________________________________________________

## Appendix B - Verifier Checklist

A relying party verifying a TRACE Claim must perform all of the following checks:

1. Parse and validate the JSON structure against the TRACE Claim schema.
1. Verify `signature`: compute `SHA-256(canonical_json(claim_without_signature))`, verify Ed25519 signature using `tee_public_key`.
1. Verify attestation freshness: `now - attestation_generated_at < attestation_validity_seconds`.
1. Verify key binding: `JWK_thumbprint(base64url_decode(cnf.jwk.x)) == base64url_decode(trace.runtime.nonce)[:32]`. Session linkage is checked separately via the signed `gateway.session_id` (§3.3.1).
1. Verify hardware report: validate `attestation_report.raw_evidence` using the provider's verification SDK (e.g., AMD SEV-SNP `snp-validate`, Intel TDX `tdx-attest`, TPM quote verification via TSS2). Confirm the report's `report_data` field matches the nonce from step 4.
1. Check `attestation_assurance` is acceptable for the use case (e.g., compliance use requires `"high"`; reject `"none"`).
1. Verify `policy_bundle.hash` matches the policy bundle the verifier expects was in use.
1. Verify `tool_catalog.hash` matches the catalog version the verifier expects.
1. If auditing call detail: request the signed audit bundle (Section 2.4), verify its signature, reconstruct the hash chain, confirm `audit_chain_root` and `audit_chain_tip` match the TRACE Claim.

Failure of any check means the TRACE Claim must not be accepted for compliance purposes.
