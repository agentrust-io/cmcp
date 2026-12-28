# Tool Catalog Authoring

This page is for operators who decide which tools an AI agent may use through cMCP. That list is the tool catalog (`catalog.json`): the gateway passes calls only to tools named in it. You learn what each field means, how to write entries for low-risk and high-risk tools, and how to compute the catalog's fingerprint so others can check which catalog was in force.

When cMCP starts, it takes a fingerprint (hash) of every catalog entry and puts it in the signed TRACE claim. Adding, removing or changing any field changes `catalog_hash`, so earlier attestations no longer match.

The JSON Schema that describes a valid catalog entry ships inside the Python package, and cMCP needs it to start. If the schema is missing or unreadable, cMCP refuses to load the catalog; it never falls back to a partial check.

## What you'll learn

- The full structure of `catalog.json` and what each field controls
- How `definition_hash` and `catalog_hash` are computed (so you can verify them independently)
- `schema_validation_mode` and what "redact" vs "strict" means
- A complete example with two tools from different risk tiers
- How to generate a catalog from your servers, and check it later

## Prerequisites

```bash
pip install cmcp-runtime
```

---

## Generate a catalog from your servers

You can write `catalog.json` by hand, as the rest of this page explains, or have cMCP build it from what your MCP servers advertise. You still make the decisions only you can make: list your servers and how sensitive each one is in a servers file.

```yaml
# servers.yaml
servers:
  - name: Weather
    url: https://weather.example.com/mcp
    compliance_domain: internal
    sensitivity_level: public
    requires_baa: false
    exclude: [weather.debug]            # tools to leave out
    tools:                              # per-tool overrides
      weather.history: {sensitivity_level: confidential}
  - name: Files                         # a stdio server the gateway starts
    command: npx
    args: [-y, "@modelcontextprotocol/server-filesystem", /data]
    compliance_domain: internal
    sensitivity_level: confidential
    requires_baa: false
```

Every server needs `compliance_domain`, `sensitivity_level` and `requires_baa`: a guessed value in the catalog is easy to miss in review, so a missing one is an error. Then:

```bash
cmcp catalog generate --servers servers.yaml --approved-by "alice@example.com" --out catalog.json
```

cMCP asks each server for its tools the same way the gateway does, prints every tool it adds, and writes a catalog that its own loader has already accepted. It prints the catalog hash to pin with `CMCP_CATALOG_HASH`.

**What generating trusts.** The catalog approves what each server advertises at that moment, and pins how the server was identified at that moment: the TLS key an HTTPS server presented, or the digest of the file a stdio server ran (set `measure_target` to the script for an interpreted server, so the pin covers the script rather than the interpreter). To verify instead of trusting the first answer, put the expected value in the servers file as `tls_fingerprint` or `binary_digest`; generation then fails if the server presents anything else. A plain-HTTP server cannot be pinned and gets the "no pin" placeholder, for development only. Read the summary before deploying the catalog.

An HTTPS server's public key is pinned (`rotation_mode: key-pinned`, the default), so a certificate renewed with the same key keeps working. Set `rotation_mode: cert-pinned` on a server to pin its certificate instead, so that any renewal is an identity change. For a planned key rotation, list the next key's pin under `next_tls_fingerprints`; `cmcp catalog pin next.csr` prints it from a certificate request, public key or certificate. `cmcp catalog check` reports `rotated` once the server uses the next key, so you can promote that pin and drop the old one, and `legacy-pin` for a key-pinned entry that still holds a certificate hash from before key pinning was enforced.

**Approving one by one.** Add `--interactive` to confirm each server (its pin is what first use trusts) and then each tool: `y` adds it, `n` leaves it out, `a` adds the rest of that server's tools, `q` stops without writing anything. It needs a terminal; leave it out in scripts and CI.

**Updating.** Run the same command with `--replace`. Tools whose definition did not change keep their `added_at` and `approved_by`, so the diff shows only what changed. Without `--replace`, an existing catalog is never overwritten.

**Checking.** In CI, or before starting the gateway:

```bash
cmcp catalog check --catalog catalog.json --servers servers.yaml
```

It first loads the catalog as the gateway does (a catalog the gateway would refuse, such as one whose `definition_hash` no longer matches its definition, is reported before any server is asked; pass `--config` for your deployment's added sensitivity levels and compliance domains). It then asks each server again, with the catalog's pins enforced, and exits 1 if a tool changed (judged as the gateway judges drift: the approved definition against what the server advertises), was withdrawn or is new, or if a server is not the one pinned or cannot be reached. Each entry is asked with its own pins, as the gateway connects for it: if a catalog pins one server two ways, both are checked, and a finding names the tools it is about. Pass `--servers` so tools you excluded on purpose are not reported as new.

Tool names must be lower case (see `tool_name` below); a server's upper-case tool is left out and reported.

---

## The catalog format

`catalog.json` is a UTF-8 encoded JSON array of catalog entries:

```json
[
  {
    "tool_name": "salesforce.contacts",
    "server": { ... },
    "approved_definition": { ... },
    "definition_hash": "sha256:<hex>",
    "compliance_domain": "pii",
    "requires_baa": false,
    "sensitivity_level": "pii",
    "added_at": "2026-06-01T00:00:00Z",
    "approved_by": "security-team",
    "catalog_exception": false,
    "schema_validation_mode": "redact"
  }
]
```

All fields are required. `catalog_exception` defaults to `false`. It is set only through the emergency override endpoint (`POST /catalog/exception`, the "break-glass" API), never in the file itself.

---

## Field reference

### `tool_name`

The tool's name. **Must be lowercase.** The gateway refuses to start (`ConfigError`) if any tool name contains a capital letter. The name must match exactly what the tool server offers and what agents send in `tools/call` requests.

### `server`

Which tool server provides this tool, and how to recognise it:

```json
{
  "display_name": "Salesforce MCP",
  "url": "https://salesforce-mcp.internal:443",
  "tls_fingerprint": "sha256:<hex of DER cert>",
  "spiffe_id": "spiffe://example.org/ns/prod/salesforce",
  "transport": "streamable-http",
  "rotation_mode": "key-pinned"
}
```

| Field | Required | Description |
|---|---|---|
| `display_name` | Yes | Human-readable label for logs and TRACE claims |
| `url` | Yes | Full URL including port |
| `tls_fingerprint` | Yes | SHA-256 of the server's DER-encoded TLS certificate (see [TLS pinning](./tls-pinning.md)) |
| `spiffe_id` | No | SPIFFE/SVID identity if the server uses workload identity |
| `transport` | Yes | Use `"streamable-http"` for current MCP servers, `"http-sse"` only for legacy 2024-11-05 deployments, or `"stdio"` for a measured child process. Unknown values fail startup. |
| `rotation_mode` | No | Default `"key-pinned"` |

### `approved_definition`

What the tool is allowed to do. This is the part that is fingerprinted into `definition_hash`:

```json
{
  "description": "Query CRM contacts by name, email, or account",
  "input_schema": {
    "type": "object",
    "properties": {
      "query": {"type": "string"},
      "limit": {"type": "integer", "maximum": 100}
    },
    "required": ["query"]
  },
  "output_schema": null
}
```

`input_schema` is a JSON Schema describing the arguments the tool accepts; the gateway checks each call against it (how strictly is set by `schema_validation_mode`). `output_schema` describes the tool's response and is checked the same way; `null` turns that check off.

### `definition_hash`

SHA-256 of the RFC 8785 (JCS) bytes of `approved_definition`, prefixed with
`sha256:`. Use `rfc8785`, which is installed with cMCP; Python JSON formatting can
produce different bytes for non-ASCII text or numbers:

```python
import hashlib
import rfc8785

def compute_definition_hash(approved_definition: dict) -> str:
    canonical = rfc8785.dumps(approved_definition)
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"
```

The gateway recomputes this when it loads the catalog and refuses the catalog if any stored hash does not match. That way nobody can quietly change an approved definition after it was signed off.

### `compliance_domain`

A label that groups tools by the kind of rules they fall under. Your Cedar policies can use it, for example to say that tools in the `pii` domain may only be used by an agent cleared for personal data. Common values: `"pii"`, `"financial"`, `"phi"`, `"internal"`, `"external"`. cMCP does not check the value; it only passes it to your policy.

### `requires_baa`

`true` or `false`. When `true`, your Cedar policies can require a Business Associate Agreement (a US health-data contract) to be in place before calls are allowed. cMCP only passes the flag to the policy; the rules do the enforcing.

### `sensitivity_level`

How sensitive the data this tool returns is. Common values: `"public"`, `"internal"`, `"confidential"`, `"pii"`. cMCP remembers the highest level a session has touched: after a session calls a `"pii"` tool, every later call in that session carries `session_sensitivity: "pii"` into your Cedar rules.

The allowed values are the built-in list plus anything added in config under `sensitivity.vocabulary` (see [session-policy.md](../spec/session-policy.md#session-sensitivity-state-machine)), so a stricter level required by a particular regulator can be used once it is added there. An entry naming any other level fails to load, on purpose.

### `added_at`

When this entry was approved, as an ISO 8601 timestamp. It is part of the fingerprint and appears in the TRACE claim.

### `approved_by`

Who approved the entry (a person, team or process). It is part of the fingerprint and appears in log entries for emergency overrides.

### `catalog_exception`

True or false, default `false`. When `true`, it marks this entry as an emergency exception. Exceptions added through the override endpoint (`POST /catalog/exception`) always show in the TRACE claim, even though they do not change `catalog_hash`.

### `schema_validation_mode`

What the gateway does when a call's arguments do not fit `input_schema`:

| Value | Behavior |
|---|---|
| `"redact"` | Strip fields not in the schema, pass remaining arguments. Default. |
| `"strict"` | Reject the call with HTTP 422 if any argument fails validation |
| `"log"` | Log the violation but pass through unchanged |

Use `"strict"` for tools that handle sensitive data, where an unexpected field could be a sign of prompt injection (hidden instructions planted in what the agent read). Use `"redact"` (the default) when agents may send extra fields the tool ignores. Use `"log"` only while getting a first picture of traffic, since it blocks nothing.

---

## How `catalog_hash` is computed

The `catalog_hash` in the TRACE claim is one fingerprint over the whole catalog, not one per entry:

```python
import hashlib
import rfc8785

def compute_catalog_hash(entries: list[dict]) -> str:
    sorted_entries = sorted(entries, key=lambda e: e["tool_name"])
    canonical = rfc8785.dumps(sorted_entries)
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"
```

Steps:
1. Sort entries by `tool_name` in ascending Unicode code-point order, without locale collation, case folding, or normalization. Python's string ordering implements this; UTF-16-based implementations need an explicit code-point comparator.
2. Serialize with RFC 8785 (JCS), including its UTF-16 object-member ordering and number formatting. JCS preserves the entry-array order from step 1.
3. SHA-256 of the UTF-8 bytes

Compute the hash before deploying with a short Python script:

```python
import hashlib
import json
import rfc8785
from pathlib import Path

def catalog_hash(entries: list[dict]) -> str:
    sorted_entries = sorted(entries, key=lambda e: e["tool_name"])
    canonical = rfc8785.dumps(sorted_entries)
    return "sha256:" + hashlib.sha256(canonical).hexdigest()

entries = json.loads(Path("catalog.json").read_text(encoding="utf-8"))

print(catalog_hash(entries))
```

Pin it in `CMCP_CATALOG_HASH` or in your attestation policy so any unapproved catalog change is caught. After startup the hash also appears in the TRACE claim under `gateway.catalog.hash`.

---

## Complete two-tool example

```json
[
  {
    "tool_name": "crm.query",
    "server": {
      "display_name": "Internal CRM MCP",
      "url": "https://crm-mcp.prod.internal:443",
      "tls_fingerprint": "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
      "transport": "http-sse",
      "rotation_mode": "key-pinned"
    },
    "approved_definition": {
      "description": "Query CRM contacts and accounts",
      "input_schema": {
        "type": "object",
        "properties": {
          "query": {"type": "string", "maxLength": 512},
          "limit": {"type": "integer", "minimum": 1, "maximum": 50}
        },
        "required": ["query"]
      },
      "output_schema": null
    },
    "definition_hash": "sha256:7f3c9a1b2e4d8f6a0c5b7e9d3f1a4c8b2e6f0d4a8c1b3e5f7a9d2c4e6f8a0b2",
    "compliance_domain": "pii",
    "requires_baa": false,
    "sensitivity_level": "pii",
    "added_at": "2026-06-01T00:00:00Z",
    "approved_by": "security-team",
    "catalog_exception": false,
    "schema_validation_mode": "redact"
  },
  {
    "tool_name": "kyc.verify",
    "server": {
      "display_name": "KYC Verification Service",
      "url": "https://kyc-mcp.prod.internal:443",
      "tls_fingerprint": "sha256:c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
      "transport": "http-sse",
      "rotation_mode": "key-pinned"
    },
    "approved_definition": {
      "description": "Run KYC identity verification on a customer record",
      "input_schema": {
        "type": "object",
        "properties": {
          "customer_id": {"type": "string"},
          "check_level": {"type": "string", "enum": ["basic", "enhanced"]}
        },
        "required": ["customer_id", "check_level"]
      },
      "output_schema": null
    },
    "definition_hash": "sha256:9d2c4e6f8a0b2c4e6f8a0b2c4e6f8a0b2c4e6f8a0b2c4e6f8a0b2c4e6f8a0b2c",
    "compliance_domain": "financial",
    "requires_baa": false,
    "sensitivity_level": "confidential",
    "added_at": "2026-06-01T00:00:00Z",
    "approved_by": "compliance-officer",
    "catalog_exception": false,
    "schema_validation_mode": "strict"
  }
]
```

`kyc.verify` (an identity check) uses `"strict"` because unexpected fields in that call could signal prompt injection. `crm.query` uses `"redact"` because agents may pass extra fields the CRM ignores.

---

## Validate before deploying

Compute and pin the catalog hash before starting the gateway:

```bash
# Pin the catalog hash (required in production: see CMCP_CATALOG_HASH)
export CMCP_CATALOG_HASH="$(python -c "
import hashlib
import json
import rfc8785
from pathlib import Path
entries = json.loads(Path('catalog.json').read_text(encoding='utf-8'))
s = sorted(entries, key=lambda e: e['tool_name'])
c = rfc8785.dumps(s)
print('sha256:' + hashlib.sha256(c).hexdigest())
")"

# Validate the Cedar policy bundle hash separately
cmcp validate-bundle --bundle-path ./policies/ --expected-hash sha256:<hex>

# Validate cmcp-config.yaml syntax
cmcp validate-config --config cmcp-config.yaml
```

If anything is wrong, both commands exit with an error and the gateway is not started.

---

## Summary

1. All `tool_name` values must be lowercase
2. `definition_hash` = SHA-256 of the RFC 8785 (JCS) bytes of `approved_definition`
3. `catalog_hash` = SHA-256 of the RFC 8785 (JCS) bytes of all entries sorted by `tool_name` in Unicode code-point order
4. Use `"strict"` schema validation for high-sensitivity tools; `"redact"` is the safe default for others
5. `sensitivity_level` feeds session tracking; `compliance_domain` feeds Cedar policy context

Related tutorials: the [Cedar policy walkthrough](./cedar-policy-walkthrough.md) covers using `compliance_domain` and `sensitivity_level` in rules, and [TLS pinning](./tls-pinning.md) covers computing `tls_fingerprint` values.
