# TLS Pinning

This page is for operators who want to be sure cMCP is talking to the real tool server and not an impostor. Every HTTPS server presents a certificate; pinning means writing down the fingerprint of the exact certificate you expect, so cMCP refuses to connect if it sees a different one. Once set up, the log records for every call whether the server was checked this way.

## What you'll learn

- What `PLACEHOLDER_FINGERPRINT` means and why it must be replaced before production
- How to extract the real SHA-256 fingerprint from an upstream server's certificate
- How to set `tls_fingerprint` in `catalog.json`
- What `evidence_class` values `"tls-pinned"` and `"hash-only"` mean in audit entries
- What TLS pinning does and does not prove

## Prerequisites

```bash
pip install cmcp-runtime
openssl  # standard on Linux/macOS; available via Git Bash on Windows
```

---

## Understand the placeholder fingerprint

The quickstart `catalog.json` uses this fingerprint value:

```json
"tls_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
```

This is a stand-in, not a real certificate fingerprint. When cMCP sees it, it logs one warning and falls back to the normal HTTPS check: the connection goes ahead if any trusted certificate authority vouches for the server, without comparing it to the catalog. The log records `evidence_class: "hash-only"` for every call to that server.

Replace it with the real SHA-256 fingerprint of your tool server's certificate before setting `enforcement_mode: enforcing`.

---

## Get the server's pin

What you pin depends on `rotation_mode`. With `key-pinned` (the default) you pin the server's public key, so a certificate renewed with the same key keeps working. With `cert-pinned` you pin the certificate itself, so any renewal blocks calls until the catalog is updated.

For `key-pinned`, hash the certificate's public key (its SubjectPublicKeyInfo, the `pin-sha256` of RFC 7469):

```bash
openssl s_client -connect your-tool-server.example.com:443 \
  -servername your-tool-server.example.com \
  </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | base64
```

The result is a 44-character base64 string. Prefix it with `SHA256:` in `catalog.json`.

For `cert-pinned`, use the certificate's fingerprint. `openssl s_client` fetches the certificate and prints it:

```bash
openssl s_client -connect your-tool-server.example.com:443 \
  -servername your-tool-server.example.com \
  </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

The output looks like:

```
SHA256 Fingerprint=AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78
```

Convert it to the format cMCP expects: remove the colons and base64-encode the raw bytes:

```bash
openssl s_client -connect your-tool-server.example.com:443 \
  -servername your-tool-server.example.com \
  </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | sed 's/SHA256 Fingerprint=//' \
  | tr -d ':' \
  | xxd -r -p \
  | base64
```

Again, prefix the 44-character result with `SHA256:`.

A catalog written before key pinning was enforced may hold a certificate fingerprint under `key-pinned`. cMCP still accepts it, and logs a warning that it will break at the next renewal: replace it with the key pin.

---

## Set the fingerprint in catalog.json

Update the `server` block for the tool entry:

```json
{
  "tool_name": "your-company.tool-name",
  "server": {
    "display_name": "Your Tool Server",
    "url": "https://your-tool-server.example.com/mcp",
    "tls_fingerprint": "SHA256:q7AcXxYZ8nQmKpLsWdHuFrNbTgVjCeOaIyMkUvPwEx4=",
    "transport": "http-sse",
    "rotation_mode": "key-pinned"
  },
  ...
}
```

cMCP checks this pin every time it connects to the tool server. If the server presents another key (or, with `cert-pinned`, another certificate), the connection is refused and the call is blocked before your policy rules even run.

---

## Rotate a server's key without downtime

A key pin survives a certificate renewal only if the renewal keeps the key. Some tools make a new key every time (certbot does, unless run with `--reuse-key`). When the key itself changes, plan the rotation with a backup pin:

1. Create the server's next key, and compute its pin: `cmcp catalog pin next.csr` prints it from a certificate request, public key or certificate (or use the `openssl` pipeline above on a certificate).
2. Add it to the catalog entry and roll the catalog out:

   ```json
   "tls_fingerprint": "SHA256:<current key>",
   "next_tls_fingerprints": ["SHA256:<next key>"],
   ```

   cMCP accepts either key, so nothing breaks when the server switches.
3. Switch the server to the next key.
4. Make the next pin the current one, remove the old pin, and roll the catalog out again.

Up to four backup pins are allowed, each a different key: cMCP refuses a catalog whose backup repeats the current pin or another backup, ignoring base64 `=` padding as it does when matching, and backups need the current pin itself set (not the placeholder). A backup pin is as trusted as the current one, so keep its private key as carefully.

After updating `catalog.json`, recompute the catalog hash (the fingerprint of the whole catalog) and set `CMCP_CATALOG_HASH`.

cMCP computes that hash over the RFC 8785 (JCS) bytes of the catalog entries, sorted by `tool_name` in Unicode code-point order, and not over the file's raw bytes. Read the catalog as UTF-8. The snippet below does the same computation:

```bash
python3 -c "
import hashlib
import json
import rfc8785
from pathlib import Path
entries = json.loads(Path('catalog.json').read_text(encoding='utf-8'))
sorted_entries = sorted(entries, key=lambda e: e['tool_name'])
canonical = rfc8785.dumps(sorted_entries)
print('sha256:' + hashlib.sha256(canonical).hexdigest())
"
```

Set the result as the environment variable before restarting cMCP:

```bash
export CMCP_CATALOG_HASH="sha256:<hex from above>"
cmcp start --config cmcp-config.yaml
```

---

## Read the evidence class in the audit chain

Every log entry has an `evidence_class` field saying what cMCP checked about the server connection for that call:

| `evidence_class` value | Meaning |
|---|---|
| `"tls-pinned"` | The upstream server's certificate fingerprint was verified against `catalog.json` at connection time. The call was made to the pinned server. |
| `"hash-only"` | The tool call and response were hashed and chained, but the server certificate was not pinned. Either `PLACEHOLDER_FINGERPRINT` was used or the connection succeeded without fingerprint verification. |

In your audit entries:

```json
{
  "entry_type": "tool_call",
  "tool_name": "your-company.tool-name",
  "evidence_class": "tls-pinned",
  "policy_decision": "allow",
  ...
}
```

`evidence_class: "tls-pinned"` is part of the log covered by the signed TRACE claim, so anyone who exports the log can see it.

---

## Understand what TLS pinning proves and does not prove

Pinning shows that cMCP connected to the exact server whose certificate you approved when you built the catalog. That stops attacks that send tool calls to a different server: faked DNS answers, wrongly issued certificates, and internet routing hijacks (BGP).

What pinning does not prove: that the server really sent a particular response, in a way the server could not later deny. The server is checked when the connection opens. Each response is fingerprinted and logged (`response_payload_hash`), but a fingerprint alone does not show the server signed that response. For that, the tool server would have to sign its own responses, which cMCP's current catalog format does not cover.

If the tool server changes its key, or with `cert-pinned` its certificate, you must update `catalog.json`, recompute the catalog hash and restart cMCP; until then cMCP refuses to connect to it. A backup pin (above) avoids that for a planned key rotation.

---

## Summary

You replaced the stand-in fingerprint with the real certificate fingerprint, updated the catalog hash, and confirmed that log entries record `evidence_class: "tls-pinned"` for checked connections. Pinning stops someone swapping in a different server; it does not prove who sent each individual response.

Related tutorials: the [Cedar policy walkthrough](./cedar-policy-walkthrough.md) (the catalog is also covered by the hardware measurement), and [Verify a TRACE claim](./verifying-a-trace-claim.md), where the catalog hash in the TRACE claim must match the catalog you pinned.
