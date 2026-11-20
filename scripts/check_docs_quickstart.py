"""Exercise the Markdown tutorial's files, requests, and verification gate.

By default it runs against the checkout, as the docs job installs it. With
--published it runs against the cmcp-runtime release the page tells readers to
install, and fails if the installed version is not the page's pin or the import
resolves to this checkout instead of the release.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-c", "from cmcp_runtime.cli import main; main()"]


def blocks(path):
    return re.findall(r"^```[^\n]*\n(.*?)^```", path.read_text(encoding="utf-8-sig"), re.M | re.S)


def require_free_port(url):
    address = urlsplit(url)
    try:
        with socket.create_connection((address.hostname, address.port), timeout=1):
            pass
    except ConnectionRefusedError:
        return
    raise RuntimeError(f"Tutorial port {address.port} in use before startup")


def wait_for_server(url, process):
    port = urlsplit(url).port
    for _ in range(80):
        if process.poll() is not None:
            raise RuntimeError(f"Tutorial server exited before readiness; port {port} may be in use (see runtime.log)")
        try:
            httpx.get(url, timeout=1)
            if process.poll() is not None:
                raise RuntimeError(f"Tutorial server exited after port {port} became ready; port {port} may be in use (see runtime.log)")
            return
        except httpx.ConnectError:
            time.sleep(.25)
    raise TimeoutError(url)


def main():
    page = (ROOT / "docs/quickstart.md").read_text(encoding="utf-8-sig")
    snippets = blocks(ROOT / "docs/quickstart.md")
    published = "--published" in sys.argv[1:]
    if published:
        import cmcp_runtime
        pin = re.search(r"pip install cmcp-runtime==([0-9][0-9a-z.]*)", page)[1]
        installed = importlib.metadata.version("cmcp-runtime")
        assert installed == pin, f"page pins cmcp-runtime=={pin}, but {installed} is installed"
        assert ROOT not in Path(cmcp_runtime.__file__).resolve().parents, f"imported the checkout, not the release: {cmcp_runtime.__file__}"
    tutorial = blocks(ROOT / "docs/tutorials/verifying-a-trace-claim.md")
    environment = dict(os.environ, CMCP_DEV_MODE="1", PYTHONIOENCODING="utf-8")
    # Tokenless localhost is the documented path, regardless of caller settings.
    environment.pop("CMCP_BEARER_TOKEN", None)
    with tempfile.TemporaryDirectory(prefix="cmcp-docs-") as temporary:
        work = Path(temporary)
        (work / "policies").mkdir()
        def save(name, text):
            (work / name).write_text(text, encoding="utf-8")
        save("cmcp-config.yaml", next(b for b in snippets if b.startswith("attestation:")))
        save("policies/manifest.json", next(b for b in snippets if b.startswith('{\n  "version"')))
        save("policies/demo.cedar", next(b for b in snippets if b.startswith("// Rule 1")))
        save("policies/schema.cedarschema", next(b for b in snippets if b.startswith('{"cMCP"')))
        save("catalog.json", next(b for b in snippets if b.startswith("[\n")))
        pins = next(b for b in snippets if 'Path("approved-hashes.json")' in b)
        pins = pins.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        subprocess.run([sys.executable, "-c", pins], cwd=work, env=environment, check=True)
        result = subprocess.run(CLI + ["validate-config", "--config", "cmcp-config.yaml"], cwd=work, env=environment, capture_output=True, text=True, encoding="utf-8")
        assert result.returncode == 0 and "Config valid" in result.stdout, result.stdout + result.stderr
        mock = next(b for b in snippets if "cat > mock_upstream.py" in b)
        mock = mock.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        save("mock_upstream.py", mock)
        with (work / "runtime.log").open("w", encoding="utf-8") as log:
            processes = []
            try:
                # Readiness alone cannot distinguish our child from another listener.
                require_free_port("http://localhost:8443/health")
                runtime = subprocess.Popen(CLI + ["start", "--config", "cmcp-config.yaml"], cwd=work, env=environment, stdout=log, stderr=log)
                processes.append(runtime)
                wait_for_server("http://localhost:8443/health", runtime)
                requests = [json.loads(re.search(r"-d '(.*?)'", b, re.S)[1]) for b in snippets if "curl -i -X POST" in b]
                denied = httpx.post("http://localhost:8443/mcp", json=requests[0])
                # The page shows the release it pins (an HTTP 403); the code since
                # returns a tool error (HTTP 200, isError). Either is the refusal.
                refused = denied.status_code == 403 or (
                    denied.status_code == 200 and denied.json()["result"].get("isError") is True
                )
                assert refused and "POLICY_DENY" in denied.text, denied.text
                require_free_port("http://localhost:9001")
                upstream = subprocess.Popen([sys.executable, "mock_upstream.py"], cwd=work, env=environment, stdout=log, stderr=log)
                processes.append(upstream)
                wait_for_server("http://localhost:9001", upstream)
                allowed = httpx.post("http://localhost:8443/mcp", json=requests[1])
                assert allowed.status_code == 200 and "mock response" in allowed.text, allowed.text
                sid = allowed.json()["result"]["_cmcp"]["session_id"]
                # The export serves the live chain only under its own id, never under the caller's
                # label. Releases before this check was added still answer to any label.
                if not published:
                    assert httpx.get("http://localhost:8443/audit/export?session_id=demo-session-001").status_code == 404
                assert httpx.get(f"http://localhost:8443/audit/export?session_id={sid}").json()["entries"][0]["session_id"] == sid
                response = httpx.post(f"http://localhost:8443/sessions/{sid}/close")
                response.raise_for_status()
                claim = response.json()
                summary = claim["gateway"]["call_summary"]
                assert summary["tool_calls_total"] == 2 and summary["tool_calls_allowed"] == 1 and summary["tool_calls_denied"] == 1, summary
                save("claim.json", json.dumps(claim))
                # The page shows the unpinned command first; its advisory and exit 1 are part of the documented output.
                result = subprocess.run(CLI + ["verify", "claim.json"], cwd=work, env=environment, capture_output=True, text=True, encoding="utf-8")
                assert result.returncode == 1 and "partially_verified" in result.stdout and "CRYPTO-001" in result.stdout + result.stderr, result.stdout + result.stderr
                hashes = json.loads((work / "approved-hashes.json").read_text())
                result = subprocess.run(CLI + ["verify", "claim.json", "--policy-hash", hashes["policy_bundle_hash"], "--catalog-hash", hashes["tool_catalog_hash"]], cwd=work, env=environment, capture_output=True, text=True, encoding="utf-8")
                assert result.returncode == 1 and "partially_verified" in result.stdout, result.stdout + result.stderr
                for name in ("schema", "signature", "policy_bundle.hash", "tool_catalog.hash", "attestation_freshness", "audit_chain"):
                    assert re.search(re.escape(name) + r"\s+PASS", result.stdout), result.stdout
                inspection = next(b for b in tutorial if 'print(f"Status:' in b)
                subprocess.run([sys.executable, "-c", inspection], cwd=work, env=environment, check=True)
                gate = next(b for b in tutorial if "def verify_session_claim" in b)
                result = subprocess.run([sys.executable, "-c", gate], cwd=work, env=environment, capture_output=True, text=True)
                assert result.returncode != 0 and "CLAIM REJECTED: partially_verified" in result.stderr, result.stdout + result.stderr
                # The consumer must reject a fresh partial result regardless of cause.
                namespace = {"__name__": "tutorial_test"}
                exec(compile(gate, "documented acceptance gate", "exec"), namespace)
                for status, fields in [("partially_verified", ["hardware_attestation"]), ("partially_verified", ["policy_bundle.hash"]), ("unverified", ["signature"])]:
                    verdict = SimpleNamespace(status=SimpleNamespace(value=status), unverified_fields=fields, is_attestation_fresh=True, failure_reason=None, details={})
                    namespace["verify_trace_claim"] = lambda *args, verdict=verdict: verdict
                    try:
                        namespace["verify_session_claim"](work / "claim.json", work / "approved-hashes.json")
                    except SystemExit:
                        pass
                    else:
                        raise AssertionError(f"Consumer accepted {status}: {fields}")
                print("PASS: documented deny, allow, two-call summary, independently pinned software verification, and consumer rejection cases")
            finally:
                failed = sys.exc_info()[0] is not None
                cleanup_errors = []
                for process in reversed(processes):
                    try:
                        if process.poll() is None:
                            if os.name == "nt":
                                # Windows venv launchers have a child interpreter holding SQLite.
                                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], check=False, capture_output=True)
                            else:
                                process.terminate()
                        process.wait(timeout=15)
                    except (OSError, subprocess.SubprocessError) as error:
                        cleanup_errors.append(error)
                        print(f"Tutorial cleanup failed for PID {process.pid}: {error}", file=sys.stderr)
                log.flush()
                if failed or cleanup_errors:
                    print("Tutorial runtime.log:")
                    print((work / "runtime.log").read_text(encoding="utf-8"))
                if cleanup_errors and not failed:
                    raise RuntimeError("Tutorial process cleanup failed (see runtime.log)") from cleanup_errors[0]


if __name__ == "__main__":
    main()
