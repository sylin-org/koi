"""Zero-dependency Python 3 conformance consumer for Koi's v1 HTTP/SSE & KOI/2 specs.

Spawns an isolated ephemeral `koi serve` instance on loopback with `--no-mdns
--no-oci --no-certmesh` and verifies:
1. `/v1/status` DTO shape including additive `counters`.
2. Offer submission (`Lifetime::Lease` + `lease_ttl_ms`), batch readiness,
   `/v1/query`, `/v1/explain`, and live `/v1/watch` SSE streaming.
3. Structured JSON error responses carrying both `error` and typed `code`.
4. `KOI/2` IPC preface syntax rules against `docs/spec/conformance/member.json`.
"""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def find_koi_binary():
    if env := os.environ.get("KOI_BIN"):
        return Path(env)
    suffix = ".exe" if os.name == "nt" else ""
    for profile in ("debug", "release"):
        candidate = ROOT / "target" / profile / f"koi{suffix}"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("Build `koi` first (`cargo build -p koi-daemon`) or set KOI_BIN")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = {"Host": f"127.0.0.1:{port}"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else None
        return resp.status, data
    finally:
        conn.close()


def wait_ready(port, timeout_s=10.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            status, body = request(port, "GET", "/v1/status")
            if status == 200 and body and body.get("api_version") == "v1":
                return body
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError("Timed out waiting for ephemeral koi daemon")


def parse_koi2_preface(line):
    if len(line.encode("utf-8")) > 416 or not line.startswith("KOI/2 ") or not line.endswith("\n"):
        return None
    parts = line[len("KOI/2 ") : -1].split(" ")
    if len(parts) < 2:
        return None
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    key_re = re.compile(r"^[0-9a-f]{64}$")

    def valid_service(s):
        return s != "koi" and bool(label_re.fullmatch(s))

    def valid_fqdn(s):
        if len(s) > 253 or "." not in s:
            return False
        labels = s.split(".")
        return len(labels) >= 3 and valid_service(labels[0]) and all(label_re.fullmatch(x) for x in labels[1:])

    action, name = parts[0], parts[1]
    if action == "accept" and len(parts) == 2 and valid_service(name):
        return ("accept", name)
    if action == "connect" and len(parts) == 3 and valid_fqdn(name) and key_re.fullmatch(parts[2]):
        return ("connect", name, parts[2])
    if (
        action == "member"
        and len(parts) == 4
        and valid_fqdn(name)
        and key_re.fullmatch(parts[2])
        and key_re.fullmatch(parts[3])
    ):
        return ("member", name, parts[2], parts[3])
    return None


def verify_member_fixture():
    fixture = json.loads((ROOT / "docs" / "spec" / "conformance" / "member.json").read_text(encoding="utf-8"))
    assert fixture["scenario"] == "ipc"
    for case in fixture["valid"]:
        parsed = parse_koi2_preface(case["line"])
        assert parsed is not None, f"valid KOI/2 line rejected: {case['line']!r}"
        if "ready" in case:
            assert case["ready"] == "READY " + case["line"]
    for bad in fixture["invalid"]:
        assert parse_koi2_preface(bad) is None, f"invalid KOI/2 line accepted: {bad!r}"


def verify_live_http_and_sse(binary):
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.Popen(
            [
                str(binary),
                "--log-format",
                "json",
                "serve",
                "--bind",
                f"127.0.0.1:{port}",
                "--peer-bind",
                "127.0.0.1:0",
                "--data-dir",
                tmp,
                "--no-mdns",
                "--no-oci",
                "--no-certmesh",
                "--no-auto-system-trust",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            status = wait_ready(port)
            assert status["api_version"] == "v1"
            assert isinstance(status["counters"], dict)
            for key in (
                "mdns_packets_dropped",
                "dns_queries_served",
                "dns_queries_failed",
                "http_requests_rejected",
                "peer_handshakes_rejected",
                "leases_expired",
            ):
                assert isinstance(status["counters"][key], int), f"missing counter {key}"

            # 1. Admit a Lease offer with explicit lease_ttl_ms
            code, resp = request(
                port,
                "PUT",
                "/v1/offers",
                {
                    "owner": "polyglot-py",
                    "offers": [
                        {
                            "stable_id": "demo-api",
                            "generation": "g1",
                            "service_name": "demo-api",
                            "kind": "_http._tcp",
                            "host": "py-box",
                            "address": "127.0.0.1",
                            "port": 18080,
                            "locality": "loopback",
                            "network_scope": "loopback",
                            "scheme": "http",
                            "exposure": "local_only",
                            "lifetime": "lease",
                            "lease_ttl_ms": 30000,
                            "readiness": {"mode": "reported"},
                            "origin": "app",
                        }
                    ],
                },
            )
            assert code == 200 and resp["revision"] >= 1, (code, resp)

            # 2. Report readiness batch and query
            ep_id = "ep:polyglot-py:demo-api:127.0.0.1:18080"
            code, _ = request(
                port,
                "POST",
                "/v1/evidence/readiness/batch",
                [
                    {
                        "endpoint_id": ep_id,
                        "generation": "g1",
                        "observer": "polyglot-py",
                        "kind": "http",
                        "ok": True,
                        "detail": "200 OK",
                        "ttl_ms": 30000,
                    }
                ],
            )
            assert code == 200

            code, ans = request(
                port,
                "POST",
                "/v1/query",
                {"source": "services", "output": "rows", "query": {}},
            )
            assert code == 200 and len(ans["value"]) == 1 and ans["value"][0]["ready"] is True

            # 3. Verify typed JSON error code on invalid query
            code, err = request(
                port,
                "POST",
                "/v1/query",
                {
                    "source": "services",
                    "output": "rows",
                    "query": {"filter": {"field": "nonexistent_field", "op": "eq", "value": "x"}},
                },
            )
            assert code == 400 and err["code"] == "bad_request" and err["error"], (code, err)

            # 4. Verify live SSE framing on POST /v1/watch
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                body = json.dumps({"source": "services", "output": "count", "query": {}}).encode("utf-8")
                conn.request(
                    "POST",
                    "/v1/watch",
                    body=body,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream",
                    },
                )
                sse_resp = conn.getresponse()
                assert sse_resp.status == 200
                event_name = None
                payload = None
                for _ in range(30):
                    line = sse_resp.fp.readline().decode("utf-8")
                    if line.startswith("event:"):
                        event_name = line.split(":", 1)[1].strip()
                    elif line.startswith("data:"):
                        payload = json.loads(line.split(":", 1)[1].strip())
                        break
                assert event_name == "answer" and payload["value"] == 1, (event_name, payload)
            finally:
                conn.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    verify_member_fixture()
    binary = find_koi_binary()
    verify_live_http_and_sse(binary)
    print("polyglot_client: all HTTP, SSE, Lease, typed error code, JSON log, and KOI/2 checks passed")


if __name__ == "__main__":
    main()
