"""Run against a built Koi binary. Uses temporary state and loopback only.

    python assessment_probe.py PATH_TO_KOI_EXE

No installation, multicast, Docker, or system trust changes. Only the two
private test daemon processes are stopped. The restart simulates process loss.
"""
import contextlib
import http.client
import http.server
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello from assessment")

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def daemon(exe, state):
    args = [exe, "serve", "--bind", "127.0.0.1:0", "--peer-bind", "127.0.0.1:0",
            "--tls-bind", "127.0.0.1:0", "--data-dir", state, "--no-mdns",
            "--no-oci", "--no-auto-system-trust"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True,
                          env=dict(os.environ, RUST_LOG="error")) as proc:
        try:
            line = proc.stdout.readline()
            port = int(re.search(r"http://127[.]0[.]0[.]1:(\d+)/ui", line)[1])

            def api(path, payload=None, verb=None):
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as c:
                    data = json.dumps(payload) if payload is not None else None
                    c.request(verb or ("POST" if data else "GET"), "/v1/" + path, data,
                              {"Content-Type": "application/json"})
                    response = c.getresponse()
                    raw = response.read()
                    if response.status >= 400:
                        raise RuntimeError((path, response.status, response.reason))
                    return raw.decode() if path.endswith("/web-root") else json.loads(raw or b"null")

            yield api, f"http://127.0.0.1:{port}"
        finally:
            if os.name == "nt":
                proc.terminate()
            else:
                proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def active(api, required="koi"):
    for _ in range(100):
        info = api("certmesh/https-info")
        if info["active"] and any(r["prefix"] == required for r in info["routes"]):
            return info
        time.sleep(0.05)
    raise TimeoutError("waiting for live TLS route " + required)


def check(exe, state, port):
    with daemon(exe, state) as (api, url):
        offer = dict(stable_id="app", service_name="demo", kind="_http._tcp",
                     address="127.0.0.1", host="lab", port=port, locality="loopback",
                     network_scope="lan", readiness={"mode": "reported"})
        eid = f"ep:sample:app:127.0.0.1:{port}"

        def replace(g):
            api("offers", dict(owner="sample", offers=[dict(offer, generation=g)]), "PUT")

        def report(g):
            api("evidence/readiness", dict(endpoint_id=eid, generation=g, observer="sample",
                                           kind="http", ok=True, detail="200", ttl_ms=60000))
            print("After report", g, api("explain/demo")["verdict"])

        replace("g1")
        report("g1")
        replace("g2")
        print("After replacement", api("explain/demo")["verdict"])
        report("g2")
        print("Explain by endpoint ID", api("explain/" + eid)["found"])
        report("g1")
        status = dict(jsonrpc="2.0", id=1, method="tools/call",
                      params=dict(name="koi_status", arguments={}))
        http_mcp = api("mcp", status)
        stdio = subprocess.check_output([exe, "--url", url, "mcp-serve"], text=True,
                                        input=json.dumps(status) + "\n", timeout=5)
        for name, response in [("HTTP", http_mcp), ("stdio", json.loads(stdio))]:
            print(name, "MCP services", response["result"]["structuredContent"]["counts"]["services"])
        api("offers", dict(owner="sample", offers=[]), "PUT")
        api("certmesh/create", dict(name="Test", suffix="internal", machine_name="lab"))
        active(api)
        api("routes", dict(prefix="grafana", upstream=str(port), loopback_only=True), "PUT")
        info = active(api, "grafana")
        hostname = next(r["fqdn"] for r in info["routes"] if r["prefix"] == "grafana")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=api("certmesh/web-root"))
        tls_port = int(info["listen_addr"].rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as tcp:
            with ctx.wrap_socket(tcp, server_hostname=hostname) as tls:
                tls.sendall(f"GET / HTTP/1.0\r\nHost: {hostname}\r\n\r\n".encode())
                reply = http.client.HTTPResponse(tls)
                reply.begin()
                assert reply.read() == b"hello from assessment"
                print("TLS via", hostname, reply.status)
        print("Mapped route explanation", api("explain/grafana")["verdict"])
        print("Before restart", [r["prefix"] for r in info["routes"]])
    with daemon(exe, state) as (api, _):
        print("After restart", [r["prefix"] for r in active(api)["routes"]])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as state, http.server.HTTPServer(("127.0.0.1", 0), App) as app:
        threading.Thread(target=app.serve_forever, daemon=True).start()
        try:
            check(str(Path(sys.argv[1]).resolve()), state, app.server_port)
        finally:
            app.shutdown()
