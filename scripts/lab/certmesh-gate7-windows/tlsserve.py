# A stand-in TLS server for the Gate 7 runs: serves CHAIN with KEY on PORT,
# logs each request's User-Agent to LOG, and reloads its certificate when
# FLAG's time changes (as a proxy reloaded by a hook would); FLAG "-" never.
import http.server, os, ssl, sys, threading
chain, key, flag, port, log, tag = sys.argv[1:7]
out = open(log, "a", buffering=1)
lock = threading.Lock()
state = {"mark": None, "ctx": None}
def mark():
    if flag == "-":
        return None
    try:
        return os.stat(flag).st_mtime_ns
    except FileNotFoundError:
        return None
def context():
    with lock:
        m = mark()
        if state["ctx"] is None or m != state["mark"]:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(chain, key)
            state["ctx"], state["mark"] = ctx, m
            out.write(f"# loaded (flag {m})\n")
        return state["ctx"]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        out.write(self.headers.get("User-Agent", "-") + "\n")
        body = f"KOI-{tag}-OK {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
class S(http.server.ThreadingHTTPServer):
    def get_request(self):
        sock, addr = self.socket.accept()
        return context().wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
    def handle_error(self, request, client_address):
        out.write(f"# handshake or request failed from {client_address[0]}: {sys.exc_info()[1]}\n")
context()
S(("0.0.0.0", int(port)), H).serve_forever()
