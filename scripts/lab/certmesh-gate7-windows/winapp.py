import http.server, sys
log = open(sys.argv[2], "a", buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        log.write(self.headers.get("User-Agent", "-") + "\n")
        self.send_response(200); self.end_headers()
        self.wfile.write(b"KOI-WIN-APP-OK " + self.path.encode())
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
