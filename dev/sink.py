"""Tiny delivery sink for the dev stack: records every POST and serves them back.

  POST /slack  /json  -> stored (and printed to the container log)
  GET  /events        -> JSON list of everything received, newest last
  DELETE /events      -> forget them
"""
import json
import http.server

EVENTS = []


class H(http.server.BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            body = json.loads(raw)
        except ValueError:
            body = raw.decode(errors="replace")
        EVENTS.append({"path": self.path, "headers": dict(self.headers), "body": body})
        print(f"--- POST {self.path}\n{json.dumps(body, indent=2) if isinstance(body, dict) else body}", flush=True)
        self._json(200, {"ok": True})

    def do_GET(self):
        self._json(200, EVENTS) if self.path == "/events" else self._json(404, {})

    def do_DELETE(self):
        EVENTS.clear()
        self._json(200, {"ok": True})

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 9099), H).serve_forever()
