#!/bin/sh
# Test-only entry for tools/docs-service/Dockerfile.test: run the suite, print the result, then answer every GET with 200 so the
# throwaway service stays "healthy" (the repo-root railway.toml healthcheck) while its logs are read. Never part of the real service.
uname -r; id; grep -E 'Seccomp|NoNewPrivs' /proc/self/status
/opt/basht-office/bin/python -m unittest -v tools/docs-service/tests/test_docs_service.py > /tmp/t/out.log 2>&1
rc=$?
grep -vE '^(test_|  )' /tmp/t/out.log | tail -80
echo "passed tests: $(grep -cE ' ok$' /tmp/t/out.log)"
echo "skipped tests: $(grep -cE 'skipped' /tmp/t/out.log)"
echo "DOCS_TEST_EXIT=$rc"
exec /opt/basht-office/bin/python -I -c "
import http.server as h
class H(h.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self, *a): pass
import socket
class S(h.HTTPServer):
    address_family = socket.AF_INET6
S(('::', 8080), H).serve_forever()
"
