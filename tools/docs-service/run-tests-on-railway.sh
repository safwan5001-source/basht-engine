#!/bin/sh
# Test-only entry for tools/docs-service/Dockerfile.test: print what this Railway machine allows (kernel, capabilities, namespaces, uid switching), run the
# whole suite as root in the SPLIT layout, print the result, then answer every GET with 200 so the throwaway service stays "healthy"
# (the repo-root railway.toml healthcheck) while its logs are read. Never part of the real service.
uname -r; id
echo "--- capabilities / confinement of this container"
grep -E 'CapInh|CapPrm|CapEff|CapBnd|CapAmb|Seccomp|NoNewPrivs' /proc/self/status
echo "ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope 2>&1)  protected_hardlinks: $(cat /proc/sys/fs/protected_hardlinks 2>&1)  protected_symlinks: $(cat /proc/sys/fs/protected_symlinks 2>&1)"
echo "unshare -n: $(unshare -n true 2>&1 && echo allowed)"
echo "setuid to 10002 (setpriv): $(setpriv --reuid 10002 --regid 10002 --clear-groups id -u 2>&1)"
echo "mounted /tmp: $(grep ' /tmp ' /proc/mounts | head -1)"
echo "--- suite"
(cd tools/docs-service/tests && /opt/basht-office/bin/python -m unittest -v test_docs_service test_docs_hardening) > /tmp/t/out.log 2>&1
rc=$?
grep -vE '^(test_|  )' /tmp/t/out.log | tail -120
echo "passed tests: $(grep -cE ' ok$' /tmp/t/out.log)"
echo "skipped tests: $(grep -cE 'skipped' /tmp/t/out.log)"
grep -E 'skipped' /tmp/t/out.log | head -20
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
