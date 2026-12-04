"""basht-docs: the private document service and its engine-side client.

Proves, with the real extractor and a real worker where the host allows it, that
  * the service reads documents exactly as the local extractor did (the whole hostile corpus, byte-equal derivatives);
  * the processing is isolated: scrubbed environment (no secret of the service reaches the extractor), seccomp-level worker that blocks
    network / subprocess / write-outside (the extractor's own self-test), a host that cannot prove the level parses NOTHING, no root;
  * limits hold: body size, slow/short uploads, one extraction at a time (busy), a hard kill of the whole process group;
  * every request directory is gone afterwards (success, refusal, crash, timeout, disconnect), leftovers are swept at start-up;
  * the client never trusts a frame (traversal, sizes, trailing bytes, wrong type, sha mismatch) and never falls back to local parsing.

    OFFICE_PYTHON=/opt/basht-office/bin/python  python3 -m unittest discover -s tools/docs-service/tests -v
Two modes, chosen by who runs the tests: as ROOT (a container, a root lab: `sudo -n` in CI) the service runs SPLIT, exactly as in the image (launcher as
root, front uid 10001, parse uid 10002); as a normal user it runs in the single-process lab mode (DOCS_ALLOW_UNPRIVILEGED=1) and the tests that need the
uid separation skip. The tests that need the office venv skip cleanly without OFFICE_PYTHON; the protocol/limit/cleanup/client tests need only python3.
"""
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICE = os.path.join(os.path.dirname(HERE), "server.py")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
CLIENT = os.path.join(ROOT, "tools", "docs-client", "remote_extract.py")
EXTRACTOR = os.path.join(ROOT, "tools", "office", "safe_extract.py")
OFFICE_TESTS = os.path.join(ROOT, "tools", "office", "tests")
PY = os.environ.get("OFFICE_PYTHON", "")
OFFICE_SKIP = None
if not PY or not os.access(PY, os.X_OK):
    OFFICE_SKIP = "OFFICE_PYTHON not set or not executable"
SPLIT = os.geteuid() == 0                      # as root the service runs split (front uid 10001 / parse uid 10002)
SPLIT_SKIP = None if SPLIT else "needs root: the uid separation only exists when the launcher runs as root"
PARSE_UID = 10002
FRONT_UID = 10001
TOKEN = secrets.token_urlsafe(40)
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools", "docs-client"))
sys.dont_write_bytecode = True
sys.path.insert(0, OFFICE_TESTS)

CANARY = {"RAILWAY_TOKEN": "canary-railway-token-1f3a", "DATABASE_URL": "postgres://canary:canary@db/canary",
          "OPENAI_API_KEY": "canary-openai-key-77aa", "BASHT_DOCS_SECRET": "canary-docs-secret"}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Service:
    """The real server.py as a subprocess, with the secrets a careless deployment might leak sitting in its environment."""

    def __init__(self, tmp, extractor=None, python=None, extra=None, name="svc"):
        self.tmp = tmp
        self.req_root = os.path.join(tmp, name + "-req")
        self.port = free_port()
        self.url = "http://127.0.0.1:%d" % self.port
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "LANG": "C.UTF-8", "PORT": str(self.port), "DOCS_BIND": "127.0.0.1",
               "DOCS_EXTRACTOR": extractor or EXTRACTOR, "OFFICE_PYTHON": python or PY or sys.executable,
               "DOCS_TMP_ROOT": self.req_root, "TMPDIR": tmp, "DOCS_TOKEN": TOKEN, **CANARY}
        if not SPLIT:
            env["DOCS_ALLOW_UNPRIVILEGED"] = "1"
        env.update(extra or {})
        env = {k: v for k, v in env.items() if v is not None}
        self.log = os.path.join(tmp, name + ".log")
        self.fh = open(self.log, "wb")
        self.p = subprocess.Popen([sys.executable, SERVICE], env=env, stdout=self.fh, stderr=subprocess.STDOUT)
        self.wait()

    def wait(self):
        t = time.monotonic() + 60                  # split mode proves its separation (several short probes) before it listens
        while time.monotonic() < t:
            if self.p.poll() is not None:
                raise RuntimeError("service exited: " + self.logtext())
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                c.request("GET", "/healthz")
                r = c.getresponse()
                r.read()
                c.close()
                if r.status in (200, 503):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("service did not start: " + self.logtext())

    def logtext(self):
        self.fh.flush()
        with open(self.log, "rb") as fh:
            return fh.read().decode("utf-8", "replace")

    def leftovers(self, wait=5.0):
        """What is left in the request root. The response is sent before the request dir is removed (`finally`), so look for up to `wait` s."""
        end = time.monotonic() + wait
        while True:
            try:
                left = sorted(os.listdir(self.req_root))
            except OSError:
                left = []
            if not left or time.monotonic() >= end:
                return left
            time.sleep(0.1)

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
        self.fh.close()


def sign_headers(method, target, length, body_sha, token=None, nonce=None, ts=None):
    ts = str(int(time.time()) if ts is None else ts)
    nonce = nonce or secrets.token_hex(16)
    key = (token or TOKEN).encode()
    mac = hmac.new(key, "\n".join(("basht-docs-v1", method, target, ts, nonce, str(length), body_sha)).encode(), hashlib.sha256).hexdigest()
    h = {"X-Docs-Auth": "v1:%s:%s:%s" % (ts, nonce, mac)}
    if method == "POST":
        h["X-Docs-Body-Sha256"] = body_sha
    return h


def resp_mac(nonce, sha_hex, token=None):
    return hmac.new((token or TOKEN).encode(), ("basht-docs-v1-resp\n%s\n%s" % (nonce, sha_hex)).encode(), hashlib.sha256).digest()


def post(svc, query, body, headers=None, timeout=60, path="/extract", sign=True, token=None):
    target = path + query
    h = dict(headers or {})
    nonce = None
    if sign:
        sh = sign_headers("POST", target, len(body), hashlib.sha256(body).hexdigest(), token)
        nonce = sh["X-Docs-Auth"].split(":")[2]
        h.update(sh)
    c = http.client.HTTPConnection("127.0.0.1", svc.port, timeout=timeout)
    c.request("POST", target, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    post.last_nonce = nonce
    return r.status, dict(r.getheaders()), data


def get(svc, path, timeout=30, sign=True, token=None, headers=None):
    h = dict(headers or {})
    if sign:
        h.update(sign_headers("GET", path, 0, "", token))
    c = http.client.HTTPConnection("127.0.0.1", svc.port, timeout=timeout)
    c.request("GET", path, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict(r.getheaders()), data


def raw_head(method, target, length, sha="0" * 64, extra=b""):
    """A signed request head for the raw-socket tests (partial bodies, trickles). `length` is what the head promises."""
    h = sign_headers(method, target, length, sha)
    lines = ["%s %s HTTP/1.0" % (method, target), "Content-Length: %s" % length, "X-Docs-Auth: " + h["X-Docs-Auth"]]
    if method == "POST":
        lines.append("X-Docs-Body-Sha256: " + h["X-Docs-Body-Sha256"])
    return ("\r\n".join(lines) + "\r\n").encode() + extra + b"\r\n"


def put_auth(c, method, target, length, sha="0" * 64):
    h = sign_headers(method, target, length, sha)
    for k, v in h.items():
        c.putheader(k, v)


def parse_frame(data):
    (n,) = struct.unpack(">I", data[:4])
    header = json.loads(data[4:4 + n].decode("utf-8"))
    rest = data[4 + n:]
    files, off = {}, 0
    for f in header.get("files", []):
        files[f["name"]] = rest[off:off + f["size"]]
        off += f["size"]
    assert off + 32 == len(rest), "frame has trailing bytes (or no response MAC)"
    return header, files


def write_stub(path, body):
    with open(path, "w") as fh:
        fh.write("import json, os, sys, time\n" + body)
    return path


def client_run(url, src, kind, out, *extra, env=None, py=None):
    e = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "BASHT_DOCS_TOKEN": TOKEN}
    if url is not None:
        e["BASHT_DOCS_URL"] = url
    e.update(env or {})
    e = {k: v for k, v in e.items() if v is not None}
    p = subprocess.run([py or sys.executable, "-I", CLIENT, src, "--kind", kind, "--out", out, *extra], capture_output=True, timeout=180, env=e)
    assert p.returncode == 0, p.stderr.decode()[-2000:]
    return json.loads(p.stdout)


# ====================================================================== protocol, limits, isolation of the front (stub extractors)
class Front(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="docs-front-")
        os.chmod(cls.tmp, 0o1777)                  # the stubs (run as the parse uid in split mode) write their pid files here
        cls.pidfile = os.path.join(cls.tmp, "grandchild.pid")
        corrupt = '{"ok": false, "error": "corrupt", "reason": "corrupt_pdf", "meta": {"kind": "pdf", "truncated": false, "warnings": []}, "sha256": null'
        cls.stub_env = write_stub(os.path.join(cls.tmp, "stub_env.py"), (
            "open(os.path.join(os.getcwd(), 'residue.txt'), 'w').write(open(sys.argv[1], 'rb').read().decode('latin1'))\n"
            "d = {'ok': False, 'error': 'corrupt', 'reason': 'corrupt_pdf', 'meta': {'kind': 'pdf', 'truncated': False, 'warnings': []}, 'sha256': None,\n"
            "     '_env': dict(os.environ), '_argv': sys.argv[1:], '_cwd': os.getcwd(), '_uid': os.getuid(), '_ls': sorted(os.listdir(os.getcwd()))}\n"
            "print(json.dumps(d))\n"))
        cls.stub_sleep = write_stub(os.path.join(cls.tmp, "stub_sleep.py"), (
            "import subprocess\n"
            "g = subprocess.Popen(['/bin/sleep', '300'])\n"
            "open(%r, 'w').write(str(g.pid))\n"
            "time.sleep(300)\n" % cls.pidfile))
        cls.stub_slow = write_stub(os.path.join(cls.tmp, "stub_slow.py"), (
            "time.sleep(2.5)\n"
            "print(%r + '}')\n" % corrupt))
        cls.stub_long = write_stub(os.path.join(cls.tmp, "stub_long.py"), (
            "time.sleep(12)\n"
            "print(%r + '}')\n" % corrupt))
        cls.stub_evil_dirs = write_stub(os.path.join(cls.tmp, "stub_evil_dirs.py"), (
            "d = os.path.join(os.getcwd(), 'bx-evil', 'inner'); os.makedirs(d)\n"
            "open(os.path.join(d, 'big.bin'), 'wb').write(b'z' * 100000)\n"
            "os.chmod(d, 0o000); os.chmod(os.path.dirname(d), 0o500)\n"
            "print(%r + '}')\n" % corrupt))
        cls.strayfile = os.path.join(cls.tmp, "stray.pid")
        cls.stub_daemon = write_stub(os.path.join(cls.tmp, "stub_daemon.py"), (
            "import subprocess\n"
            "g = subprocess.Popen(['/bin/sleep', '300'], start_new_session=True, stdout=subprocess.DEVNULL)\n"      # leaves the extractor's process group
            "open(%r, 'w').write(str(g.pid))\n"
            "print(%r + '}')\n" % (cls.strayfile, corrupt)))
        cls.stub_holds_pipe = write_stub(os.path.join(cls.tmp, "stub_holds_pipe.py"), (
            "import subprocess\n"
            "g = subprocess.Popen(['/bin/sleep', '300'], start_new_session=True)\n"       # keeps our stdout pipe open, outside the group
            "open(%r, 'w').write(str(g.pid))\n"
            "time.sleep(300)\n" % cls.strayfile))
        cls.stub_crash = write_stub(os.path.join(cls.tmp, "stub_crash.py"), (
            "open(os.path.join(os.getcwd(), 'half-written.bin'), 'wb').write(b'x' * 1000)\n"
            "sys.exit(1)\n"))
        cls.stub_escape = write_stub(os.path.join(cls.tmp, "stub_escape.py"), (
            "out = sys.argv[sys.argv.index('--out') + 1]\n"
            "os.makedirs(out, exist_ok=True)\n"
            "mode = open(%r).read().strip() if os.path.exists(%r) else 'abs'\n"
            "if mode == 'abs':\n"
            "    p = '/etc/hostname'\n"
            "else:\n"
            "    p = os.path.join(out, 'link.md'); os.symlink('/etc/hostname', p)\n"
            "print(json.dumps({'ok': True, 'meta': {'kind': 'pdf'}, 'derivativePath': p, 'csvPaths': [], 'profilePath': None, 'rendered': [], 'sha256': None}))\n"
            % (os.path.join(cls.tmp, "escape-mode"), os.path.join(cls.tmp, "escape-mode"))))
        cls.services = []

    @classmethod
    def tearDownClass(cls):
        for s in cls.services:
            s.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def svc(self, **kw):
        s = Service(self.tmp, name="s%d" % len(self.services), **kw)
        self.services.append(s)
        return s

    # ---------------------------------------------------------------- environment, uid, residue
    def test_extractor_gets_a_scrubbed_environment_and_leaves_no_residue(self):
        s = self.svc(extractor=self.stub_env, extra={"DOCS_REQUIRE_SANDBOX": "seccomp"})
        marker = b"DOCUMENT-TEXT-MUST-NOT-LEAK-9137"
        st, _, data = post(s, "?kind=pdf", marker + b" more bytes")
        self.assertEqual(st, 200)
        h, _ = parse_frame(data)
        env = h["_env"]
        self.assertEqual(sorted(env), sorted(["LANG", "LC_ALL", "PATH", "HOME", "TMPDIR", "OFFICE_REQUIRE_SANDBOX", "OFFICE_PYTHON"]))
        for k, v in CANARY.items():
            self.assertNotIn(k, env)
            self.assertNotIn(v, json.dumps(h))
        self.assertEqual(env["OFFICE_REQUIRE_SANDBOX"], "seccomp")
        self.assertTrue(env["TMPDIR"].startswith(s.req_root + os.sep), "its temp space is the per-request directory")
        self.assertTrue(env["HOME"].startswith(s.req_root + os.sep))
        self.assertEqual(h["_cwd"], env["TMPDIR"])
        self.assertEqual(h["_uid"], PARSE_UID if SPLIT else os.geteuid(), "split mode: the extractor is NOT the user that holds the token")
        self.assertIn("residue.txt", h["_ls"])
        self.assertEqual(s.leftovers(), [], "the request directory (input, residue) is removed after the response")
        self.assertNotIn("DOCUMENT-TEXT", s.logtext(), "document content is never logged")
        self.assertNotIn(CANARY["RAILWAY_TOKEN"], s.logtext())

    def test_requirement_cannot_be_set_by_the_request_or_lowered(self):
        s = self.svc(extractor=self.stub_env, extra={"DOCS_REQUIRE_SANDBOX": "kernel"})
        st, _, data = post(s, "?kind=pdf", b"x", headers={"X-Require-Sandbox": "audit-hook-only", "OFFICE_REQUIRE_SANDBOX": "audit-hook-only"})
        h, _ = parse_frame(data)
        self.assertEqual(h["_env"]["OFFICE_REQUIRE_SANDBOX"], "kernel")
        st, _, _ = post(s, "?kind=pdf&require_sandbox=audit-hook-only", b"x")
        self.assertEqual(st, 400, "unknown query parameters are refused, not ignored")
        for bad in ("audit-hook-only", "none", ""):
            env = {"PATH": "/usr/bin:/bin", "PORT": str(free_port()), "DOCS_BIND": "127.0.0.1", "DOCS_TMP_ROOT": os.path.join(self.tmp, "x"),
                   "DOCS_REQUIRE_SANDBOX": bad or "audit-hook-only", "DOCS_TOKEN": TOKEN}
            if not SPLIT:
                env["DOCS_ALLOW_UNPRIVILEGED"] = "1"
            p = subprocess.run([sys.executable, SERVICE], env=env, capture_output=True, timeout=20)
            self.assertEqual(p.returncode, 2, "the service does not start with a level below seccomp: " + bad)

    def test_service_reads_no_secret_and_no_unlisted_variable(self):
        names, text = set(), ""
        for f in ("server.py", "launcher.py", "executor.py"):
            with open(os.path.join(os.path.dirname(SERVICE), f)) as fh:
                src = fh.read()
            text += src
            names |= set(re.findall(r'(?:os\.environ|env)(?:\.get|\.pop)?\(\s*"([A-Z0-9_]+)"', src)) | set(re.findall(r'(?:os\.environ|env)\[\s*"([A-Z0-9_]+)"\](?!\s*=)', src))
            names |= set(re.findall(r'\("(DOCS_[A-Z_]+_UID)"', src))
        self.assertEqual(names, {"DOCS_KILL_AFTER_S", "DOCS_EXTRACTOR", "OFFICE_PYTHON", "DOCS_TMP_ROOT", "DOCS_REQUIRE_SANDBOX", "DOCS_VALIDATE_SCRIPT",
                                 "DOCS_ALLOW_TEST_ENV", "DOCS_ALLOW_UNPRIVILEGED", "DOCS_ALLOW_NO_AUTH", "DOCS_TOKEN", "DOCS_NETNS", "DOCS_FRONT_UID",
                                 "DOCS_PARSE_UID", "PORT", "DOCS_BIND", "DOCS_RECEIVE_DEADLINE_S", "DOCS_HEADER_DEADLINE_S", "DOCS_RESPONSE_DEADLINE_S"})
        for n in names - {"DOCS_TOKEN"}:
            self.assertNotRegex(n, r"(?i)token|secret|key|password|credential|database|url")
        self.assertNotIn("DOCS_REAP_STRAYS", text)

    # ---------------------------------------------------------------- request validation and limits
    def test_request_validation(self):
        s = self.svc(extractor=self.stub_env)
        for q in ("", "?kind=exe", "?kind=pdf&kind=pdf", "?kind=pdf&evil=1", "?kind=pdf&cursor=../x", "?kind=pdf&pages=1;2",
                  "?kind=pdf&render=a-b", "?kind=pdf&ocr=maybe", "?kind=pdf&max_chars=-5", "?kind=xlsx&sheet=" + "x" * 32,
                  "?kind=xlsx&sheet=a%0Ab", "?kind=pdf&cursor"):
            st, _, _ = post(s, q, b"x")
            self.assertEqual(st, 400, q)
        self.assertEqual(get(s, "/extract?kind=pdf")[0], 404)
        self.assertEqual(post(s, "", b"x", path="/elsewhere")[0], 404)
        self.assertEqual(s.leftovers(), [])

    def test_sheet_name_with_arabic_reaches_the_extractor_intact(self):
        s = self.svc(extractor=self.stub_env)
        st, _, data = post(s, "?kind=xlsx&sheet=%D8%A7%D9%84%D9%85%D8%A8%D9%8A%D8%B9%D8%A7%D8%AA", b"x")
        h, _ = parse_frame(data)
        self.assertIn("--sheet=المبيعات", h["_argv"])

    def test_size_limit_and_framing(self):
        s = self.svc(extractor=self.stub_env)
        st, _, _ = post(s, "?kind=pdf", b"")
        self.assertEqual(st, 200, "an empty body is passed on: the extractor answers `empty`")
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=20)
        c.putrequest("POST", "/extract?kind=pdf")
        c.putheader("Content-Length", "15000001")
        put_auth(c, "POST", "/extract?kind=pdf", 15000001)
        c.endheaders()
        r = c.getresponse()
        self.assertEqual(r.status, 413, "15,000,001 is refused from the header, before any byte is read")
        r.read()
        for hdr in ({"Transfer-Encoding": "chunked"}, {}):
            c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=20)
            c.putrequest("POST", "/extract?kind=pdf", skip_accept_encoding=True)
            for k, v in hdr.items():
                c.putheader(k, v)
            put_auth(c, "POST", "/extract?kind=pdf", "")
            c.endheaders()
            self.assertEqual(c.getresponse().status, 411)
        self.assertEqual(s.leftovers(), [])

    def test_exactly_the_limit_is_accepted(self):
        s = self.svc(extractor=self.stub_env)
        st, _, data = post(s, "?kind=pdf", b"\0" * 15_000_000, timeout=120)
        self.assertEqual(st, 200)
        self.assertEqual(parse_frame(data)[0]["error"], "corrupt")
        self.assertEqual(s.leftovers(), [])

    def test_short_upload_and_disconnect_leave_nothing(self):
        s = self.svc(extractor=self.stub_env)
        raw = socket.create_connection(("127.0.0.1", s.port), timeout=10)
        raw.sendall(raw_head("POST", "/extract?kind=pdf", 100000, extra=b"") + b"x" * 10_000)
        raw.shutdown(socket.SHUT_WR)                  # promised 100,000, sent 10,000
        resp = raw.recv(4096)
        raw.close()
        self.assertIn(b" 400 ", resp.split(b"\r\n")[0])
        self.assertEqual(s.leftovers(10), [])
        st, _, _ = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200, "the slot was released")

    def test_slow_sender_is_cut_off_and_frees_the_slot(self):
        s = self.svc(extractor=self.stub_env)
        raw = socket.create_connection(("127.0.0.1", s.port), timeout=40)
        raw.sendall(raw_head("POST", "/extract?kind=pdf", 1000) + b"abc")     # then silence
        t = time.monotonic()
        data = raw.recv(4096)                           # the idle timeout (15 s) closes it
        self.assertLess(time.monotonic() - t, 25)
        raw.close()
        self.assertEqual(s.leftovers(10), [])
        st, _, _ = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200)

    def test_one_extraction_at_a_time(self):
        s = self.svc(extractor=self.stub_slow)
        first = {}
        th = threading.Thread(target=lambda: first.update(r=post(s, "?kind=pdf", b"x")))
        th.start()
        time.sleep(0.8)
        t = time.monotonic()
        st, hdrs, data = post(s, "?kind=pdf", b"y" * 1_000_000)
        self.assertEqual(st, 503)
        self.assertEqual(hdrs.get("Retry-After"), "5")
        self.assertEqual(json.loads(data), {"ok": False, "error": "busy"})
        self.assertLess(time.monotonic() - t, 3, "refused after the grace period, its body is not read")
        th.join(20)
        self.assertEqual(first["r"][0], 200)
        self.assertEqual(s.leftovers(), [])

    def test_busy_answer_reaches_a_large_uploader(self):
        """review #1: a 14 MB upload refused as busy gets the 503 (not a connection reset), through the real client too."""
        s = self.svc(extractor=self.stub_long)
        first = {}
        th = threading.Thread(target=lambda: first.update(r=post(s, "?kind=pdf", b"x", timeout=60)))
        th.start()
        time.sleep(1.0)
        st, hdrs, data = post(s, "?kind=pdf", b"\0" * 14_000_000, timeout=60)
        self.assertEqual((st, json.loads(data)), (503, {"ok": False, "error": "busy"}))
        src = os.path.join(self.tmp, "big.pdf")
        with open(src, "wb") as fh:
            fh.write(b"\0" * 14_000_000)
        r = client_run(s.url, src, "pdf", os.path.join(self.tmp, "bigout", "out"))
        self.assertEqual((r["ok"], r["error"]), (False, "busy"), "the engine sees busy + retry, not docs_unreachable")
        th.join(40)

    def test_wait_lock_retries_while_busy(self):
        s = self.svc(extractor=self.stub_slow)
        th = threading.Thread(target=lambda: post(s, "?kind=pdf", b"x"))
        th.start()
        time.sleep(0.8)
        src = os.path.join(self.tmp, "w.pdf")
        open(src, "wb").write(b"x")
        r = client_run(s.url, src, "pdf", os.path.join(self.tmp, "wout", "out"), "--wait-lock", "20")
        th.join(20)
        self.assertNotEqual(r.get("error"), "busy", "the caller's --wait-lock is honoured by the client")

    def test_receive_deadline_is_total_not_per_byte(self):
        """review #2: one byte every second, forever, is cut at the total deadline and frees the single slot."""
        s = self.svc(extractor=self.stub_env, extra={"DOCS_RECEIVE_DEADLINE_S": "3"})
        raw = socket.create_connection(("127.0.0.1", s.port), timeout=30)
        raw.sendall(raw_head("POST", "/extract?kind=pdf", 1000000))
        t = time.monotonic()
        closed = None
        try:
            while time.monotonic() - t < 15:
                raw.sendall(b"x")
                time.sleep(0.7)
                raw.settimeout(0.01)
                try:
                    if raw.recv(4096):
                        closed = time.monotonic() - t
                        break
                except socket.timeout:
                    pass
                raw.settimeout(30)
        except OSError:
            closed = time.monotonic() - t
        raw.close()
        self.assertIsNotNone(closed, "the connection was cut")
        self.assertLess(closed, 9)
        self.assertEqual(s.leftovers(10), [])
        self.assertEqual(post(s, "?kind=pdf", b"x")[0], 200)

    def test_slow_headers_cannot_hold_all_connections(self):
        """review #3: 8 trickling connections are dropped at the total header deadline; /healthz answers again."""
        s = self.svc(extractor=self.stub_env, extra={"DOCS_HEADER_DEADLINE_S": "2"})
        socks = []
        for _ in range(8):
            c = socket.create_connection(("127.0.0.1", s.port), timeout=10)
            c.sendall(b"GET /heal")
            socks.append(c)
        time.sleep(0.5)
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=5)
        c.request("GET", "/healthz")
        self.assertEqual(c.getresponse().status, 503, "all slots taken while they trickle")
        time.sleep(3.0)
        ok = False
        for _ in range(10):
            try:
                c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=5)
                c.request("GET", "/healthz")
                ok = c.getresponse().status == 200
            except OSError:
                pass
            if ok:
                break
            time.sleep(0.5)
        for c in socks:
            c.close()
        self.assertTrue(ok, "after the header deadline the service answers again")

    def test_option_values_starting_with_a_dash_are_values_not_flags(self):
        """review #6: `sheet=-Summary` reaches the extractor as ONE argument `--sheet=-Summary`."""
        s = self.svc(extractor=self.stub_env)
        st, _, data = post(s, "?kind=xlsx&sheet=-Summary&cursor=-1", b"x")
        h, _ = parse_frame(data)
        self.assertEqual(st, 200)
        self.assertIn("--sheet=-Summary", h["_argv"])
        self.assertIn("--cursor=-1", h["_argv"])
        self.assertNotIn("-Summary", h["_argv"])

    def test_unreadable_subdirectories_do_not_survive(self):
        """review #7: a worker that chmods its directories to 000/500 does not leave the request directory behind."""
        s = self.svc(extractor=self.stub_evil_dirs)
        st, _, _ = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200)
        self.assertEqual(s.leftovers(5), [])
        os.makedirs(os.path.join(s.req_root, "r-" + "0" * 16, "a", "b"))
        open(os.path.join(s.req_root, "r-" + "0" * 16, "a", "b", "f"), "w").write("x")
        os.chmod(os.path.join(s.req_root, "r-" + "0" * 16, "a", "b"), 0o000)
        os.chmod(os.path.join(s.req_root, "r-" + "0" * 16, "a"), 0o500)
        s.stop()
        s2 = Service(self.tmp, extractor=self.stub_env, name="sweep2", extra={"DOCS_TMP_ROOT": s.req_root})
        self.services.append(s2)
        self.assertEqual(s2.leftovers(5), [], "the start-up sweep removes it too")

    def test_aborted_call_frees_the_slot(self):
        """review #9: a caller that goes away does not keep the extraction slot for the extractor's full deadline."""
        s = self.svc(extractor=self.stub_long)
        raw = socket.create_connection(("127.0.0.1", s.port), timeout=10)
        raw.sendall(raw_head("POST", "/extract?kind=pdf", 1, sha=hashlib.sha256(b"x").hexdigest()) + b"x")
        time.sleep(1.5)
        raw.close()
        self.assertEqual(s.leftovers(6), [], "request dir (and slot) released within seconds, well before the 12 s the extractor would take")
        self.assertIn("outcome=peer_gone", s.logtext())

    @unittest.skipIf(SPLIT_SKIP, SPLIT_SKIP or "")
    def test_orphans_of_a_request_are_killed_by_uid(self):
        """review #8, solved properly: the parse uid is dedicated, so after EVERY job all of its processes are killed (kill(-1) as that uid), including code
        that daemonised out of the process group. Nothing else on the host is touched (the launcher only ever signals its own parse uid)."""
        s = self.svc(extractor=self.stub_daemon)
        st, _, _ = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200)
        pid = int(open(self.strayfile).read())
        end = time.monotonic() + 5
        alive = True
        while alive and time.monotonic() < end:
            try:
                with open("/proc/%d/stat" % pid) as fh:
                    f = fh.read().rsplit(")", 1)[1].split()
                alive = f[0] != "Z"
            except OSError:
                alive = False
            time.sleep(0.2)
        self.assertFalse(alive, "the stray process was killed")

    def test_a_stray_holding_the_output_pipe_cannot_wedge_the_slot(self):
        s = self.svc(extractor=self.stub_holds_pipe, extra={"DOCS_KILL_AFTER_S": "3"})
        t = time.monotonic()
        st, _, data = post(s, "?kind=pdf", b"x", timeout=40)
        self.assertEqual(st, 200)
        self.assertEqual(parse_frame(data)[0]["reason"], "timeout")
        self.assertLess(time.monotonic() - t, 20)
        self.assertEqual(s.leftovers(5), [])
        self.assertEqual(post(s, "?kind=pdf", b"x", timeout=40)[0], 200, "the slot is free again")
        try:
            os.kill(int(open(self.strayfile).read()), 9)          # the stray is outside the group: this test cleans up after itself
        except (OSError, ValueError):
            pass

    def test_single_page_and_range_syntax(self):
        """Codex P2: `--pages 3` / `--render 1` (a single page) are valid, exactly as the extractor's parse_range."""
        s = self.svc(extractor=self.stub_env)
        for q in ("pages=3", "render=1", "pages=2-5", "render=1-2"):
            st, _, data = post(s, "?kind=pdf&" + q, b"x")
            self.assertEqual(st, 200, q)
        for q in ("pages=", "pages=a", "render=1-", "pages=1-2-3", "pages=%0A1"):
            st, _, _ = post(s, "?kind=pdf&" + q, b"x")
            self.assertIn(st, (200, 400), q)
        self.assertEqual(post(s, "?kind=pdf&pages=1-2-3", b"x")[0], 400)

    def test_default_bind_starts(self):
        """review #11: no DOCS_BIND = dual-stack `::`, falling back to IPv4 where IPv6 does not exist."""
        s = self.svc(extractor=self.stub_env, extra={"DOCS_BIND": ""})
        st, _, _ = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200)

    def test_hard_kill_takes_the_whole_process_group(self):
        s = self.svc(extractor=self.stub_sleep, extra={"DOCS_KILL_AFTER_S": "3"})
        t = time.monotonic()
        st, _, data = post(s, "?kind=pdf", b"x")
        self.assertEqual(st, 200)
        h, _ = parse_frame(data)
        self.assertEqual((h["ok"], h["error"], h["reason"]), (False, "unsafe", "timeout"))
        self.assertLess(time.monotonic() - t, 15)
        pid = int(open(self.pidfile).read())
        t = time.monotonic() + 5
        alive = True
        while alive and time.monotonic() < t:
            try:
                os.kill(pid, 0)
                time.sleep(0.2)
                with open("/proc/%d/stat" % pid) as fh:
                    alive = fh.read().split(")")[-1].split()[0] != "Z"
            except (OSError, ProcessLookupError):
                alive = False
        self.assertFalse(alive, "a process the extractor left behind is killed with its group")
        self.assertEqual(s.leftovers(), [])

    def test_crash_and_garbage_output_are_engine_unavailable_and_cleaned(self):
        s = self.svc(extractor=self.stub_crash)
        st, _, data = post(s, "?kind=pdf", b"x")
        h, _ = parse_frame(data)
        self.assertEqual((st, h["ok"], h["error"]), (200, False, "engine_unavailable"))
        self.assertEqual(s.leftovers(), [])

    def test_output_outside_the_output_dir_is_never_served(self):
        s = self.svc(extractor=self.stub_escape)
        for mode in ("abs", "link"):
            with open(os.path.join(self.tmp, "escape-mode"), "w") as fh:
                fh.write(mode)
            st, _, data = post(s, "?kind=pdf", b"x")
            h, files = parse_frame(data)
            self.assertEqual((h["ok"], h["error"]), (False, "engine_unavailable"), mode)
            self.assertEqual(files, {})
            self.assertNotIn("derivativePath", h)
        self.assertEqual(s.leftovers(), [])

    def test_startup_sweep_and_stale_sweep(self):
        root = os.path.join(self.tmp, "sweep-req")
        for n in ("r-" + "a" * 16, "r-" + "b" * 16):
            os.makedirs(os.path.join(root, n, "out"), mode=0o700)
            open(os.path.join(root, n, "out", "derivative.md"), "w").write("left behind by a crash")
        open(os.path.join(root, "stray-file"), "w").write("x")
        s = Service(self.tmp, extractor=self.stub_env, name="sweep", extra={"DOCS_TMP_ROOT": root})
        self.services.append(s)
        self.assertEqual(os.listdir(root), [], "start-up removes every leftover (nothing can be running)")
        import server as srv
        old = os.path.join(root, "r-" + "c" * 16)
        os.mkdir(old, 0o700)
        os.utime(old, (time.time() - 3600, time.time() - 3600))
        fresh = os.path.join(root, "r-" + "d" * 16)
        os.mkdir(fresh, 0o700)
        saved = srv.REQ_ROOT
        srv.REQ_ROOT = root
        try:
            srv.sweep(srv.STALE_AFTER_S)
        finally:
            srv.REQ_ROOT = saved
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(fresh), "a recent directory (a request in flight) is left alone")

    def test_healthz_is_cheap_and_probe_is_served(self):
        s = self.svc(extractor=self.stub_env)
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=10)
        c.request("GET", "/healthz")
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())), (200, {"ok": True}))
        self.assertEqual(r.getheader("Server"), "basht-docs", "no software or version banner")
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=10)
        c.request("GET", "/setup/healthz")
        self.assertEqual(c.getresponse().status, 200, "the repo-root railway.toml healthcheck path is answered")


# ====================================================================== the client trusts no frame
class FakeDocs(http.server.BaseHTTPRequestHandler):
    frame = b""
    status = 200
    ctype = "application/x-basht-docs"
    mac_mode = "good"                  # good | bad | none | other-nonce | other-token
    seen = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        m = re.fullmatch(r"v1:([0-9]{10}):([0-9a-f]{32}):([0-9a-f]{64})", self.headers.get("X-Docs-Auth", ""))
        sha = self.headers.get("X-Docs-Body-Sha256", "")
        want = None
        if m:
            ts, nonce, mac = m.groups()
            want = hmac.new(TOKEN.encode(), "\n".join(("basht-docs-v1", "POST", self.path, ts, nonce, str(len(body)), sha)).encode(), hashlib.sha256).hexdigest()
        ok = bool(m) and hmac.compare_digest(want, m.group(3)) and sha == hashlib.sha256(body).hexdigest() and abs(time.time() - int(m.group(1))) < 120
        FakeDocs.seen.append({"path": self.path, "ok": ok, "len": len(body)})
        if not ok:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = self.frame
        if self.ctype.startswith("application/x-basht-docs") and self.status == 200:
            nonce = m.group(2)
            if self.mac_mode == "good":
                payload += resp_mac(nonce, hashlib.sha256(self.frame).hexdigest())
            elif self.mac_mode == "bad":
                payload += b"\x01" * 32
            elif self.mac_mode == "other-nonce":
                payload += resp_mac("0" * 32, hashlib.sha256(self.frame).hexdigest())
            elif self.mac_mode == "other-token":
                payload += resp_mac(nonce, hashlib.sha256(self.frame).hexdigest(), token="x" * 40)
        self.send_response(self.status)
        self.send_header("Content-Type", self.ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


def frame(header, files=b""):
    hb = json.dumps(header).encode()
    return struct.pack(">I", len(hb)) + hb + files


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="docs-client-")
        cls.src = os.path.join(cls.tmp, "in.pdf")
        with open(cls.src, "wb") as fh:
            fh.write(b"%PDF-1.4 not really")
        import hashlib
        cls.sha = hashlib.sha256(open(cls.src, "rb").read()).hexdigest()
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeDocs)
        cls.url = "http://127.0.0.1:%d" % cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, fr, status=200, ctype="application/x-basht-docs"):
        FakeDocs.frame, FakeDocs.status, FakeDocs.ctype = fr, status, ctype
        out = os.path.join(self.tmp, "o%d" % time.monotonic_ns(), "out")
        r = client_run(self.url, self.src, "pdf", out)
        return r, out

    def good_header(self, **kw):
        h = {"ok": True, "meta": {"kind": "pdf", "truncated": False, "warnings": []}, "sha256": self.sha, "derivativePath": "derivative.md",
             "csvPaths": [], "profilePath": None, "rendered": [], "files": [{"name": "derivative.md", "size": 5}],
             "sandbox": {"level": "seccomp", "seccomp": True, "landlock": None, "noNewPrivs": True, "uid": 10001, "auditHook": True,
                         "dlopenClosed": True}, "stats": {"elapsed_s": 0.1}}
        h.update(kw)
        return h

    def assertRejected(self, r, out):
        self.assertFalse(r["ok"], r)
        self.assertEqual(r["error"], "engine_unavailable")
        parent = os.path.dirname(out)
        self.assertFalse(os.path.exists(out), "nothing is committed to --out")
        self.assertEqual(os.listdir(parent) if os.path.isdir(parent) else [], [], "no staging directory is left behind")

    def test_valid_frame_is_written_where_safe_extract_would_have(self):
        r, out = self.call(frame(self.good_header(), b"hello"))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["derivativePath"], os.path.join(out, "derivative.md"))
        self.assertEqual(open(r["derivativePath"], "rb").read(), b"hello")
        self.assertEqual(r["csvPaths"], [])
        self.assertIsNone(r["profilePath"])
        self.assertEqual(r["sha256"], self.sha)
        self.assertEqual(oct(os.stat(r["derivativePath"]).st_mode & 0o777), "0o600")
        self.assertTrue(os.path.exists(os.path.join(out, ".basht-extract")))

    def test_hostile_frames_are_all_refused(self):
        evil_names = ["../escape.md", "/etc/passwd", "a/../../b", "a//b", ".", "..", "x" * 81, "a b", "a\nb", "a/b/c/d"]
        for n in evil_names:
            with self.subTest(name=n):
                r, out = self.call(frame(self.good_header(derivativePath=n, files=[{"name": n, "size": 5}]), b"hello"))
                self.assertRejected(r, out)
        cases = {
            "trailing bytes": frame(self.good_header(), b"hello-and-more"),
            "short body": frame(self.good_header(), b"hel"),
            "duplicate name": frame(self.good_header(files=[{"name": "derivative.md", "size": 2}, {"name": "derivative.md", "size": 3}]), b"hello"),
            "huge size": frame(self.good_header(files=[{"name": "derivative.md", "size": 10 ** 12}]), b"hello"),
            "negative size": frame(self.good_header(files=[{"name": "derivative.md", "size": -5}]), b"hello"),
            "bool size": frame(self.good_header(files=[{"name": "derivative.md", "size": True}]), b"h"),
            "derivative not in files": frame(self.good_header(files=[]), b""),
            "csv not in files": frame(self.good_header(csvPaths=["csv/sheet001.csv"]), b"hello"),
            "sha mismatch": frame(self.good_header(sha256="0" * 64), b"hello"),
            "header not an object": struct.pack(">I", 2) + b"[]",
            "header too large": struct.pack(">I", 2 << 20) + b"{}",
            "zero header": struct.pack(">I", 0),
            "not json": struct.pack(">I", 4) + b"nope",
            "too many files": frame(self.good_header(files=[{"name": "f%d.md" % i, "size": 0} for i in range(401)]), b""),
            "dotdot derivative": frame(self.good_header(derivativePath="../derivative.md"), b"hello"),
            "newline in name": frame(self.good_header(files=[{"name": "derivative.md\n", "size": 5}], derivativePath="derivative.md\n"), b"hello"),
            "dot component": frame(self.good_header(files=[{"name": "./derivative.md", "size": 5}], derivativePath="./derivative.md"), b"hello"),
            "rendered not in files": frame(self.good_header(rendered=["p1.png"]), b"hello"),
            "empty response": b"",
        }
        for name, fr in cases.items():
            with self.subTest(case=name):
                r, out = self.call(fr)
                self.assertRejected(r, out)

    def test_image_only_result_has_no_text_derivative(self):
        """Codex P2: `--render` results carry derivativePath null + rendered pages: accepted; a text-less result without pages is not."""
        h = self.good_header(derivativePath=None, files=[{"name": "pages/p1.png", "size": 5}], rendered=["pages/p1.png"])
        r, out = self.call(frame(h, b"hello"))
        self.assertTrue(r["ok"], r)
        self.assertIsNone(r["derivativePath"])
        self.assertTrue(os.path.isfile(os.path.join(out, "pages", "p1.png")))
        r, out = self.call(frame(self.good_header(derivativePath=None, files=[]), b""))
        self.assertRejected(r, out)

    def test_wrong_status_or_content_type_is_engine_unavailable(self):
        for status, ctype in ((500, "application/x-basht-docs"), (404, "text/html"), (200, "text/html"), (302, "application/x-basht-docs")):
            with self.subTest(status=status, ctype=ctype):
                r, out = self.call(frame(self.good_header(), b"hello"), status, ctype)
                self.assertRejected(r, out)

    def test_busy_and_refusal_codes_pass_through(self):
        r, _ = self.call(b'{"ok": false, "error": "busy"}', 503, "application/json")
        self.assertEqual((r["ok"], r["error"]), (False, "busy"))
        r, out = self.call(frame({"ok": False, "error": "encrypted", "reason": "password_protected", "meta": {"kind": "pdf"}, "sha256": self.sha}))
        self.assertEqual((r["ok"], r["error"], r["reason"]), (False, "encrypted", "password_protected"))
        self.assertFalse(os.path.exists(out))
        r, out = self.call(frame({"ok": False, "error": "<script>", "reason": 5, "meta": "x", "sha256": self.sha}))
        self.assertEqual((r["error"], r["reason"]), ("engine_unavailable", "internal_error"), "an unknown code is not passed on")

    def test_quarantine_record_is_reason_only_and_written_by_the_client(self):
        q = os.path.join(self.tmp, "quarantine")
        FakeDocs.frame = frame({"ok": False, "error": "macro_rejected", "reason": "macro_part", "meta": {"kind": "pdf"}, "sha256": self.sha})
        FakeDocs.status, FakeDocs.ctype = 200, "application/x-basht-docs"
        r = client_run(self.url, self.src, "pdf", os.path.join(self.tmp, "qo"), "--quarantine", q)
        self.assertEqual(r["error"], "macro_rejected")
        rec = json.load(open(os.path.join(q, self.sha + ".json")))
        self.assertEqual(sorted(rec), ["at", "error", "kind", "reason", "size", "v"])

    def test_never_falls_back_to_local_parsing(self):
        out = os.path.join(self.tmp, "nofallback", "out")
        for url in (None, "", "ftp://x", "http://", "http://user:pw@host:1", "http://127.0.0.1:1/path?x=1"):
            r = client_run(url, self.src, "pdf", out)
            self.assertEqual((r["ok"], r["error"]), (False, "engine_unavailable"), url)
        r = client_run("http://127.0.0.1:%d" % free_port(), self.src, "pdf", out)       # nobody listening
        self.assertEqual((r["ok"], r["error"], r["reason"]), (False, "engine_unavailable", "docs_unreachable"))
        self.assertFalse(os.path.exists(out))
        self.assertNotRegex(open(CLIENT).read(), r"(?m)^\s*(import|from)\s+safe_extract|worker\.py")   # no local parser reachable

    def test_input_checks_match_the_extractor(self):
        ln = os.path.join(self.tmp, "link.pdf")
        if not os.path.lexists(ln):
            os.symlink(self.src, ln)
        out = os.path.join(self.tmp, "chk", "out")
        r = client_run(self.url, ln, "pdf", out)
        self.assertEqual((r["error"], r["reason"]), ("unsupported_type", "unknown_format"), "a symlink is not followed")
        empty = os.path.join(self.tmp, "empty.pdf")
        open(empty, "wb").close()
        self.assertEqual(client_run(self.url, empty, "pdf", out)["error"], "empty")
        big = os.path.join(self.tmp, "big.pdf")
        with open(big, "wb") as fh:
            fh.truncate(15_000_001)
        self.assertEqual(client_run(self.url, big, "pdf", out)["error"], "too_large")
        self.assertEqual(client_run(self.url, self.src, "exe", out)["error"], "unsupported_type")
        self.assertEqual(client_run(self.url, os.path.join(self.tmp, "missing.pdf"), "pdf", out)["error"], "unsupported_type")


# ====================================================================== the real extractor behind the service
@unittest.skipIf(OFFICE_SKIP, OFFICE_SKIP or "")
class RealExtractor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import openpyxl, docx, pptx, xlsxwriter, pypdf, pypdfium2, PIL  # noqa: E401,F401
        except ImportError:
            raise unittest.SkipTest("office libraries not importable: run with the office venv python")
        import corpus
        cls.tmp = tempfile.mkdtemp(prefix="docs-real-")
        os.chmod(cls.tmp, 0o755)
        cls.cases, cls.truth = corpus.build(os.path.join(cls.tmp, "corpus"))
        cls.svc = Service(cls.tmp, name="real")

    @classmethod
    def tearDownClass(cls):
        cls.svc.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def remote(self, c, *extra):
        out = os.path.join(self.tmp, "o-%s-%d" % (re.sub(r"\W", "_", c.name), time.monotonic_ns()), "out")
        return client_run(self.svc.url, c.path, c.kind, out, *extra), out

    def local(self, c):
        out = tempfile.mkdtemp(prefix="l-", dir=self.tmp)
        p = subprocess.run([PY, "-I", "-S", EXTRACTOR, c.path, "--kind", c.kind, "--out", os.path.join(out, "out"), "--python", PY],
                           capture_output=True, timeout=180, env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OFFICE_REQUIRE_SANDBOX": "seccomp"})
        return json.loads(p.stdout), os.path.join(out, "out")

    def test_whole_hostile_corpus_behaves_exactly_as_the_local_extractor(self):
        self.assertGreaterEqual(len(self.cases), 50)
        for c in self.cases:
            with self.subTest(case=c.name):
                r, out = self.remote(c)
                l, lout = self.local(c)
                self.assertEqual((r["ok"], r.get("error")), (l["ok"], l.get("error")), r.get("reason"))
                if c.expect not in ("ok", "fail"):
                    self.assertEqual(r.get("error"), c.expect, r.get("reason"))
                if not r["ok"]:
                    self.assertEqual(r.get("reason"), l.get("reason"))
                    self.assertNotIn("derivativePath", r)
                    self.assertFalse(os.path.exists(out), "a refused document leaves no output")
                    self.assertRegex(r.get("reason", ""), r"^[a-z_]+$")
                    continue
                md = open(r["derivativePath"], encoding="utf-8").read()
                for n in c.needles:
                    self.assertIn(n, md)
                for w in c.warnings:
                    self.assertIn(w, r["meta"]["warnings"])
                strip = lambda t: re.sub(r"\b[0-9a-f]{12}\b", "N", t)    # noqa: E731   the per-call nonce is the only difference
                self.assertEqual(strip(md), strip(open(l["derivativePath"], encoding="utf-8").read()), "byte-equal derivative (nonce aside)")
                self.assertEqual(r["meta"], l["meta"])
                self.assertEqual([os.path.relpath(p, out) for p in r["csvPaths"]], [os.path.relpath(p, lout) for p in l["csvPaths"]])
                if c.kind in ("txt", "md", "csv", "json"):
                    self.assertIsNone(r["sandbox"], "text kinds start no worker")
                else:
                    self.assertEqual(r["sandbox"]["level"], "kernel" if r["sandbox"].get("landlock") else "seccomp")
                    self.assertTrue(r["sandbox"]["noNewPrivs"] and r["sandbox"]["seccomp"])
                for root, dirs, files in os.walk(out):
                    for f in files:
                        self.assertEqual(os.stat(os.path.join(root, f)).st_mode & 0o077, 0, "output files are private")
        self.assertEqual(self.svc.leftovers(), [], "every request directory is gone")
        log = self.svc.logtext()
        for c in self.cases:
            self.assertNotIn(os.path.basename(c.path), log, "no file name in the log")
        for v in CANARY.values():
            self.assertNotIn(v, log)

    def test_the_worker_is_isolated_network_subprocess_write_outside(self):
        """The extractor's own self-test, run in the service's environment as the service's user: real worker, real probes."""
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OFFICE_REQUIRE_SANDBOX": "seccomp", "TMPDIR": self.tmp}
        p = subprocess.run([PY, "-I", "-S", EXTRACTOR, "--selftest", "--python", PY], capture_output=True, timeout=300, env=env)
        rep = json.loads(p.stdout)
        sb = rep["sandbox"]
        for probe in ("socket", "subprocess", "os_system", "dlopen", "dlopen_null", "fork"):
            self.assertEqual(sb.get(probe), "blocked", probe)
        self.assertEqual(sb.get("write_inside"), "allowed")
        if rep["level"]["seccomp"]:
            for probe in ("native_socket", "native_exec", "native_fork"):
                self.assertEqual(sb.get(probe), "blocked", probe)
        if rep["level"]["landlock"]:
            self.assertEqual(sb.get("native_write_outside"), "blocked")
            self.assertEqual(sb.get("write_outside"), "blocked")
        self.assertTrue(rep["ok"], json.dumps(rep)[:2000])
        self.assertGreaterEqual(len(rep["extract"]), 4)

    def test_probe_reports_the_real_level_and_an_unprivileged_worker(self):
        status, _, raw = get(self.svc, "/probe", timeout=60)
        d = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertTrue(d["python"] and d["imports"])
        self.assertIn(d["sandbox"]["level"], ("seccomp", "kernel"))
        self.assertTrue(d["sandbox"]["noNewPrivs"] and d["sandbox"]["seccomp"])
        self.assertNotEqual(d["sandbox"]["uid"], 0)
        self.assertEqual(self.svc.leftovers(), [])

    def test_a_host_that_cannot_prove_the_level_parses_nothing(self):
        weak = Service(self.tmp, name="weak", extra={"DOCS_ALLOW_TEST_ENV": "1", "BASHT_OFFICE_NO_KERNEL_SANDBOX": "1"})
        try:
            pdf = next(c for c in self.cases if c.expect == "ok" and c.kind == "pdf")
            out = os.path.join(self.tmp, "weak-out", "out")
            r = client_run(weak.url, pdf.path, "pdf", out)
            self.assertEqual((r["ok"], r["error"], r["reason"]), (False, "engine_unavailable", "sandbox_required"))
            self.assertFalse(os.path.exists(out))
            self.assertEqual(weak.leftovers(), [])
        finally:
            weak.stop()

    def test_text_kinds_and_cursors_and_sheet_options_pass_through(self):
        txt = os.path.join(self.tmp, "t.txt")
        open(txt, "w", encoding="utf-8").write("مرحبا " * 40_000)
        out = os.path.join(self.tmp, "t-out", "out")
        r = client_run(self.svc.url, txt, "txt", out)
        self.assertTrue(r["ok"] and r["meta"]["truncated"] and r["meta"].get("nextCursor"), r)
        r2 = client_run(self.svc.url, txt, "txt", os.path.join(self.tmp, "t-out2", "out"), "--cursor", r["meta"]["nextCursor"])
        self.assertTrue(r2["ok"])
        bad = client_run(self.svc.url, txt, "txt", os.path.join(self.tmp, "t-out3", "out"), "--cursor", "zz")
        self.assertEqual(bad["error"], "bad_cursor")

    def test_agent_paths_use_the_service_too(self):
        """`basht-extract <id>` (re-read) and the office skill's reader switch to the service with BASHT_DOCS_URL and parse nothing locally."""
        case = next(c for c in self.cases if c.kind == "docx" and c.expect == "ok")
        state = os.path.join(self.tmp, "state")
        files = os.path.join(state, "app-files")
        os.makedirs(files, mode=0o700, exist_ok=True)
        doc_id = "%032x" % 7
        shutil.copy(case.path, os.path.join(files, doc_id + ".docx"))
        with open(os.path.join(files, doc_id + ".meta.json"), "w") as fh:
            json.dump({"id": doc_id, "kind": "docx", "state": "sent"}, fh)
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OPENCLAW_STATE_DIR": state, "BASHT_DOCS_URL": self.svc.url, "BASHT_DOCS_TOKEN": TOKEN, "OFFICE_PYTHON": PY, "TMPDIR": self.tmp}
        p = subprocess.run([PY, "-I", "-S", os.path.join(ROOT, "tools", "office", "basht_extract.py"), doc_id], capture_output=True, timeout=120, env=env)
        lines = p.stdout.decode("utf-8").rstrip("\n").split("\n")
        r = json.loads(lines[-1])
        self.assertTrue(r["ok"], lines[-1])
        self.assertTrue(any(n in "\n".join(lines[:-1]) for n in case.needles))
        env.update(OPENCLAW_WORKSPACE_DIR=os.path.join(self.tmp, "ws"), BASHT_OFFICE_EXTRACTOR=CLIENT)    # in the image the default is /app/tools/docs-client/remote_extract.py
        p = subprocess.run([PY, "-I", os.path.join(ROOT, "skills", "basht-office-documents", "scripts", "office_read.py"), case.path], capture_output=True,
                           timeout=120, env=env)
        r = json.loads(p.stdout)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["kind"], "docx")
        # without the URL and without a local parser the re-read fails closed (the production engine image has no parser)
        env2 = {k: v for k, v in env.items() if k != "BASHT_DOCS_URL"}
        shutil.copytree(os.path.join(ROOT, "tools", "office"), os.path.join(self.tmp, "noparser"), ignore=shutil.ignore_patterns("tests", "safe_extract.py", "worker.py", "__pycache__"))
        p = subprocess.run([PY, "-I", "-S", os.path.join(self.tmp, "noparser", "basht_extract.py"), doc_id], capture_output=True, timeout=60, env=env2)
        r = json.loads(p.stdout.decode().strip().split("\n")[-1])
        self.assertEqual((r["ok"], r["error"]), (False, "engine_unavailable"))

    def test_render_only_result_through_the_service(self):
        """Codex P2: a real PDF read with --render returns page images and no text derivative, and the client accepts it."""
        c = next((c for c in self.cases if c.kind == "pdf" and c.expect == "ok"), None)
        self.assertIsNotNone(c)
        r, out = self.remote(c, "--render", "1")
        l, _ = self.local_render(c)
        self.assertEqual(r["ok"], l["ok"], json.dumps(r)[:1500])
        if r["ok"]:
            self.assertEqual(len(r.get("rendered") or []), len(l.get("rendered") or []))
            for p in r["rendered"]:
                self.assertTrue(os.path.isfile(p))

    def local_render(self, c):
        out = tempfile.mkdtemp(prefix="lr-", dir=self.tmp)
        p = subprocess.run([PY, "-I", "-S", EXTRACTOR, c.path, "--kind", c.kind, "--out", os.path.join(out, "out"), "--python", PY, "--render", "1"],
                           capture_output=True, timeout=180, env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OFFICE_REQUIRE_SANDBOX": "seccomp"})
        return json.loads(p.stdout), os.path.join(out, "out")

    def test_many_sheets_and_dash_sheet_names_through_the_service(self):
        """review #5/#6: a 199-sheet workbook (201 output files) and a sheet named `-Summary` read exactly as the unchanged extractor reads them."""
        import openpyxl
        wb = openpyxl.Workbook()
        wb.active.title = "-Summary"
        wb.active["A1"] = "total"
        for i in range(198):
            ws = wb.create_sheet("S%03d" % i)
            ws["A1"] = i
        path = os.path.join(self.tmp, "many.xlsx")
        wb.save(path)
        out = os.path.join(self.tmp, "many-out", "out")
        r = client_run(self.svc.url, path, "xlsx", out)
        self.assertTrue(r["ok"], json.dumps(r)[:1500])
        self.assertGreaterEqual(len(r["csvPaths"]), 199)
        out2 = os.path.join(self.tmp, "dash-out", "out")
        r2 = client_run(self.svc.url, path, "xlsx", out2, "--sheet=-Summary")
        self.assertTrue(r2["ok"], json.dumps(r2)[:1500])

    def test_busy_while_a_real_extraction_runs(self):
        long = next((c for c in self.cases if c.kind == "pdf" and c.expect == "ok"), None)
        self.assertIsNotNone(long)
        res = {}
        th = threading.Thread(target=lambda: res.update(first=client_run(self.svc.url, long.path, "pdf", os.path.join(self.tmp, "b1", "out"))))
        th.start()
        time.sleep(0.15)
        second = client_run(self.svc.url, long.path, "pdf", os.path.join(self.tmp, "b2", "out"))
        th.join(120)
        self.assertTrue(res["first"]["ok"])
        if second.get("error") is not None:
            self.assertEqual(second["error"], "busy")


if __name__ == "__main__":
    unittest.main()
