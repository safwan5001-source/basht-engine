"""basht-docs hardening: authentication between the engine and the service, the separation of the parser's identity from the front's, and
validate_output.py through the same isolated service.

  * AuthTests        every endpoint but /healthz needs a valid HMAC signature; tampering, replay, stale clocks, wrong tokens are refused before a slot or a
                     body is touched; the answer is signed back; the token is in no environment, command line, file or log; a weak/missing token = no start;
  * SeparationTests  (root only: the container layout) the job runs as the PARSE uid with no capabilities, no sockets of any kind, no ptrace, no way to
                     signal or read the front/launcher, no view of the request root; scratch space is purged; links/FIFOs a job leaves are never followed
                     or served; the supervisor chain fails closed;
  * ValidateTests    validate_output.py runs INSIDE the service (same script, `--in-service`) on a copy of the file, and the engine side fails closed.

Run as root (a container / `sudo -n`) for the split layout; as a normal user the single-process lab mode is tested and the SeparationTests skip.
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import test_docs_service as T
from test_docs_service import (CANARY, CLIENT, ROOT, SERVICE, SPLIT, SPLIT_SKIP, TOKEN, FRONT_UID, PARSE_UID, Service, client_run, get, parse_frame,
                               post, raw_head, resp_mac, sign_headers, write_stub)

VALIDATE_SCRIPT = os.path.join(ROOT, "skills", "basht-office-documents", "scripts", "validate_output.py")
CORRUPT = '{"ok": false, "error": "corrupt", "reason": "corrupt_pdf", "meta": {"kind": "pdf", "truncated": false, "warnings": []}, "sha256": null'


def front_pid(svc):
    """The front's pid: the child of the launcher whose command line carries --front."""
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            cl = open("/proc/%s/cmdline" % d, "rb").read()
            st = open("/proc/%s/stat" % d).read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if b"--front" in cl and int(st[1]) == svc.p.pid:
            return int(d)
    return None


def start(env, timeout=30):
    """Run the service until it exits (a refusal) or `timeout`; -> (returncode or None, stderr text)."""
    e = {"PATH": "/usr/bin:/bin", "PORT": str(T.free_port()), "DOCS_BIND": "127.0.0.1", "DOCS_EXTRACTOR": T.EXTRACTOR, "OFFICE_PYTHON": sys.executable}
    e.update(env)
    e = {k: v for k, v in e.items() if v is not None}
    p = subprocess.Popen([sys.executable, SERVICE], env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return None, out.decode("utf-8", "replace")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="docs-hard-")
        os.chmod(cls.tmp, 0o1777)
        cls.services = []
        cls.stubs()

    @classmethod
    def stubs(cls):
        pass

    @classmethod
    def tearDownClass(cls):
        for s in cls.services:
            s.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def svc(self, **kw):
        s = Service(self.tmp, name="h%d" % len(self.services), **kw)
        self.services.append(s)
        return s


class AuthTests(Base):
    @classmethod
    def stubs(cls):
        cls.stub_ok = write_stub(os.path.join(cls.tmp, "stub_ok.py"), "print(%r + '}')\n" % CORRUPT)
        cls.stub_slow = write_stub(os.path.join(cls.tmp, "stub_slow.py"), "time.sleep(2.5)\nprint(%r + '}')\n" % CORRUPT)

    def test_every_endpoint_but_healthz_needs_a_valid_signature(self):
        s = self.svc(extractor=self.stub_ok)
        self.assertEqual(get(s, "/healthz", sign=False)[0], 200)
        self.assertEqual(get(s, "/setup/healthz", sign=False)[0], 200)
        for path in ("/probe", "/extract?kind=pdf", "/nothing"):
            st, _, body = get(s, path, sign=False)
            self.assertEqual((st, json.loads(body)), (401, {"ok": False, "error": "unauthorized"}), path)
        for path, q in (("/extract", "?kind=pdf"), ("/validate", "?kind=md&spec_len=0")):
            st, _, body = post(s, q, b"x", path=path, sign=False)
            self.assertEqual((st, json.loads(body)), (401, {"ok": False, "error": "unauthorized"}), path)
        self.assertEqual(s.leftovers(), [], "an unauthenticated request never gets a request directory")
        self.assertEqual(get(s, "/probe")[0], 200)
        self.assertNotIn(TOKEN, s.logtext())
        self.assertIn("auth_failed", s.logtext())

    def test_tampering_is_refused(self):
        s = self.svc(extractor=self.stub_ok)
        body = b"hello"
        sha = hashlib.sha256(body).hexdigest()
        ok = sign_headers("POST", "/extract?kind=pdf", len(body), sha)

        def send(target, headers, data=body, method="POST"):
            c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=20)
            c.request(method, target, body=data if method == "POST" else None, headers=headers)
            r = c.getresponse()
            r.read()
            return r.status
        self.assertEqual(send("/extract?kind=pdf", ok), 200)
        # a captured signature is for ONE target, ONE method, ONE length, ONE body: change any and it fails
        fresh = lambda **kw: sign_headers(kw.pop("method", "POST"), kw.pop("target", "/extract?kind=pdf"), kw.pop("length", len(body)), kw.pop("sha", sha), **kw)  # noqa: E731
        self.assertEqual(send("/extract?kind=docx", fresh()), 401, "other query")
        self.assertEqual(send("/extract?kind=pdf", fresh(length=len(body) + 1)), 401, "other length")
        self.assertEqual(send("/extract?kind=pdf", {**ok, "X-Docs-Body-Sha256": hashlib.sha256(b"other").hexdigest()}), 401, "body hash header changed after signing")
        self.assertEqual(send("/probe", fresh(method="GET", target="/extract?kind=pdf"), method="GET"), 401, "other target")
        self.assertEqual(send("/extract?kind=pdf", fresh(method="GET", target="/extract?kind=pdf")), 401, "GET signature used for POST")
        self.assertEqual(send("/extract?kind=pdf", fresh(token="y" * 43)), 401, "another token")
        # the signed body hash must match the body actually sent
        self.assertEqual(send("/extract?kind=pdf", fresh(), data=b"HELLO"), 400, "valid signature, different bytes: refused after reading")
        broken = dict(ok)
        broken["X-Docs-Auth"] = ok["X-Docs-Auth"].upper()
        for hv in ("", "v1", "v2:" + ok["X-Docs-Auth"][3:], ok["X-Docs-Auth"][:-1], ok["X-Docs-Auth"] + "0", broken["X-Docs-Auth"], "v1:0:0:0",
                   "Bearer " + TOKEN):
            self.assertEqual(send("/extract?kind=pdf", {**fresh(), "X-Docs-Auth": hv}), 401, hv[:30])
        self.assertEqual(s.leftovers(), [])
        self.assertNotIn(TOKEN, s.logtext())

    def test_replay_and_clock_skew(self):
        s = self.svc(extractor=self.stub_ok)
        h = sign_headers("GET", "/probe", 0, "")

        def probe(headers):
            c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=30)
            c.request("GET", "/probe", headers=headers)
            r = c.getresponse()
            r.read()
            return r.status
        self.assertEqual(probe(h), 200)
        self.assertEqual(probe(h), 401, "the same request twice (a captured signature) is refused")
        now = int(time.time())
        self.assertEqual(probe(sign_headers("GET", "/probe", 0, "", ts=now - 300)), 401, "stale")
        self.assertEqual(probe(sign_headers("GET", "/probe", 0, "", ts=now + 300)), 401, "from the future")
        self.assertEqual(probe(sign_headers("GET", "/probe", 0, "", ts=now - 60)), 200, "small skew is tolerated")

    def test_response_is_signed_for_this_request(self):
        s = self.svc(extractor=self.stub_ok)
        st, _, data = post(s, "?kind=pdf", b"hello")
        nonce = post.last_nonce
        h, _ = parse_frame(data)
        self.assertEqual((st, h["error"]), (200, "corrupt"))
        self.assertEqual(data[-32:], resp_mac(nonce, hashlib.sha256(data[:-32]).hexdigest()), "the trailer proves the service holds the token")
        self.assertNotEqual(data[-32:], resp_mac(nonce, hashlib.sha256(data[:-32]).hexdigest(), token="z" * 43))
        self.assertNotEqual(data[-32:], resp_mac("0" * 32, hashlib.sha256(data[:-32]).hexdigest()), "bound to the request's nonce: a recorded answer cannot be replayed")
        hdr = sign_headers("GET", "/probe", 0, "")
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=30)
        c.request("GET", "/probe", headers=hdr)
        r = c.getresponse()
        raw = r.read()
        self.assertEqual(r.getheader("X-Docs-Mac"), resp_mac(hdr["X-Docs-Auth"].split(":")[2], hashlib.sha256(raw).hexdigest()).hex())

    def test_unauthenticated_traffic_cannot_take_the_slot_or_be_mistaken_for_busy(self):
        s = self.svc(extractor=self.stub_slow)
        first = {}
        th = threading.Thread(target=lambda: first.update(r=post(s, "?kind=pdf", b"x")))
        th.start()
        time.sleep(0.6)
        t = time.monotonic()
        for _ in range(30):
            self.assertEqual(post(s, "?kind=pdf", b"y" * 100_000, sign=False)[0], 401)
            self.assertEqual(get(s, "/probe", sign=False)[0], 401)
        self.assertLess(time.monotonic() - t, 6, "bad requests are answered at once, they do not queue behind the job")
        th.join(30)
        self.assertEqual(first["r"][0], 200, "the real request was not disturbed")
        self.assertEqual(post(s, "?kind=pdf", b"x")[0], 200)
        self.assertEqual(s.leftovers(), [])

    @unittest.skipIf(SPLIT_SKIP, SPLIT_SKIP or "")
    def test_token_is_in_no_environment_command_line_file_or_log(self):
        s = self.svc(extractor=self.stub_ok)
        post(s, "?kind=pdf", b"x")
        fp = front_pid(s)
        self.assertIsNotNone(fp)
        for pid in (fp, s.p.pid):
            cmd = open("/proc/%d/cmdline" % pid, "rb").read()
            self.assertNotIn(TOKEN.encode(), cmd)
        self.assertNotIn(TOKEN.encode(), open("/proc/%d/environ" % fp, "rb").read(), "the front never had it in an environment: it came over the socket")
        for d in os.listdir("/proc"):                                           # no process anywhere shows it in a command line
            if d.isdigit():
                try:
                    self.assertNotIn(TOKEN.encode(), open("/proc/%s/cmdline" % d, "rb").read())
                except OSError:
                    pass
        self.assertNotIn(TOKEN, s.logtext())
        for root, _dirs, files in os.walk(self.tmp):
            for f in files:
                if f.endswith(".log") or root.endswith("-req"):
                    try:
                        self.assertNotIn(TOKEN.encode(), open(os.path.join(root, f), "rb").read())
                    except OSError:
                        pass
        st = open("/proc/%d/status" % fp).read()
        self.assertRegex(st, r"Uid:\s+%d\s+%d" % (FRONT_UID, FRONT_UID))
        self.assertEqual(open("/proc/%d/environ" % fp, "rb").read().count(b"\0") <= 6, True, "a minimal environment")

    def test_start_requires_a_strong_token(self):
        base = {"DOCS_TMP_ROOT": os.path.join(self.tmp, "start-req"), **({} if SPLIT else {"DOCS_ALLOW_UNPRIVILEGED": "1"})}
        for tok in (None, "", "short", "x" * 31, "has space " + "x" * 40, "x" * 300):
            code, out = start({**base, "DOCS_TOKEN": tok}, timeout=20)
            self.assertEqual(code, 2, "token %r must not start: %s" % (tok and tok[:12], out[-300:]))
            self.assertNotIn(str(tok) if tok and len(tok) > 12 else "<none>", out)
        if SPLIT:
            code, out = start({**base, "DOCS_ALLOW_NO_AUTH": "1"}, timeout=20)
            self.assertEqual(code, 2, "the no-auth switch is for the unprivileged lab mode only, never the container layout: " + out[-300:])
        else:
            s = self.svc(extractor=self.stub_ok, extra={"DOCS_TOKEN": None, "DOCS_ALLOW_NO_AUTH": "1"})
            self.assertEqual(post(s, "?kind=pdf", b"x", sign=False)[0], 200)


class Client(Base):
    """The engine-side client signs every request, verifies every answer, and sends nothing without a token."""
    @classmethod
    def stubs(cls):
        cls.src = os.path.join(cls.tmp, "in.pdf")
        with open(cls.src, "wb") as fh:
            fh.write(b"%PDF-1.4 not really")
        cls.httpd = _fake_server()
        cls.url = "http://127.0.0.1:%d" % cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        super().tearDownClass()

    def run_client(self, **kw):
        out = os.path.join(self.tmp, "o%d" % time.monotonic_ns(), "out")
        return client_run(self.url, self.src, "pdf", out, **kw), out

    def good(self):
        sha = hashlib.sha256(open(self.src, "rb").read()).hexdigest()
        return T.frame({"ok": True, "meta": {"kind": "pdf", "truncated": False, "warnings": []}, "sha256": sha, "derivativePath": "derivative.md",
                        "csvPaths": [], "profilePath": None, "rendered": [], "files": [{"name": "derivative.md", "size": 5}]}, b"hello")

    def test_no_token_nothing_is_sent(self):
        T.FakeDocs.frame, T.FakeDocs.status, T.FakeDocs.ctype, T.FakeDocs.mac_mode = self.good(), 200, "application/x-basht-docs", "good"
        before = len(T.FakeDocs.seen)
        for tok in (None, "", "short", "has space " + "x" * 40):
            out = os.path.join(self.tmp, "nt%d" % time.monotonic_ns(), "out")
            r = client_run(self.url, self.src, "pdf", out, env={"BASHT_DOCS_TOKEN": tok})
            self.assertEqual((r["ok"], r["error"], r["reason"]), (False, "engine_unavailable", "docs_auth_not_configured"), tok)
            self.assertFalse(os.path.exists(out))
        self.assertEqual(len(T.FakeDocs.seen), before, "not one request left the client")
        p = subprocess.run([sys.executable, "-I", CLIENT, "--probe"], capture_output=True, env={"BASHT_DOCS_URL": self.url, "PATH": "/usr/bin:/bin"}, timeout=30)
        info = json.loads(p.stdout)
        self.assertEqual((info["auth"], info.get("reason")), (False, "docs_auth_not_configured"))
        self.assertEqual(len(T.FakeDocs.seen), before)

    def test_a_good_answer_with_a_good_signature_is_accepted(self):
        T.FakeDocs.frame, T.FakeDocs.status, T.FakeDocs.ctype, T.FakeDocs.mac_mode = self.good(), 200, "application/x-basht-docs", "good"
        r, out = self.run_client()
        self.assertTrue(r["ok"], r)
        self.assertTrue(T.FakeDocs.seen[-1]["ok"], "the service-side check accepted the client's signature")

    def test_unsigned_or_wrongly_signed_answers_are_refused_and_commit_nothing(self):
        for mode in ("bad", "none", "other-nonce", "other-token"):
            T.FakeDocs.frame, T.FakeDocs.status, T.FakeDocs.ctype, T.FakeDocs.mac_mode = self.good(), 200, "application/x-basht-docs", mode
            r, out = self.run_client()
            self.assertEqual((r["ok"], r["error"]), (False, "engine_unavailable"), mode)
            self.assertFalse(os.path.exists(out), mode + ": a forged answer is never written")
            self.assertEqual(os.listdir(os.path.dirname(out)) if os.path.isdir(os.path.dirname(out)) else [], [], "no staging directory left")
        T.FakeDocs.mac_mode = "good"

    def test_wrong_token_is_reported_as_auth_failure(self):
        T.FakeDocs.frame, T.FakeDocs.status, T.FakeDocs.ctype, T.FakeDocs.mac_mode = self.good(), 200, "application/x-basht-docs", "good"
        r, _ = self.run_client(env={"BASHT_DOCS_TOKEN": "w" * 43})
        self.assertEqual((r["error"], r["reason"]), ("engine_unavailable", "docs_auth_failed"))

    def test_probe_is_signed_and_its_answer_verified(self):
        env = {"BASHT_DOCS_URL": self.url, "BASHT_DOCS_TOKEN": TOKEN, "PATH": "/usr/bin:/bin"}
        for mode, auth in (("good", True), ("bad", False), ("none", False), ("other-token", False)):
            T.FakeDocs.mac_mode = mode
            p = subprocess.run([sys.executable, "-I", CLIENT, "--probe"], capture_output=True, env=env, timeout=30)
            info = json.loads(p.stdout)
            self.assertEqual(info["auth"], auth, mode)
            if not auth:
                self.assertFalse(info["python"] or info["imports"], "nothing from an unauthenticated answer is believed")
                self.assertNotIn("sandbox", info)
        T.FakeDocs.mac_mode = "good"

    def test_against_the_real_service_end_to_end(self):
        stub = write_stub(os.path.join(self.tmp, "stub_ok.py"), "print(%r + '}')\n" % CORRUPT)
        s = self.svc(extractor=stub)
        r = client_run(s.url, self.src, "pdf", os.path.join(self.tmp, "e2e", "out"))
        self.assertEqual((r["ok"], r["error"]), (False, "corrupt"), "an extractor refusal arrives intact (200 + ok:false)")
        r = client_run(s.url, self.src, "pdf", os.path.join(self.tmp, "e2e2", "out"), env={"BASHT_DOCS_TOKEN": "w" * 43})
        self.assertEqual((r["error"], r["reason"]), ("engine_unavailable", "docs_auth_failed"))
        p = subprocess.run([sys.executable, "-I", CLIENT, "--probe"], capture_output=True, env={"BASHT_DOCS_URL": s.url, "BASHT_DOCS_TOKEN": TOKEN, "PATH": "/usr/bin:/bin"}, timeout=60)
        info = json.loads(p.stdout)
        self.assertTrue(info["auth"])
        self.assertTrue(info["separation"]["verified"])
        self.assertEqual(info["separation"]["mode"], "split" if SPLIT else "single")


def _fake_server():
    import http.server
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeWithProbe)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class FakeWithProbe(T.FakeDocs):
    def do_GET(self):
        m = re.fullmatch(r"v1:([0-9]{10}):([0-9a-f]{32}):([0-9a-f]{64})", self.headers.get("X-Docs-Auth", ""))
        body = json.dumps({"ok": True, "python": True, "imports": True, "ocr": False, "langs": [], "sandbox": {"level": "seccomp"}}).encode()
        ok = False
        if m:
            import hmac as _h
            want = _h.new(TOKEN.encode(), "\n".join(("basht-docs-v1", "GET", self.path, m.group(1), m.group(2), "0", "")).encode(), hashlib.sha256).hexdigest()
            ok = _h.compare_digest(want, m.group(3))
        if not ok:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        nonce = m.group(2)
        mac = {"good": resp_mac(nonce, hashlib.sha256(body).hexdigest()), "bad": b"\x01" * 32, "none": b"",
               "other-nonce": resp_mac("0" * 32, hashlib.sha256(body).hexdigest()),
               "other-token": resp_mac(nonce, hashlib.sha256(body).hexdigest(), token="x" * 40)}[self.mac_mode]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if mac:
            self.send_header("X-Docs-Mac", mac.hex())
        self.end_headers()
        self.wfile.write(body)



# ====================================================================== the parser's identity is not the front's
class SeparationTests(Base):
    @classmethod
    def stubs(cls):
        cls.stub_report = write_stub(os.path.join(cls.tmp, "stub_report.py"), r'''
import socket, ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
def tryit(fn):
    try:
        fn(); return "OPEN"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
R = {"uid": [os.getuid(), os.geteuid(), os.getgid(), os.getegid()], "groups": os.getgroups()}
st = {}
for line in open("/proc/self/status"):
    k, _, v = line.partition(":"); st[k] = v.strip()
R["status"] = {k: st.get(k) for k in ("NoNewPrivs", "Seccomp", "CapEff", "CapPrm", "CapBnd")}
R["sock"] = {"inet": tryit(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM)), "inet6": tryit(lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)),
             "unix": tryit(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)), "pair": tryit(lambda: socket.socketpair()),
             "netlink": tryit(lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)), "packet": tryit(lambda: socket.socket(17, socket.SOCK_RAW))}
def sysc(*a):
    r = libc.syscall(*a)
    return "OK" if r != -1 else errno.errorcode.get(ctypes.get_errno(), "?")
R["sys"] = {"io_uring_setup": sysc(425, 1, 0), "bpf": sysc(321, 0, 0, 0), "unshare": "OK" if libc.unshare(0x40000000) == 0 else errno.errorcode.get(ctypes.get_errno(), "?"),
            "ptrace_traceme": "OK" if libc.ptrace(0, 0, 0, 0) != -1 else errno.errorcode.get(ctypes.get_errno(), "?"), "setuid0": tryit(lambda: os.setuid(0)),
            "setns": sysc(308, 0, 0)}
front = None
for d in os.listdir("/proc"):
    if d.isdigit():
        try:
            if b"--front" in open("/proc/%s/cmdline" % d, "rb").read(): front = int(d)
        except OSError: pass
def peer(pid):
    r = {"kill": tryit(lambda: os.kill(pid, 0))}
    for n in ("environ", "mem", "maps", "fd", "root", "cwd"):
        r[n] = tryit(lambda n=n: os.listdir("/proc/%d/%s" % (pid, n))) if n in ("fd",) else tryit(lambda n=n: os.close(os.open("/proc/%d/%s" % (pid, n), os.O_RDONLY)))
    return r
R["front"] = peer(front) if front else None
ppid = None
if front:
    for line in open("/proc/%d/status" % front):
        if line.startswith("PPid:"): ppid = int(line.split()[1])
R["launcher"] = peer(ppid) if ppid else None
R["list_root"] = tryit(lambda: os.listdir(os.path.dirname(os.getcwd())))
R["open_other_req"] = tryit(lambda: os.listdir(os.path.join(os.path.dirname(os.getcwd()), "r-" + "0" * 16)))
seen = []
for d in os.listdir("/proc"):
    if d.isdigit():
        for n in ("environ", "cmdline"):
            try: seen.append([int(d), n, open("/proc/%s/%s" % (d, n), "rb").read().decode("latin1")])
            except OSError: pass
R["readable"] = seen
made = []
for base in ("/tmp", "/var/tmp", "/dev/shm"):
    p = os.path.join(base, "pwn-%d" % os.getpid())
    try:
        open(p, "w").write("x"); made.append(p)
    except OSError: pass
R["scratch"] = made
R["netdev"] = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().split("\n")[2:] if ":" in l]
R["cwd"] = os.getcwd()
print(json.dumps({"ok": False, "error": "corrupt", "reason": "corrupt_pdf", "meta": {"kind": "pdf", "truncated": False, "warnings": []}, "sha256": None, "_report": R}))
''')
        cls.pwn = os.path.join(cls.tmp, "victim.txt")
        with open(cls.pwn, "w") as fh:
            fh.write("do not touch")
        os.chmod(cls.pwn, 0o644)
        cls.stub_tree = write_stub(os.path.join(cls.tmp, "stub_tree.py"), r'''
out = sys.argv[sys.argv.index("--out") + 1]
os.makedirs(out, exist_ok=True)
victim = %r
good = os.path.join(out, "derivative.md"); open(good, "w").write("fine")
os.link(sys.argv[1], os.path.join(out, "hardlink.md"))                 # a second name for the INPUT file
os.mkfifo(os.path.join(out, "fifo.md"))
os.symlink(victim, os.path.join(out, "link.md"))
os.symlink(victim, os.path.join(os.getcwd(), "lock"))                   # a link at the top of the request dir: the hand-back must not chown/chmod through it
os.symlink(victim, os.path.join(os.getcwd(), "q"))
os.makedirs(os.path.join(out, "d", "inner")); open(os.path.join(out, "d", "inner", "f"), "w").write("x"); os.chmod(os.path.join(out, "d", "inner"), 0); os.chmod(os.path.join(out, "d"), 0o500)
mode = open(%r).read().strip()
names = {"normal": [], "hardlink": ["hardlink.md"], "fifo": ["fifo.md"], "symlink": ["link.md"]}[mode]
print(json.dumps({"ok": True, "meta": {"kind": "pdf"}, "derivativePath": good, "csvPaths": [os.path.join(out, n) for n in names], "profilePath": None, "rendered": [], "sha256": None}))
''' % (cls.pwn, os.path.join(cls.tmp, "tree-mode")))
        cls.stub_ok = write_stub(os.path.join(cls.tmp, "stub_ok.py"), "print(%r + '}')\n" % CORRUPT)
        cls.stub_daemon = write_stub(os.path.join(cls.tmp, "stub_daemon.py"), (
            "import subprocess\n"
            "g = subprocess.Popen(['/bin/sleep', '300'], start_new_session=True, stdout=subprocess.DEVNULL)\n"
            "open(%r, 'w').write(str(g.pid))\nprint(%r + '}')\n" % (os.path.join(cls.tmp, "stray.pid"), CORRUPT)))

    def setUp(self):
        if SPLIT_SKIP:
            self.skipTest(SPLIT_SKIP)

    def report(self, **kw):
        s = self.svc(extractor=self.stub_report, **kw)
        st, _, data = post(s, "?kind=pdf", b"payload")
        self.assertEqual(st, 200)
        h, _ = parse_frame(data)
        return s, h["_report"]

    def test_the_job_is_the_parse_uid_with_no_capability_network_or_reach(self):
        s, r = self.report()
        self.assertEqual(r["uid"], [PARSE_UID] * 4)
        self.assertEqual(r["groups"], [], "no supplementary groups")
        self.assertEqual(r["status"]["NoNewPrivs"], "1")
        self.assertEqual(r["status"]["Seccomp"], "2", "a seccomp filter is installed")
        self.assertEqual(int(r["status"]["CapEff"], 16), 0)
        self.assertEqual(int(r["status"]["CapPrm"], 16), 0)
        for k, v in r["sock"].items():
            self.assertEqual(v, "EPERM", "socket %s: no network of any kind, no unix socket to reach the front, no netlink/raw" % k)
        for k in ("io_uring_setup", "bpf", "unshare", "setns"):
            self.assertEqual(r["sys"][k], "EPERM", k)
        self.assertEqual(r["sys"]["ptrace_traceme"], "EPERM")
        self.assertEqual(r["sys"]["setuid0"], "EPERM")
        for who in ("front", "launcher"):
            peer = r[who]
            self.assertIsNotNone(peer, who)
            for k in ("kill", "environ", "mem", "maps", "fd", "root", "cwd"):
                self.assertIn(peer[k], ("EPERM", "EACCES", "ESRCH", "ENOENT"), "%s %s: %s" % (who, k, peer[k]))
        self.assertIn(r["list_root"], ("EACCES", "EPERM"), "the request root cannot be listed: other requests' names are invisible")
        self.assertIn(r["open_other_req"], ("EACCES", "ENOENT", "EPERM"))
        blob = json.dumps(r["readable"])
        self.assertNotIn(TOKEN, blob, "the token is in no environment or command line the job can read")
        for v in CANARY.values():
            self.assertNotIn(v, blob)
        mine = [x for x in r["readable"] if x[1] == "environ"]
        for pid, _n, content in mine:                                  # the only environments readable are the job's own (same uid)
            self.assertNotIn(TOKEN, content)
        self.assertEqual(s.leftovers(), [])

    def test_scratch_space_a_job_used_is_purged(self):
        s, r = self.report()
        self.assertEqual(len(r["scratch"]), 3)
        time.sleep(0.5)
        for p in r["scratch"]:
            self.assertFalse(os.path.lexists(p), p + " was left in shared scratch space")

    def test_links_fifos_and_odd_modes_a_job_leaves_are_never_followed_or_served(self):
        s = self.svc(extractor=self.stub_tree)
        before = os.stat(self.pwn)
        for mode in ("normal", "hardlink", "fifo", "symlink"):
            with open(os.path.join(self.tmp, "tree-mode"), "w") as fh:
                fh.write(mode)
            st, _, data = post(s, "?kind=pdf", b"input-bytes")
            h, files = parse_frame(data)
            if mode == "normal":
                self.assertTrue(h["ok"] or h.get("error") == "engine_unavailable", h)
            else:
                self.assertEqual((h["ok"], h["error"]), (False, "engine_unavailable"), mode)
                self.assertEqual(files, {}, mode)
            after = os.stat(self.pwn)
            self.assertEqual((before.st_uid, before.st_gid, before.st_mode, before.st_mtime_ns), (after.st_uid, after.st_gid, after.st_mode, after.st_mtime_ns),
                             "the root-run hand-back followed a link out of the request directory (%s)" % mode)
            self.assertEqual(open(self.pwn).read(), "do not touch")
        self.assertEqual(s.leftovers(), [], "even trees with 000/500 directories and special files are removed")

    def test_every_process_of_the_parse_uid_dies_with_the_job(self):
        s = self.svc(extractor=self.stub_daemon)
        self.assertEqual(post(s, "?kind=pdf", b"x")[0], 200)
        pid = int(open(os.path.join(self.tmp, "stray.pid")).read())
        end = time.monotonic() + 5
        alive = True
        while alive and time.monotonic() < end:
            try:
                alive = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] != "Z"
            except OSError:
                alive = False
            time.sleep(0.2)
        self.assertFalse(alive)
        self.assertEqual([d for d in os.listdir("/proc") if d.isdigit() and self.uid_of(d) == PARSE_UID and self.state_of(d) != "Z"], [])

    @staticmethod
    def uid_of(d):
        try:
            for line in open("/proc/%s/status" % d):
                if line.startswith("Uid:"):
                    return int(line.split()[1])
        except OSError:
            return None

    @staticmethod
    def state_of(d):
        try:
            return open("/proc/%s/stat" % d).read().rsplit(")", 1)[1].split()[0]
        except OSError:
            return "Z"

    def test_probe_reports_the_separation_it_proved(self):
        s = self.svc(extractor=self.stub_ok)
        st, _, raw = get(s, "/probe")
        d = json.loads(raw)
        self.assertEqual(st, 200)
        self.assertEqual({k: d["separation"][k] for k in ("mode", "frontUid", "parseUid", "verified", "filter")},
                         {"mode": "split", "frontUid": FRONT_UID, "parseUid": PARSE_UID, "verified": True, "filter": "seccomp-group"})
        fp = front_pid(s)
        self.assertEqual(self.uid_of(str(fp)), FRONT_UID)
        self.assertEqual(self.uid_of(str(s.p.pid)), 0, "only the tiny launcher is root")

    def test_the_supervisor_chain_fails_closed(self):
        s = self.svc(extractor=self.stub_ok)
        fp = front_pid(s)
        os.kill(fp, signal.SIGKILL)                                     # the front dies: the launcher exits, the container restarts it
        self.assertIsNotNone(self.wait_exit(s.p, 15), "the launcher exits when the front is gone")
        s2 = self.svc(extractor=self.stub_ok)
        fp2 = front_pid(s2)
        os.kill(s2.p.pid, signal.SIGKILL)                               # the launcher dies: the front must not live on without its executor
        end = time.monotonic() + 10
        while time.monotonic() < end and os.path.exists("/proc/%d" % fp2) and self.state_of(str(fp2)) != "Z":
            time.sleep(0.2)
        self.assertTrue(not os.path.exists("/proc/%d" % fp2) or self.state_of(str(fp2)) == "Z", "the front died with the launcher (parent-death signal)")

    @staticmethod
    def wait_exit(p, secs):
        try:
            return p.wait(secs)
        except subprocess.TimeoutExpired:
            return None

    def test_launcher_refuses_a_configuration_it_cannot_make_safe(self):
        base = {"DOCS_TOKEN": TOKEN, "DOCS_TMP_ROOT": os.path.join(self.tmp, "bad-req")}
        for extra in ({"DOCS_FRONT_UID": "10005", "DOCS_PARSE_UID": "10005"}, {"DOCS_PARSE_UID": "0"}, {"DOCS_PARSE_UID": "999"},
                      {"DOCS_FRONT_UID": "x"}, {"DOCS_PARSE_UID": "70000"}, {"DOCS_REQUIRE_SANDBOX": "audit-hook-only"}):
            code, out = start({**base, **extra}, timeout=20)
            self.assertEqual(code, 2, "%s: %s" % (extra, out[-300:]))
            self.assertIn("refusing to start", out)

    def test_netns_when_asked_and_possible(self):
        code, out = start({"DOCS_TOKEN": TOKEN, "DOCS_TMP_ROOT": os.path.join(self.tmp, "ns-req"), "DOCS_NETNS": "1"}, timeout=8)
        if code == 2 and "network namespace" in out:
            self.skipTest("this host does not allow a network namespace (Railway normally does not): the seccomp filter is the network boundary there")
        s, r = self.report(extra={"DOCS_NETNS": "1"})
        self.assertEqual([n for n in r["netdev"] if n not in ("lo",)], [], "the job sees no interface but (at most) loopback")
        _, _, raw = get(s, "/probe")
        self.assertTrue(json.loads(raw)["separation"]["netns"])


# ====================================================================== validate_output.py through the same service
class ValidateTests(Base):
    @classmethod
    def stubs(cls):
        cls.scripts = os.path.join(cls.tmp, "skill-scripts")
        shutil.copytree(os.path.dirname(VALIDATE_SCRIPT), cls.scripts, ignore=shutil.ignore_patterns("__pycache__"))
        os.chmod(cls.scripts, 0o755)
        cls.stub_validate = write_stub(os.path.join(cls.tmp, "stub_validate.py"), r'''
a = sys.argv[1:]
spec = None
for x in a:
    if x.startswith("--spec="): spec = open(x[7:], "rb").read().decode("utf-8", "replace")
rep = {"argv": [os.path.basename(a[0])] + a[1:2] + [("--spec=" + os.path.basename(x[7:])) if x.startswith("--spec=") else x for x in a[2:]], "uid": os.getuid(),
       "spec": spec, "size": os.path.getsize(a[0]), "head": open(a[0], "rb").read(16).decode("latin1"), "env": sorted(os.environ), "cwd_is_req": os.getcwd() == os.environ.get("TMPDIR"),
       "ls": sorted(os.listdir(os.getcwd()))}
mode = os.environ.get("STUB_MODE", "")
print(json.dumps({"ok": True, "file": a[0], "checks": [{"check": "stub", "ok": True, "detail": ""}], "_report": rep}))
''')
        cls.stub_extract = write_stub(os.path.join(cls.tmp, "stub_extract.py"), r'''
a = sys.argv[1:]
out = a[a.index("--out") + 1]
os.makedirs(out, exist_ok=True)
p = os.path.join(out, "derivative.md")
open(p, "w").write("# Quarterly Report\nTotals and notes\n")
print(json.dumps({"ok": True, "meta": {"kind": "md", "truncated": False, "warnings": []}, "derivativePath": p, "csvPaths": [], "profilePath": None, "rendered": [], "sha256": None}))
''')
        cls.stub_garbage = write_stub(os.path.join(cls.tmp, "stub_garbage.py"), "print('not json at all')\n")
        cls.stub_sleep = write_stub(os.path.join(cls.tmp, "stub_sleep.py"), "time.sleep(300)\n")

    def vpost(self, s, kind, file_bytes, spec=None, **kw):
        sb = json.dumps(spec).encode("utf-8") if spec is not None else b""
        return post(s, "?kind=%s&spec_len=%d" % (kind, len(sb)), sb + file_bytes, path="/validate", **kw)

    def test_the_stub_script_sees_a_private_copy_with_the_spec_and_nothing_else(self):
        s = self.svc(extractor=T.EXTRACTOR, extra={"DOCS_VALIDATE_SCRIPT": self.stub_validate})
        spec = {"sheets": [{"columns": [{"header": "الإجمالي"}]}]}
        st, _, data = self.vpost(s, "xlsx", b"PK\x03\x04fake-xlsx-bytes", spec)
        h, files = parse_frame(data)
        self.assertEqual((st, h["ok"], files), (200, True, {}))
        r = h["_report"]
        self.assertEqual(r["argv"][0], "input.xlsx")
        self.assertIn("--in-service", r["argv"])
        self.assertIn("--spec=spec.json", r["argv"])
        self.assertEqual(json.loads(r["spec"]), spec, "the spec arrives byte-exact (Arabic included)")
        self.assertEqual(r["size"], len(b"PK\x03\x04fake-xlsx-bytes"), "the file is separated from the spec by spec_len")
        self.assertEqual(r["head"], "PK\x03\x04fake-xlsx-by")
        self.assertEqual(r["uid"], PARSE_UID if SPLIT else os.geteuid())
        self.assertEqual(sorted(r["env"]), sorted(["LANG", "LC_ALL", "PATH", "HOME", "TMPDIR", "OFFICE_REQUIRE_SANDBOX", "OFFICE_PYTHON", "BASHT_OFFICE_EXTRACTOR",
                                                    "OPENCLAW_WORKSPACE_DIR"]), "no token, no secret, no BASHT_DOCS_URL (the job parses locally, inside the service)")
        self.assertTrue(r["cwd_is_req"])
        self.assertEqual(sorted(r["ls"]), ["input.xlsx", "spec.json"])
        self.assertEqual(s.leftovers(), [])
        st, _, data = self.vpost(s, "md", b"# hi")                       # no spec
        r = parse_frame(data)[0]["_report"]
        self.assertEqual((r["spec"], r["ls"]), (None, ["input.md"]))
        self.assertNotIn(TOKEN, s.logtext())

    def test_request_rules(self):
        s = self.svc(extractor=T.EXTRACTOR, extra={"DOCS_VALIDATE_SCRIPT": self.stub_validate})
        self.assertEqual(self.vpost(s, "md", b"x", sign=False)[0], 401)
        for q in ("?kind=exe&spec_len=0", "?kind=md", "?kind=md&spec_len=-1", "?kind=md&spec_len=x", "?kind=md&spec_len=999999", "?kind=md&spec_len=5",
                  "?kind=md&spec_len=0&evil=1", "?kind=txt&spec_len=0", "?kind=md&kind=md&spec_len=0", "?kind=xls&spec_len=0"):
            st, _, _ = post(s, q, b"xyz", path="/validate")
            self.assertEqual(st, 400, q)
        self.assertEqual(get(s, "/validate?kind=md&spec_len=0")[0], 404)
        self.assertEqual(self.vpost(s, "csv", b"a,b\n1,2")[0], 200)
        self.assertEqual(s.leftovers(), [])

    def test_the_real_validate_output_runs_in_the_service_on_a_text_deliverable(self):
        """The REAL validate_output.py (not a stub), started by the service with --in-service: no in_outbox/not_a_symlink (those are the engine's), the
        extractor step uses the service's local extractor, the spec's needles are checked."""
        s = self.svc(extractor=self.stub_extract, extra={"DOCS_VALIDATE_SCRIPT": os.path.join(self.scripts, "validate_output.py")})
        spec = {"blocks": [{"heading": "Quarterly Report"}]}
        st, _, data = self.vpost(s, "md", b"# Quarterly Report\nTotals and notes\n", spec)
        h, _ = parse_frame(data)
        names = [c["check"] for c in h["checks"]]
        self.assertEqual((st, h["ok"]), (200, True), json.dumps(h)[:800])
        self.assertEqual(names, ["extractor_reads_it", "extractor_no_risky_warnings", "content_round_trip"], "the engine-local checks are NOT part of the in-service run")
        spec2 = {"blocks": [{"heading": "Missing Heading"}]}
        h2, _ = parse_frame(self.vpost(s, "md", b"x", spec2)[2])
        self.assertFalse(h2["ok"])
        self.assertEqual([c["ok"] for c in h2["checks"]], [True, True, False])
        self.assertEqual(s.leftovers(), [])

    def test_garbage_timeouts_and_crashes_are_engine_unavailable_not_a_pass(self):
        for stub, extra, want in ((self.stub_garbage, {}, ("engine_unavailable", "internal_error")),
                                  (self.stub_sleep, {"DOCS_KILL_AFTER_S": "2"}, ("unsafe", "timeout"))):
            s = self.svc(extractor=T.EXTRACTOR, extra={"DOCS_VALIDATE_SCRIPT": stub, **extra})
            t = time.monotonic()
            st, _, data = self.vpost(s, "md", b"x")
            h, _ = parse_frame(data)
            self.assertEqual((st, h["ok"], h["error"], h["reason"]), (200, False) + want)
            self.assertLess(time.monotonic() - t, 70)
            self.assertEqual(s.leftovers(5), [])

    def test_engine_side_validate_output_fails_closed_and_never_parses_locally(self):
        """validate_output.py on the ENGINE with BASHT_DOCS_URL set: in_outbox / not_a_symlink locally, everything else in the service (merged into one
        report); no service / no token / a wrong answer = a FAILED check and exit 1, never a local parse."""
        s = self.svc(extractor=self.stub_extract, extra={"DOCS_VALIDATE_SCRIPT": os.path.join(self.scripts, "validate_output.py")})
        ws = os.path.join(self.tmp, "ws")
        d = os.path.join(ws, "outbox", "2026-12")
        os.makedirs(d, exist_ok=True)
        deliverable = os.path.join(d, "report-20261204-abc123.md")
        with open(deliverable, "w") as fh:
            fh.write("# Quarterly Report\nTotals and notes\n")
        spec = os.path.join(self.tmp, "spec.json")
        with open(spec, "w") as fh:
            json.dump({"blocks": [{"heading": "Quarterly Report"}]}, fh)
        env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "OPENCLAW_WORKSPACE_DIR": ws, "OFFICE_PYTHON": sys.executable, "BASHT_DOCS_URL": s.url, "BASHT_DOCS_TOKEN": TOKEN}
        script = os.path.join(ROOT, "skills", "basht-office-documents", "scripts", "validate_output.py")

        def run(env, *args):
            p = subprocess.run([sys.executable, "-I", script, deliverable, *args], capture_output=True, env=env, timeout=240)
            return p.returncode, json.loads(p.stdout)
        code, rep = run(env, "--spec", spec)
        self.assertEqual(code, 0, rep)
        self.assertEqual([c["check"] for c in rep["checks"]], ["in_outbox", "not_a_symlink", "extractor_reads_it", "extractor_no_risky_warnings", "content_round_trip"])
        self.assertEqual(rep["file"], deliverable, "the report names the ENGINE's path, not the service's scratch path")
        self.assertNotIn(self.tmp + "/h", json.dumps(rep).replace(self.tmp + "/ws", ""))
        # no token / wrong token / wrong answer: failed, exit 1
        for bad_env, why in (({k: v for k, v in env.items() if k != "BASHT_DOCS_TOKEN"}, "docs_auth_not_configured"), ({**env, "BASHT_DOCS_TOKEN": "w" * 43}, "docs_auth_failed"),
                             ({**env, "BASHT_DOCS_URL": "http://127.0.0.1:%d" % T.free_port()}, "docs_unreachable")):
            code, rep = run(bad_env, "--spec", spec)
            self.assertEqual(code, 1, why)
            self.assertFalse(rep["ok"])
            bad = [c for c in rep["checks"] if c["check"] == "validated_in_service"]
            self.assertEqual(len(bad), 1, rep)
            self.assertFalse(bad[0]["ok"])
            self.assertEqual(bad[0]["detail"], why)
        # a file that is not in the outbox: the local checks fail and NOTHING is sent
        elsewhere = os.path.join(self.tmp, "elsewhere.md")
        open(elsewhere, "w").write("x")
        p = subprocess.run([sys.executable, "-I", script, elsewhere], capture_output=True, env=env, timeout=60)
        rep = json.loads(p.stdout)
        self.assertEqual((p.returncode, rep["ok"], [c["check"] for c in rep["checks"]]), (1, False, ["in_outbox", "not_a_symlink"]))
        # without BASHT_DOCS_URL (a lab) the very same script validates locally: the single code path is the same script
        lab = {k: v for k, v in env.items() if k not in ("BASHT_DOCS_URL", "BASHT_DOCS_TOKEN")}
        lab["BASHT_OFFICE_EXTRACTOR"] = self.stub_extract
        code, rep = run(lab, "--spec", spec)
        self.assertEqual(code, 0, rep)
        self.assertEqual([c["check"] for c in rep["checks"]], ["in_outbox", "not_a_symlink", "extractor_reads_it", "extractor_no_risky_warnings", "content_round_trip"])

    def test_client_validate_verifies_the_answer(self):
        s = self.svc(extractor=T.EXTRACTOR, extra={"DOCS_VALIDATE_SCRIPT": self.stub_validate})
        f = os.path.join(self.tmp, "v.md")
        open(f, "w").write("# x")
        e = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "BASHT_DOCS_URL": s.url, "BASHT_DOCS_TOKEN": TOKEN}
        p = subprocess.run([sys.executable, "-I", CLIENT, f, "--kind", "md", "--validate"], capture_output=True, env=e, timeout=60)
        r = json.loads(p.stdout)
        self.assertEqual((p.returncode, r["ok"], r["checks"]), (0, True, [{"check": "stub", "ok": True, "detail": ""}]))
        self.assertNotIn("_report", r, "only the checks cross back to the engine")
        p = subprocess.run([sys.executable, "-I", CLIENT, f, "--kind", "exe", "--validate"], capture_output=True, env=e, timeout=60)
        self.assertEqual((p.returncode, json.loads(p.stdout)["error"]), (1, "unsupported_type"))


if __name__ == "__main__":
    unittest.main()
