#!/usr/bin/env python3
"""basht-docs: the PRIVATE document-reading service (Railway service `basht-docs`, own image: Dockerfile.docs).

Purpose: a PDF / Word / Excel / PowerPoint file is hostile input. It is parsed HERE, on a separate machine that holds no
secret, no volume and no production data, and that has no public domain. The engine (OpenClaw) never runs a document parser.

This file is only the HTTP front. It does NOT parse anything and it contains no parser: every request runs the EXISTING extractor
(tools/office/safe_extract.py, unchanged) as a subprocess, which in turn starts its own sandboxed worker. The extractor keeps every
check it has (preflight, zip/XML limits, macro/encryption refusal, seccomp + no_new_privs, empty worker environment, rlimits, deadline).

Contract (standard library only):
  GET  /healthz   (alias /setup/healthz, the repo-root railway.toml healthcheck) -> 200 {"ok": true}                       cheap liveness, spawns nothing
  GET  /probe     -> 200 {version, python, imports, ocr, langs, sandbox{level,...}}   the extractor's own --probe (cached 60 s)
  POST /extract?kind=K[&cursor=C][&sheet=S][&pages=A-B][&render=A-B][&ocr=auto|off][&max_chars=N]
       body = the raw file bytes (Content-Length required, at most 15,000,000)
       -> 200, body = 4-byte big-endian header length + JSON header + the output files, concatenated in the order of header.files
          header = the extractor's JSON result with every path replaced by a name relative to the output dir, plus
          files: [{name, size}]. An extractor refusal (corrupt, encrypted, macro, ...) is a 200 with ok:false; HTTP errors
          (400 bad request, 411/413 size, 503 busy, 500) mean the SERVICE could not handle the request.

Isolation rules enforced here (tests: tools/docs-service/tests):
  * the extractor's isolation requirement is OFFICE_REQUIRE_SANDBOX = DOCS_REQUIRE_SANDBOX (default `seccomp`, `kernel` allowed,
    `audit-hook-only` refused at start): a worker that cannot prove it, parses nothing;
  * the extractor subprocess gets a scrubbed environment (no variable of this service is passed on) and its own TMPDIR;
  * ONE extraction at a time (a second request gets 503 busy after a 1 s grace, before its body is read);
  * every request lives in its own 0700 directory that is removed in `finally`; a start-up sweep and a periodic sweep remove what a
    crash left behind; nothing a document produced survives the response;
  * hard limits: 15,000,000 B body, 60 s to receive it, 15 s socket idle, the extractor's own 110 s deadline, 120 s kill of the whole
    process group, 96 MiB response;
  * the service has no secret: it reads no token, key or credential, and nothing it holds is worth stealing.
Never logged: file names, document text, request bodies. One line per request: id, kind, size, outcome.
"""
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = ("pdf", "docx", "xlsx", "pptx", "xls", "txt", "md", "csv", "json")
MAX_BODY = 15_000_000
MAX_RESPONSE = 96 * 1024 * 1024
RECEIVE_DEADLINE_S = 60.0
HEADER_DEADLINE_S = 20.0                 # request line + headers, in TOTAL (a slow-header trickle cannot hold a connection)
RESPONSE_DEADLINE_S = 120.0              # sending the answer, in TOTAL
SOCKET_IDLE_S = 15.0
DRAIN_MAX_S = 5.0                        # a refused (busy) upload is read for at most this long so the 503 reaches the caller
KILL_AFTER_S = 120.0
try:                                           # tests may only LOWER the limit
    KILL_AFTER_S = max(1.0, min(KILL_AFTER_S, float(os.environ.get("DOCS_KILL_AFTER_S", "inf"))))
except ValueError:
    pass


def _lowered(default, name):
    """A test knob may only LOWER a limit (never raise it); a bad value is ignored."""
    try:
        return max(0.5, min(default, float(name))) if name else default
    except ValueError:
        return default


RECEIVE_DEADLINE_S = _lowered(RECEIVE_DEADLINE_S, os.environ.get("DOCS_RECEIVE_DEADLINE_S"))
HEADER_DEADLINE_S = _lowered(HEADER_DEADLINE_S, os.environ.get("DOCS_HEADER_DEADLINE_S"))
RESPONSE_DEADLINE_S = _lowered(RESPONSE_DEADLINE_S, os.environ.get("DOCS_RESPONSE_DEADLINE_S"))
STDOUT_MAX = 4 * 1024 * 1024
STALE_AFTER_S = 600
SWEEP_EVERY_S = 60
PROBE_TTL_S = 60.0
MAX_CONNECTIONS = 8
BUSY_GRACE_S = 1.0
CHUNK = 64 * 1024
LEVELS = ("seccomp", "kernel")          # audit-hook-only is never an acceptable level for hostile documents here

EXTRACTOR = os.environ.get("DOCS_EXTRACTOR") or "/app/tools/office/safe_extract.py"
OFFICE_PYTHON = os.environ.get("OFFICE_PYTHON") or "/opt/basht-office/bin/python"
REQ_ROOT = os.environ.get("DOCS_TMP_ROOT") or "/tmp/basht-docs"
REQUIRED = (os.environ.get("DOCS_REQUIRE_SANDBOX") or "seccomp").strip()
TEST_ENV = ("BASHT_OFFICE_NO_KERNEL_SANDBOX", "BASHT_OFFICE_DEADLINE_S", "BASHT_OFFICE_DEBUG")   # forwarded ONLY when DOCS_ALLOW_TEST_ENV=1

CURSOR_RE = re.compile(r"[A-Za-z0-9:._-]{0,40}")
RANGE_RE = re.compile(r"[0-9]{1,6}(-[0-9]{1,6})?")          # N or N-M, as the extractor's own parse_range accepts
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,80}(/[A-Za-z0-9._-]{1,80}){0,2}")
MAX_FILES = 400
REQ_DIR_RE = re.compile(r"^r-[0-9a-f]{16}$")

_slot = threading.Lock()                 # the ONE extraction slot
_conns = threading.BoundedSemaphore(MAX_CONNECTIONS)
_probe_cache = {"at": 0.0, "value": None}
_probe_lock = threading.Lock()


def log(msg):
    sys.stderr.write("[docs] %s\n" % msg)
    sys.stderr.flush()


def set_not_dumpable():
    """Same-uid code (the sandboxed worker) must not be able to read this process through /proc/<pid>/mem."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(4, 0, 0, 0, 0)    # PR_SET_DUMPABLE = 4
    except Exception:
        pass


def rm_tree(path):
    """Remove a request directory even when a (compromised) worker left sub-directories it made unreadable (mode 000 / 500)."""
    try:
        for root, dirs, _files in os.walk(path, topdown=True, followlinks=False):
            for d in dirs:
                dp = os.path.join(root, d)
                try:
                    if not os.path.islink(dp):
                        os.chmod(dp, 0o700)
                except OSError:
                    pass
        os.chmod(path, 0o700)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


def reap_strays():
    """Container mode (DOCS_REAP_STRAYS=1, set by Dockerfile.docs): after every request, an orphan of this uid (parent = init/tini) is killed.
    A hostile document's code that daemonised out of the extractor's process group (setsid) must not outlive its request and watch the next
    upload. Off by default (a shared host or a CI runner has other legitimate processes); orphans only, never the front or init."""
    if os.environ.get("DOCS_REAP_STRAYS") != "1":
        return 0
    me, uid = os.getpid(), os.getuid()
    n = 0
    try:
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        if pid in (1, me):
            continue
        try:
            if os.lstat("/proc/%d" % pid).st_uid != uid:
                continue
            with open("/proc/%d/stat" % pid) as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
            if fields[0] == "Z" or fields[1] != "1":           # zombie (nothing to kill) or not an orphan of init
                continue
            os.kill(pid, signal.SIGKILL)
            n += 1
        except (OSError, IndexError, ValueError):
            pass
    return n


def sweep(max_age=None):
    """Remove request directories left behind (a crash, a kill). max_age None = all of them (start-up, nothing is running)."""
    n = 0
    try:
        names = os.listdir(REQ_ROOT)
    except OSError:
        return 0
    now = time.time()
    for name in names:
        p = os.path.join(REQ_ROOT, name)
        try:
            st = os.lstat(p)
            if max_age is not None and now - st.st_mtime < max_age:
                continue
            if stat.S_ISDIR(st.st_mode) and not os.path.islink(p):
                rm_tree(p)
            else:
                os.unlink(p)
            if not os.path.lexists(p):
                n += 1
        except OSError:
            pass
    return n


def sweeper():
    while True:
        time.sleep(SWEEP_EVERY_S)
        sweep(STALE_AFTER_S)


def child_env(req):
    env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin", "HOME": req, "TMPDIR": req,
           "OFFICE_REQUIRE_SANDBOX": REQUIRED}
    if os.environ.get("DOCS_ALLOW_TEST_ENV") == "1":
        for k in TEST_ENV:
            if k in os.environ:
                env[k] = os.environ[k]
    return env


def peer_gone(conn):
    """True when the caller closed its side (its request is fully read, so it should only be waiting for the answer)."""
    if conn is None:
        return False
    try:
        r, _, _ = select.select([conn], [], [], 0)
        if not r:
            return False
        return conn.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


def run_extractor(argv, req, timeout=KILL_AFTER_S, conn=None):
    """Run the unchanged extractor as `python -I -S safe_extract.py ...` in its own session; kill the whole group on timeout, or as
    soon as the caller has gone away (an aborted or timed-out engine call must not keep the one extraction slot busy)."""
    p = subprocess.Popen([OFFICE_PYTHON, "-I", "-S", EXTRACTOR] + argv, cwd=req, env=child_env(req), stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
    t_end = time.monotonic() + timeout
    try:
        while True:
            try:
                out, _ = p.communicate(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() >= t_end or peer_gone(conn):
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:                      # a process that left the group may still hold the pipe: never wait for it
                        p.communicate(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        for f in (p.stdout,):
                            try:
                                f.close()
                            except OSError:
                                pass
                    return None, ("timeout" if time.monotonic() >= t_end else "peer_gone")
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)     # anything left in the group (normally nothing; ESRCH ignored)
        except OSError:
            pass
    if len(out) > STDOUT_MAX:
        return None, "overflow"
    try:
        return json.loads(out.decode("utf-8")), None
    except Exception:
        return None, "bad_output"


def regular_size(path):
    """Size of a regular file opened without following symlinks, or None."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        return st.st_size if stat.S_ISREG(st.st_mode) else None
    finally:
        os.close(fd)


def collect(result, out):
    """The files the result names, as [(relative name, absolute path, size)], all strictly inside `out`; None when anything is off."""
    root = os.path.realpath(out)
    names = []
    for key in ("derivativePath", "profilePath"):
        if result.get(key):
            names.append(result[key])
    for key in ("csvPaths", "rendered"):
        v = result.get(key) or []
        if not isinstance(v, list):
            return None
        names += v
    files, seen, total = [], set(), 0
    for p in names:
        if not isinstance(p, str):
            return None
        ap = os.path.realpath(p)
        if not ap.startswith(root + os.sep):          # realpath: a link that leaves the output dir resolves outside it
            return None
        rel = os.path.relpath(ap, root)
        if not NAME_RE.fullmatch(rel) or rel in seen or any(c in (".", "..") for c in rel.split("/")) or len(seen) >= MAX_FILES:
            return None
        size = regular_size(ap)
        if size is None:
            return None
        total += size
        if total > MAX_RESPONSE:
            return None
        seen.add(rel)
        files.append((rel, ap, size))
    return files


def relativise(result, out):
    root = os.path.realpath(out)

    def rel(p):
        return os.path.relpath(os.path.realpath(p), root) if isinstance(p, str) else p
    r = dict(result)
    if r.get("derivativePath"):
        r["derivativePath"] = rel(r["derivativePath"])
    if r.get("profilePath"):
        r["profilePath"] = rel(r["profilePath"])
    for k in ("csvPaths", "rendered"):
        if isinstance(r.get(k), list):
            r[k] = [rel(p) for p in r[k]]
    return r


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = SOCKET_IDLE_S
    server_version = "basht-docs"
    sys_version = ""

    def version_string(self):                 # no software or version banner
        return "basht-docs"

    def log_message(self, *a):               # no access log: URLs/peers are not needed and nothing document-related may leak
        pass

    # ------------------------------------------------------------------ helpers
    def handle(self):
        # request line + headers must arrive within HEADER_DEADLINE_S in TOTAL (the socket idle timeout alone is reset by every byte)
        t = threading.Timer(HEADER_DEADLINE_S, self.drop_connection)
        t.daemon = True
        self._hdr_timer = t
        t.start()
        try:
            super().handle()
        finally:
            t.cancel()

    def drop_connection(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def headers_done(self):
        t = getattr(self, "_hdr_timer", None)
        if t:
            t.cancel()

    def drain(self, limit=MAX_BODY):
        """Read (and discard) what the caller is still sending, for a bounded time, so a refusal reaches it instead of a reset."""
        try:
            self.connection.shutdown(socket.SHUT_WR)
            t_end = time.monotonic() + DRAIN_MAX_S
            left = limit
            while left > 0 and time.monotonic() < t_end:
                self.connection.settimeout(max(0.1, min(2.0, t_end - time.monotonic())))
                b = self.rfile.read1(min(CHUNK, left))
                if not b:
                    break
                left -= len(b)
        except (OSError, ValueError):
            pass

    def send_json(self, code, obj, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, error, extra=None):
        try:
            self.send_json(code, {"ok": False, "error": error}, extra)
        except OSError:
            pass
        self.close_connection = True

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        self.headers_done()
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/healthz", "/setup/healthz"):       # the second name is the repo-root railway.toml's healthcheck path
            ok = os.path.isfile(EXTRACTOR) and os.access(OFFICE_PYTHON, os.X_OK)
            return self.send_json(200 if ok else 503, {"ok": ok})
        if path == "/probe":
            return self.probe()
        self.fail(404, "not_found")

    def probe(self):
        with _probe_lock:
            c = _probe_cache
            if c["value"] is not None and time.time() - c["at"] < PROBE_TTL_S:
                return self.send_json(200, c["value"])
        if not _slot.acquire(blocking=False):
            return self.fail(503, "busy", {"Retry-After": "5"})
        req = None
        try:
            req = self.new_req_dir()
            r, why = run_extractor(["--probe", "--python", OFFICE_PYTHON], req, 90.0, self.connection)
            if not isinstance(r, dict):
                return self.fail(503, "engine_unavailable")
            with _probe_lock:
                _probe_cache.update(at=time.time(), value=r)
            self.send_json(200, r)
        finally:
            if req:
                rm_tree(req)
            reap_strays()
            _slot.release()

    # ------------------------------------------------------------------ POST /extract
    def new_req_dir(self):
        os.makedirs(REQ_ROOT, mode=0o700, exist_ok=True)
        req = os.path.join(REQ_ROOT, "r-" + secrets.token_hex(8))
        os.mkdir(req, 0o700)
        return req

    def parse_query(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path != "/extract":
            return None, "not_found"
        try:
            q = urllib.parse.parse_qs(u.query, keep_blank_values=True, strict_parsing=bool(u.query), errors="strict")
        except (ValueError, UnicodeError):
            return None, "bad_request"
        allowed = {"kind", "cursor", "sheet", "pages", "render", "ocr", "max_chars"}
        if any(k not in allowed or len(v) != 1 for k, v in q.items()):
            return None, "bad_request"
        g = lambda k, d="": q[k][0] if k in q else d      # noqa: E731
        kind, cursor, sheet, pages, render, ocr = g("kind"), g("cursor"), g("sheet"), g("pages"), g("render"), g("ocr", "auto")
        if kind not in KINDS or not CURSOR_RE.fullmatch(cursor) or ocr not in ("auto", "off"):
            return None, "bad_request"
        if len(sheet) > 31 or any(ord(c) < 32 or ord(c) == 127 for c in sheet):
            return None, "bad_request"
        for r in (pages, render):
            if r and not RANGE_RE.fullmatch(r):
                return None, "bad_request"
        mc = g("max_chars", "")
        if mc and not re.fullmatch(r"[0-9]{1,6}", mc):
            return None, "bad_request"
        return {"kind": kind, "cursor": cursor, "sheet": sheet, "pages": pages, "render": render, "ocr": ocr, "max_chars": mc}, None

    def receive_body(self, dest, length):
        t_end = time.monotonic() + RECEIVE_DEADLINE_S
        left = length
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            while left > 0:
                remaining = t_end - time.monotonic()
                if remaining <= 0:
                    return False
                self.connection.settimeout(min(SOCKET_IDLE_S, remaining))      # a single read can never outlast the total deadline
                chunk = self.rfile.read1(min(CHUNK, left))
                if not chunk:
                    return False
                os.write(fd, chunk)
                left -= len(chunk)
        finally:
            os.close(fd)
        return True

    def do_POST(self):
        self.headers_done()
        q, err = self.parse_query()
        if err:
            return self.fail(404 if err == "not_found" else 400, err)
        # before the body is read: a second uploader is refused. A 1 s grace covers a caller that sends its next request the moment it has
        # read the previous response (the previous request's directory is removed just after its last byte is sent).
        if not _slot.acquire(timeout=BUSY_GRACE_S):
            self.fail(503, "busy", {"Retry-After": "5"})
            self.drain()
            return
        t0 = time.monotonic()
        req = None
        outcome = "error"
        size = 0
        try:
            if self.headers.get("Transfer-Encoding"):
                return self.fail(411, "length_required")
            cl = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[0-9]{1,10}", cl or ""):
                return self.fail(411, "length_required")
            size = int(cl)
            if size > MAX_BODY:
                outcome = "too_large"
                return self.fail(413, "too_large")
            req = self.new_req_dir()
            src = os.path.join(req, "input.bin")
            try:
                if not self.receive_body(src, size):
                    outcome = "receive_failed"
                    return self.fail(400, "receive_failed")
            except (OSError, socket.timeout):
                outcome = "receive_failed"
                return self.fail(400, "receive_failed")
            out = os.path.join(req, "out")
            argv = [src, "--kind", q["kind"], "--out", out, "--quarantine", os.path.join(req, "q"), "--python", OFFICE_PYTHON,
                    "--wait-lock", "0", "--ocr", q["ocr"], "--lock", os.path.join(req, "lock")]
            for flag, key in (("--cursor", "cursor"), ("--sheet", "sheet"), ("--pages", "pages"), ("--render", "render"),
                              ("--max-chars", "max_chars")):
                if q[key]:
                    argv.append("%s=%s" % (flag, q[key]))          # one argument: a value that starts with "-" is never read as a flag
            result, why = run_extractor(argv, req, conn=self.connection)
            if why == "peer_gone":
                outcome = "peer_gone"
                return
            if why == "timeout":
                result = {"ok": False, "error": "unsafe", "reason": "timeout", "meta": {"kind": q["kind"], "truncated": False, "warnings": []}}
            elif not isinstance(result, dict):
                result = {"ok": False, "error": "engine_unavailable", "reason": "internal_error",
                          "meta": {"kind": q["kind"], "truncated": False, "warnings": []}}
            files = []
            if result.get("ok") is True:
                files = collect(result, out)
                if files is None:
                    result = {"ok": False, "error": "engine_unavailable", "reason": "bad_output",
                              "meta": {"kind": q["kind"], "truncated": False, "warnings": []}}
                    files = []
                else:
                    result = relativise(result, out)
            header = dict(result)
            header["files"] = [{"name": n, "size": s} for n, _, s in files]
            hb = json.dumps(header, ensure_ascii=False).encode("utf-8")
            total = 4 + len(hb) + sum(s for _, _, s in files)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-basht-docs")
            self.send_header("Content-Length", str(total))
            self.send_header("Connection", "close")
            self.end_headers()
            t_send = time.monotonic() + RESPONSE_DEADLINE_S
            self.connection.settimeout(SOCKET_IDLE_S)
            self.wfile.write(struct.pack(">I", len(hb)) + hb)
            for _, ap, s in files:
                fd = os.open(ap, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    left = s
                    while left > 0:
                        if time.monotonic() > t_send:
                            raise OSError("response deadline")
                        b = os.read(fd, min(CHUNK, left))
                        if not b:
                            raise OSError("short file")
                        self.wfile.write(b)
                        left -= len(b)
                finally:
                    os.close(fd)
            outcome = "ok" if result.get("ok") else str(result.get("error"))
        except (OSError, socket.timeout):
            pass                                    # client went away: nothing more to send; cleanup is in finally
        finally:
            if req:
                rm_tree(req)
            reap_strays()
            _slot.release()
            log("req=%s kind=%s size=%d outcome=%s ms=%d" % (os.path.basename(req or "-"), q.get("kind"), size, outcome,
                                                            int((time.monotonic() - t0) * 1000)))
        self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16
    allow_reuse_address = True

    def process_request(self, request, client_address):
        if not _conns.acquire(blocking=False):      # too many open connections: refuse before reading anything
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _conns.release()


class Server6(Server):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)     # Railway's private network is IPv6; keep IPv4 too
        super().server_bind()


def main():
    if os.geteuid() == 0 and os.environ.get("DOCS_ALLOW_ROOT") != "1":
        sys.stderr.write("refusing to run as root: the front must be an unprivileged user (set DOCS_ALLOW_ROOT=1 only for experiments)\n")
        return 2
    if REQUIRED not in LEVELS:
        sys.stderr.write("DOCS_REQUIRE_SANDBOX must be one of %s (audit-hook-only is not acceptable for hostile documents)\n" % ", ".join(LEVELS))
        return 2
    set_not_dumpable()
    os.umask(0o077)
    os.makedirs(REQ_ROOT, mode=0o700, exist_ok=True)
    n = sweep(None)
    if n:
        log("start-up sweep removed %d leftover request dir(s)" % n)
    threading.Thread(target=sweeper, daemon=True).start()
    port = int(os.environ.get("PORT") or "8080")
    bind = os.environ.get("DOCS_BIND") or "::"
    try:
        srv = (Server6 if ":" in bind else Server)((bind, port), Handler)
    except OSError as e:
        if ":" not in bind or bind != "::":
            raise
        log("IPv6 unavailable (%s): binding IPv4 0.0.0.0" % e.strerror)
        srv = Server(("0.0.0.0", port), Handler)
    signal.signal(signal.SIGTERM, lambda *a: threading.Thread(target=srv.shutdown, daemon=True).start())
    log("listening on [%s]:%d required_sandbox=%s" % (bind, port, REQUIRED))
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
