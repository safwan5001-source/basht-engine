#!/usr/bin/env python3
"""basht-docs: the PRIVATE document-reading service (Railway service `basht-docs`, own image: Dockerfile.docs).

Purpose: a PDF / Word / Excel / PowerPoint file is hostile input. It is parsed HERE, on a separate machine that holds no production data
and that has no public domain. The engine (OpenClaw) never runs a document parser.

This file is the HTTP FRONT. It does NOT parse anything and contains no parser: a job (extract / probe / validate) is handed to
executor.py, which runs the EXISTING extractor (tools/office/safe_extract.py, unchanged) or validate_output.py (unchanged logic) as a
separate unprivileged, network-less process group. In the container the front runs as its own uid and holds the authentication secret;
the job runs as ANOTHER uid, through a tiny root launcher (launcher.py) that the job cannot reach (docs/BASHT_DOCS_SERVICE.md).

Contract (standard library only):
  GET  /healthz   (alias /setup/healthz, the repo-root railway.toml healthcheck) -> 200 {"ok": true}     unauthenticated, spawns nothing
  GET  /probe     -> 200 {version, python, imports, ocr, langs, sandbox{level,...}, separation{...}}     authenticated; the extractor's --probe
  POST /extract?kind=K[&cursor=C][&sheet=S][&pages=A-B][&render=A-B][&ocr=auto|off][&max_chars=N]     authenticated
       body = the raw file bytes (Content-Length required, at most 15,000,000)
       -> 200, body = 4-byte big-endian header length + JSON header + the output files + 32-byte response MAC
  POST /validate?kind=K&spec_len=N     authenticated; body = N bytes of spec JSON (N may be 0) + the file; runs validate_output.py on it
       -> the same frame; the header is validate_output's {ok, file, checks}
Authentication (every request except /healthz): header `X-Docs-Auth: v1:<unix ts>:<nonce 32 hex>:<mac 64 hex>` with
  mac = HMAC-SHA256(token, "basht-docs-v1\\nMETHOD\\nTARGET\\nTS\\nNONCE\\nCONTENT-LENGTH\\nBODY-SHA256") where TARGET is the request target as sent and
  BODY-SHA256 is the header `X-Docs-Body-Sha256` (POST; empty for GET). Checked BEFORE a slot is taken or a body is read; clock skew <= 120 s; a nonce is
  accepted once. The response is signed back: frame trailer / `X-Docs-Mac` = HMAC(token, "basht-docs-v1-resp\\nNONCE\\nSHA256(response))".
  The token lives only in this front's memory (not dumpable, not in its environment) and in the root launcher: the job process cannot read it.
An extractor refusal (corrupt, encrypted, macro, ...) is a 200 with ok:false; HTTP errors (400 bad request, 401, 411/413 size, 503 busy, 500)
mean the SERVICE could not handle the request.

Hard limits: 15,000,000 B body, 20 s for the request line + headers, 60 s to receive the body (both TOTAL), 15 s socket idle, the extractor's own
110 s deadline, group SIGKILL at 120 s, 96 MiB response, one job at a time, 8 connections.
Never logged: file names, document text, request bodies, the token. One line per request: id, kind, size, outcome.
"""
import hashlib
import hmac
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
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import executor  # noqa: E402  (the same directory; this file is only ever started from /app/tools/docs-service)

KINDS = executor.KINDS
VALIDATE_KINDS = executor.VALIDATE_KINDS
MAX_BODY = 15_000_000
MAX_SPEC = 256 * 1024
MAX_RESPONSE = 96 * 1024 * 1024
MAX_FILES = 400
RECEIVE_DEADLINE_S = 60.0
HEADER_DEADLINE_S = 8.0                  # request line + headers, in TOTAL (a slow-header trickle cannot hold a connection)
RESPONSE_DEADLINE_S = 120.0              # sending the answer, in TOTAL
SOCKET_IDLE_S = 15.0
DRAIN_MAX_S = 5.0                        # a refused (busy) upload is read for at most this long so the 503 reaches the caller


def _lowered(default, name):
    """A test knob may only LOWER a limit (never raise it); a bad value is ignored."""
    try:
        return max(0.5, min(default, float(name))) if name else default
    except ValueError:
        return default


RECEIVE_DEADLINE_S = _lowered(RECEIVE_DEADLINE_S, os.environ.get("DOCS_RECEIVE_DEADLINE_S"))
HEADER_DEADLINE_S = _lowered(HEADER_DEADLINE_S, os.environ.get("DOCS_HEADER_DEADLINE_S"))
RESPONSE_DEADLINE_S = _lowered(RESPONSE_DEADLINE_S, os.environ.get("DOCS_RESPONSE_DEADLINE_S"))
STALE_AFTER_S = 600
SWEEP_EVERY_S = 60
PROBE_TTL_S = 60.0
MAX_CONNECTIONS = 8
MAX_CONNECTIONS_PER_PEER = 3             # one peer (a compromised sibling) cannot hold every connection while it trickles bytes
BUSY_GRACE_S = 1.0
CHUNK = 64 * 1024
AUTH_SKEW_S = 120
NONCE_TTL_S = 240
NONCE_MAX = 10000

REQ_ROOT = os.environ.get("DOCS_TMP_ROOT") or "/tmp/basht-docs"
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,80}(/[A-Za-z0-9._-]{1,80}){0,2}")
AUTH_RE = re.compile(r"v1:([0-9]{10}):([0-9a-f]{32}):([0-9a-f]{64})")
SHA_RE = re.compile(r"[0-9a-f]{64}")
ZERO_MAC = b"\0" * 32

_slot = threading.Lock()                 # the ONE job slot
_conns = threading.BoundedSemaphore(MAX_CONNECTIONS)
_probe_cache = {"at": 0.0, "value": None}
_probe_lock = threading.Lock()
CTX = {"auth": None, "exec": None, "extractor": "", "python": "", "separation": None}


def log(msg):
    sys.stderr.write("[docs] %s\n" % msg)
    sys.stderr.flush()


def set_not_dumpable():
    """A process of another uid (and same-uid code) must not be able to read this process through /proc/<pid>/mem."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(4, 0, 0, 0, 0)    # PR_SET_DUMPABLE = 4
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------------- authentication
class Auth:
    def __init__(self, token):
        self.key = token.encode("utf-8") if token else None
        self.seen = {}
        self.lock = threading.Lock()

    @staticmethod
    def canonical(method, target, ts, nonce, length, body_sha):
        return "\n".join(("basht-docs-v1", method, target, ts, nonce, length, body_sha)).encode("utf-8")

    def mac(self, data):
        return hmac.new(self.key, data, hashlib.sha256)

    def verify(self, method, target, header, length, body_sha):
        """-> nonce (str) when the request is authentic and fresh, else None. Without a token configured (tests only): every request passes."""
        if self.key is None:
            return ""
        m = AUTH_RE.fullmatch(header or "")
        if not m:
            return None
        ts, nonce, mac = m.groups()
        if abs(time.time() - int(ts)) > AUTH_SKEW_S:
            return None
        want = self.mac(self.canonical(method, target, ts, nonce, length, body_sha)).hexdigest()
        if not hmac.compare_digest(want, mac):
            return None
        now = time.time()
        with self.lock:                  # only AUTHENTIC requests reach the nonce store: unauthenticated traffic cannot fill it
            if nonce in self.seen:
                return None
            if len(self.seen) >= NONCE_MAX:
                for k in [k for k, t in self.seen.items() if now - t > NONCE_TTL_S]:
                    del self.seen[k]
                if len(self.seen) >= NONCE_MAX:
                    return None
            self.seen[nonce] = now
        return nonce

    def sign_response(self, nonce, sha_hex):
        if self.key is None:
            return ZERO_MAC
        return self.mac(("basht-docs-v1-resp\n%s\n%s" % (nonce, sha_hex)).encode("utf-8")).digest()


# ---------------------------------------------------------------------------------------------------- executors
class LocalExec:
    """Lab / CI without root: the job runs in this process's uid (see executor.py)."""

    def __init__(self, cfg):
        self.cfg = cfg

    def run(self, job, cancel):
        return executor.run_job(self.cfg, job, cancel)


class RemoteExec:
    """Container: the job is run by the root launcher on the other end of a private socket pair (JSON line out, JSON line + bytes back)."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _line(self, timeout=None):
        while b"\n" not in self.buf:
            if len(self.buf) > 65536:
                raise OSError("launcher framing")
            self.sock.settimeout(timeout)
            b = self.sock.recv(65536)
            if not b:
                raise OSError("launcher gone")
            self.buf += b
        line, self.buf = self.buf.split(b"\n", 1)
        return line

    def run(self, job, cancel):
        try:
            self.sock.settimeout(10)
            self.sock.sendall(json.dumps({"op": "run", "job": job}).encode("utf-8") + b"\n")
            cancelled = False
            while True:
                r, _, _ = select.select([self.sock], [], [], 0.5)
                if r:
                    break
                if not cancelled and cancel():
                    self.sock.sendall(b'{"op":"cancel"}\n')
                    cancelled = True
            head = json.loads(self._line(60).decode("utf-8"))
            n = int(head["n"])
            if not 0 <= n <= executor.STDOUT_MAX:
                raise OSError("launcher framing")
            while len(self.buf) < n:
                self.sock.settimeout(60)
                b = self.sock.recv(1 << 16)
                if not b:
                    raise OSError("launcher gone")
                self.buf += b
            out, self.buf = self.buf[:n], self.buf[n:]
            return (out if head.get("why") is None else None), head.get("why")
        except (OSError, ValueError, KeyError):
            log("launcher connection lost: exiting so the container restarts")
            os._exit(3)


# ---------------------------------------------------------------------------------------------------- helpers
def rm_tree(path):
    executor.rm_tree(path)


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
    if os.path.islink(out) or root != os.path.join(os.path.realpath(os.path.dirname(out)), os.path.basename(out)):
        return None                                    # the job controls `out`: a link there would point this process at files it can read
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


def refusal(error, reason, kind):
    return {"ok": False, "error": error, "reason": reason, "meta": {"kind": kind, "truncated": False, "warnings": []}}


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

    def authenticate(self, method, length, body_sha):
        """-> nonce, or None after answering 401 (nothing about WHY is revealed; the body, if any, is not read)."""
        nonce = CTX["auth"].verify(method, self.path, self.headers.get("X-Docs-Auth", ""), length, body_sha)
        if nonce is None:
            log("auth_failed")
            self.fail(401, "unauthorized")
        return nonce

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        self.headers_done()
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/healthz", "/setup/healthz"):       # the second name is the repo-root railway.toml's healthcheck path
            ok = os.path.isfile(CTX["extractor"]) and os.access(CTX["python"], os.X_OK)
            return self.send_json(200 if ok else 503, {"ok": ok})
        nonce = self.authenticate("GET", "0", "")
        if nonce is None:
            return
        if path == "/probe":
            return self.probe(nonce)
        self.fail(404, "not_found")

    def probe(self, nonce):
        with _probe_lock:
            c = _probe_cache
            if c["value"] is not None and time.time() - c["at"] < PROBE_TTL_S:
                return self.send_signed_json(200, c["value"], nonce)
        if not _slot.acquire(blocking=False):
            return self.fail(503, "busy", {"Retry-After": "5"})
        req = None
        try:
            req = self.new_req_dir()
            out, why = CTX["exec"].run({"op": "probe", "dir": os.path.basename(req)}, lambda: peer_gone(self.connection))
            r = None
            if out is not None:
                try:
                    r = json.loads(out.decode("utf-8"))
                except ValueError:
                    r = None
            if not isinstance(r, dict):
                return self.fail(503, "engine_unavailable")
            r["separation"] = CTX["separation"]
            with _probe_lock:
                _probe_cache.update(at=time.time(), value=r)
            self.send_signed_json(200, r, nonce)
        finally:
            if req:
                rm_tree(req)
            _slot.release()

    def send_signed_json(self, code, obj, nonce):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        mac = CTX["auth"].sign_response(nonce, hashlib.sha256(body).hexdigest()).hex()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Docs-Mac", mac)
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------------ POST /extract, /validate
    def new_req_dir(self):
        os.makedirs(REQ_ROOT, mode=0o711, exist_ok=True)
        req = os.path.join(REQ_ROOT, "r-" + secrets.token_hex(8))
        os.mkdir(req, 0o700)
        return req

    def parse_query(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path not in ("/extract", "/validate"):
            return None, "not_found"
        try:
            q = urllib.parse.parse_qs(u.query, keep_blank_values=True, strict_parsing=bool(u.query), errors="strict")
        except (ValueError, UnicodeError):
            return None, "bad_request"
        allowed = {"kind", "cursor", "sheet", "pages", "render", "ocr", "max_chars"} if u.path == "/extract" else {"kind", "spec_len"}
        if any(k not in allowed or len(v) != 1 for k, v in q.items()):
            return None, "bad_request"
        g = lambda k, d="": q[k][0] if k in q else d      # noqa: E731
        job = {"op": u.path[1:], "kind": g("kind")}
        if u.path == "/validate":
            sl = g("spec_len", "")
            if job["kind"] not in VALIDATE_KINDS or not re.fullmatch(r"[0-9]{1,6}", sl) or int(sl) > MAX_SPEC:
                return None, "bad_request"
            job["spec_len"] = int(sl)
            return job, None
        cursor, sheet, pages, render, ocr, mc = g("cursor"), g("sheet"), g("pages"), g("render"), g("ocr", "auto"), g("max_chars")
        job.update(cursor=cursor, sheet=sheet, pages=pages, render=render, ocr=ocr, max_chars=mc)
        try:                                              # the SAME validation the executor applies again before it runs anything
            executor.check_fields("extract", job)
        except ValueError:
            return None, "bad_request"
        return job, None

    def receive(self, dests, length, sha):
        """Write the body to `dests` = [(path, nbytes)...] in order (the last one takes the rest). Total deadline per read."""
        t_end = time.monotonic() + RECEIVE_DEADLINE_S
        left = length
        for i, (dest, nbytes) in enumerate(dests):
            want = left if i == len(dests) - 1 else min(nbytes, left)
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                while want > 0:
                    remaining = t_end - time.monotonic()
                    if remaining <= 0:
                        return False
                    self.connection.settimeout(min(SOCKET_IDLE_S, remaining))      # a single read can never outlast the total deadline
                    chunk = self.rfile.read1(min(CHUNK, want))
                    if not chunk:
                        return False
                    sha.update(chunk)
                    os.write(fd, chunk)
                    want -= len(chunk)
                    left -= len(chunk)
            finally:
                os.close(fd)
        return left == 0

    def do_POST(self):
        self.headers_done()
        cl = self.headers.get("Content-Length", "")
        claimed = self.headers.get("X-Docs-Body-Sha256", "")
        nonce = self.authenticate("POST", cl, claimed)        # before a slot is taken or a byte of the body is read
        if nonce is None:
            return
        job, err = self.parse_query()
        if err:
            return self.fail(404 if err == "not_found" else 400, err)
        # a second uploader is refused before its body is read (a 1 s grace covers a caller that sends its next request the moment it has read
        # the previous response); the refusal is delivered, then the rest of its upload is discarded for a few seconds.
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
            if not re.fullmatch(r"[0-9]{1,10}", cl or ""):
                return self.fail(411, "length_required")
            size = int(cl)
            if size > MAX_BODY:
                outcome = "too_large"
                return self.fail(413, "too_large")
            if CTX["auth"].key is not None and not SHA_RE.fullmatch(claimed):
                outcome = "bad_request"
                return self.fail(400, "bad_request")
            spec_len = job.get("spec_len", 0)
            if spec_len > size:
                return self.fail(400, "bad_request")
            req = self.new_req_dir()
            op, kind = job["op"], job["kind"]
            dests = []
            if op == "validate" and spec_len:
                dests.append((os.path.join(req, "spec.json"), spec_len))
            dests.append((os.path.join(req, executor.src_name(op, kind)), size - spec_len))
            sha = hashlib.sha256()
            try:
                ok = self.receive(dests, size, sha)
            except (OSError, socket.timeout):
                ok = False
            if not ok:
                outcome = "receive_failed"
                return self.fail(400, "receive_failed")
            if CTX["auth"].key is not None and not hmac.compare_digest(sha.hexdigest(), claimed):
                outcome = "bad_body"
                return self.fail(400, "bad_body")
            jd = dict(job, dir=os.path.basename(req), has_spec=bool(spec_len))
            jd.pop("spec_len", None)
            out, why = CTX["exec"].run(jd, lambda: peer_gone(self.connection))
            if why == "peer_gone":
                outcome = "peer_gone"
                return
            if op == "validate":
                self.finish_validate(out, why, kind, nonce)
                outcome = "validated"
                return
            result = None
            if why == "timeout":
                result = refusal("unsafe", "timeout", kind)
            elif out is not None:
                try:
                    result = json.loads(out.decode("utf-8"))
                except ValueError:
                    result = None
            if not isinstance(result, dict):
                result = refusal("engine_unavailable", "internal_error", kind)
            files = []
            if result.get("ok") is True:
                files = collect(result, os.path.join(req, "out"))
                if files is None:
                    result = refusal("engine_unavailable", "bad_output", kind)
                    files = []
                else:
                    result = relativise(result, os.path.join(req, "out"))
            self.send_frame(result, files, nonce)
            outcome = "ok" if result.get("ok") else str(result.get("error"))
        except (OSError, socket.timeout):
            pass                                    # client went away: nothing more to send; cleanup is in finally
        finally:
            if req:
                rm_tree(req)
            _slot.release()
            log("req=%s op=%s kind=%s size=%d outcome=%s ms=%d" % (os.path.basename(req or "-"), job.get("op"), job.get("kind"), size, outcome,
                                                                  int((time.monotonic() - t0) * 1000)))
        self.close_connection = True

    def finish_validate(self, out, why, kind, nonce):
        result = None
        if out is not None:
            try:
                result = json.loads(out.decode("utf-8"))
            except ValueError:
                result = None
        if why == "timeout":
            result = refusal("unsafe", "timeout", kind)
        if not (isinstance(result, dict) and (isinstance(result.get("checks"), list) or result.get("ok") is False)):
            result = refusal("engine_unavailable", "internal_error", kind)
        self.send_frame(result, [], nonce)

    def send_frame(self, result, files, nonce):
        header = dict(result)
        header["files"] = [{"name": n, "size": s} for n, _, s in files]
        hb = json.dumps(header, ensure_ascii=False).encode("utf-8")
        total = 4 + len(hb) + sum(s for _, _, s in files)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-basht-docs")
        self.send_header("Content-Length", str(total + 32))
        self.send_header("Connection", "close")
        self.end_headers()
        t_send = time.monotonic() + RESPONSE_DEADLINE_S
        self.connection.settimeout(SOCKET_IDLE_S)
        sha = hashlib.sha256()
        first = struct.pack(">I", len(hb)) + hb
        sha.update(first)
        self.wfile.write(first)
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
                    sha.update(b)
                    self.wfile.write(b)
                    left -= len(b)
            finally:
                os.close(fd)
        self.wfile.write(CTX["auth"].sign_response(nonce, sha.hexdigest()))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16
    allow_reuse_address = True

    _peers = {}
    _peers_lock = threading.Lock()

    def _peer_take(self, peer):
        with self._peers_lock:
            if self._peers.get(peer, 0) >= MAX_CONNECTIONS_PER_PEER:
                return False
            self._peers[peer] = self._peers.get(peer, 0) + 1
            return True

    def _peer_drop(self, peer):
        with self._peers_lock:
            n = self._peers.get(peer, 0) - 1
            if n > 0:
                self._peers[peer] = n
            else:
                self._peers.pop(peer, None)

    def process_request(self, request, client_address):
        peer = client_address[0]
        ok = self._peer_take(peer)
        if ok and not _conns.acquire(blocking=False):
            self._peer_drop(peer)
            ok = False
        if not ok:                                  # too many open connections (in total or from this peer): refuse before reading anything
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
            self._peer_drop(client_address[0])
            _conns.release()


class Server6(Server):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)     # Railway's private network is IPv6; keep IPv4 too
        super().server_bind()


def serve(auth, execu, extractor, python, separation):
    """Run the HTTP front (blocks). `execu` runs a job: a LocalExec (lab) or a RemoteExec (container, to the root launcher)."""
    CTX.update(auth=auth, exec=execu, extractor=extractor, python=python, separation=separation)
    set_not_dumpable()
    os.umask(0o077)
    os.makedirs(REQ_ROOT, mode=0o711, exist_ok=True)
    n = sweep(None)
    if n:
        log("start-up sweep removed %d leftover request dir(s)" % n)
    threading.Thread(target=sweeper, daemon=True).start()
    port = int(os.environ.get("PORT") or "8080")
    bind = os.environ.get("DOCS_BIND") or "::"
    try:
        srv = (Server6 if ":" in bind else Server)((bind, port), Handler)
    except OSError as e:
        if bind != "::":
            raise
        log("IPv6 unavailable (%s): binding IPv4 0.0.0.0" % e.strerror)
        srv = Server(("0.0.0.0", port), Handler)
    signal.signal(signal.SIGTERM, lambda *a: threading.Thread(target=srv.shutdown, daemon=True).start())
    log("listening on [%s]:%d auth=%s" % (bind, port, "on" if auth.key else "OFF (tests only)"))
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


def front_main(fd):
    """The container's front process (started by launcher.py as the unprivileged front uid): its configuration, including the token, arrives
    on the inherited socket, never through the environment."""
    sock = socket.socket(fileno=fd)
    rx = RemoteExec(sock)
    try:
        hello = json.loads(rx._line(30).decode("utf-8"))
    except (OSError, ValueError):
        return 2
    token = hello.get("token") or ""
    if not token:                                     # split mode never runs without authentication (the lab switch is the single-process mode)
        return 2
    return serve(Auth(token), rx, hello.get("extractor", ""), hello.get("python", ""), hello.get("separation"))


def main(argv):
    if len(argv) == 2 and argv[0] == "--front" and argv[1].isdigit():
        return front_main(int(argv[1]))
    import launcher                                   # the supervisor: root in the container, or the unprivileged single-process lab mode
    return launcher.main(sys.modules[__name__])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
