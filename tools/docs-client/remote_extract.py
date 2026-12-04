#!/usr/bin/env python3
"""Engine-side client of the private basht-docs service. Same command line and the same JSON result as tools/office/safe_extract.py,
so every caller (the Node extractor, `basht-extract`, the office-documents skill) changes only WHICH script it runs.

The engine never parses a document: this client sends the raw bytes to the service named by BASHT_DOCS_URL (Railway private network,
e.g. http://basht-docs.railway.internal:8080), receives the derivative text / CSVs / profile / page images, and writes them into --out
exactly where safe_extract.py would have. It never falls back to local parsing: no URL, no answer, a malformed answer = engine_unavailable.

Standard library only; stdout of the CLI is one JSON object, as before.
"""
import argparse
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import stat
import struct
import sys
import tempfile
import time
import urllib.parse

VERSION = "1.1.0"
KINDS = ("pdf", "docx", "xlsx", "pptx", "xls", "txt", "md", "csv", "json")
MAX_INPUT = 15_000_000
MAX_HEADER = 1 << 20
MAX_RESPONSE = 96 * 1024 * 1024
CONNECT_TIMEOUT_S = 10.0
CALL_TIMEOUT_S = 135.0                    # the service kills a stuck extraction at 120 s and answers
VALIDATE_TIMEOUT_S = 190.0                # a validation includes its own extraction (the service stops it at 170 s)
MAX_SPEC = 256 * 1024
TOKEN_RE = re.compile(r"[\x21-\x7e]{32,256}")
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,80}(/[A-Za-z0-9._-]{1,80}){0,2}")      # always used with fullmatch (a trailing newline never passes)
MAX_FILES = 400                                  # the extractor allows 200 sheets: one csv each + derivative + profile + page renders


def good_name(n):
    return isinstance(n, str) and NAME_RE.fullmatch(n) is not None and not any(c in (".", "..") for c in n.split("/"))
MARK = ".basht-extract"
CODES = ("empty", "too_large", "unsupported_type", "macro_rejected", "encrypted", "corrupt", "unsafe", "busy", "bad_cursor",
         "engine_unavailable")
QUARANTINE_CODES = {"macro_rejected", "encrypted", "corrupt", "unsafe", "unsupported_type", "too_large", "empty"}


class Fail(Exception):
    def __init__(self, error, reason):
        super().__init__(reason)
        self.error, self.reason = error, reason


def empty_meta(kind):
    return {"kind": kind if kind in KINDS else "unknown", "truncated": False, "warnings": []}


def base_url():
    u = (os.environ.get("BASHT_DOCS_URL") or "").strip().rstrip("/")
    p = urllib.parse.urlsplit(u)
    if p.scheme not in ("http", "https") or not p.hostname or p.path not in ("", "/") or p.query or p.fragment or p.username:
        return None
    return p


def token_key():
    """The shared secret (env BASHT_DOCS_TOKEN). Without a usable one NOTHING is sent: the service would refuse it anyway and a request must never
    go out unauthenticated."""
    t = (os.environ.get("BASHT_DOCS_TOKEN") or "").strip()
    return t.encode("utf-8") if TOKEN_RE.fullmatch(t) else None


def sign(key, method, target, length, body_sha):
    """-> (X-Docs-Auth value, nonce). HMAC-SHA256 over method, target, time, nonce, length and body hash (docs/BASHT_DOCS_SERVICE.md)."""
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    mac = hmac.new(key, "\n".join(("basht-docs-v1", method, target, ts, nonce, str(length), body_sha)).encode("utf-8"), hashlib.sha256)
    return "v1:%s:%s:%s" % (ts, nonce, mac.hexdigest()), nonce


def response_mac(key, nonce, sha_hex):
    return hmac.new(key, ("basht-docs-v1-resp\n%s\n%s" % (nonce, sha_hex)).encode("utf-8"), hashlib.sha256).digest()


class Hashing:
    """Reads from a response and hashes everything it returns (the trailer is read from the raw response, so it is not part of the hash)."""
    def __init__(self, resp):
        self.resp, self.sha = resp, hashlib.sha256()

    def read(self, n=-1):
        b = self.resp.read(n)
        self.sha.update(b)
        return b


def connect(p, timeout):
    port = p.port or (443 if p.scheme == "https" else 80)
    cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
    return cls(p.hostname, port, timeout=timeout)


def read_exact(resp, n):
    buf = b""
    while len(buf) < n:
        b = resp.read(n - len(buf))
        if not b:
            raise Fail("engine_unavailable", "short_response")
        buf += b
    return buf


def open_input(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK)
    except OSError:
        raise Fail("unsupported_type", "unknown_format")        # missing, a symlink, a directory, unreadable (as safe_extract)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Fail("unsupported_type", "unknown_format")
    if st.st_size == 0:
        os.close(fd)
        raise Fail("empty", "empty_file")
    if st.st_size > MAX_INPUT:
        os.close(fd)
        raise Fail("too_large", "file_too_large")
    return fd, st.st_size


def sha256_fd(fd):
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        h.update(b)
    os.lseek(fd, 0, os.SEEK_SET)
    return h.hexdigest()


class FdBody:
    """File-like body for http.client: exactly `size` bytes from fd."""
    def __init__(self, fd, size):
        self.fd, self.left = fd, size

    def read(self, n=-1):
        if self.left <= 0:
            return b""
        b = os.read(self.fd, self.left if n is None or n < 0 else min(n, self.left))
        self.left -= len(b)
        return b


def quarantine(qdir, sha, code, reason, kind, size):
    if not qdir or not sha:
        return
    try:
        os.makedirs(qdir, mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(os.lstat(qdir).st_mode):
            return
        rec = {"v": 1, "error": code, "reason": reason, "kind": kind, "size": size, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        tmpname = os.path.join(qdir, ".%s.%d.tmp" % (sha, os.getpid()))
        fd = os.open(tmpname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(rec, fh)
        os.replace(tmpname, os.path.join(qdir, sha + ".json"))
    except OSError:
        pass


def stage_dir(out):
    out = os.path.abspath(out)
    parent = os.path.dirname(out)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    stage = tempfile.mkdtemp(prefix=os.path.basename(out) + ".tmp-", dir=parent)
    os.chmod(stage, 0o700)
    os.close(os.open(os.path.join(stage, MARK), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return out, stage


def commit_out(out, stage):
    if os.path.lexists(out):
        st = os.lstat(out)
        if stat.S_ISDIR(st.st_mode) and (os.path.exists(os.path.join(out, MARK)) or not os.listdir(out)):
            old = out + ".old-%d" % os.getpid()
            os.rename(out, old)
            shutil.rmtree(old, ignore_errors=True)
        else:
            shutil.rmtree(stage, ignore_errors=True)
            raise Fail("engine_unavailable", "internal_error")      # refuse to replace something we did not create
    os.rename(stage, out)


def build_query(a):
    q = [("kind", a.kind)]
    for key, val in (("cursor", getattr(a, "cursor", "")), ("sheet", getattr(a, "sheet", "")), ("pages", getattr(a, "pages", "")),
                     ("render", getattr(a, "render", "")), ("ocr", getattr(a, "ocr", "auto"))):
        if val:
            q.append((key, val))
    mc = getattr(a, "max_chars", None)
    if isinstance(mc, int) and mc > 0:
        q.append(("max_chars", str(mc)))
    return urllib.parse.urlencode(q, quote_via=urllib.parse.quote)


def receive(resp, out, key, nonce):
    """Read the framed response; write the files into a staging dir; return (header, out, stage). Everything is validated, and the response MAC
    (the service proves it holds the token, for THIS request) is checked BEFORE anything is committed. out=None: a frame without files."""
    hr = Hashing(resp)
    (hlen,) = struct.unpack(">I", read_exact(hr, 4))
    if hlen == 0 or hlen > MAX_HEADER:
        raise Fail("engine_unavailable", "bad_response")
    try:
        header = json.loads(read_exact(hr, hlen).decode("utf-8"))
    except Exception:
        raise Fail("engine_unavailable", "bad_response")
    if not isinstance(header, dict):
        raise Fail("engine_unavailable", "bad_response")
    files = header.get("files") if header.get("ok") is True or out is None else []
    if not isinstance(files, list) or len(files) > MAX_FILES or (out is None and files):
        raise Fail("engine_unavailable", "bad_response")
    total, names = 0, set()
    for f in files:
        if (not isinstance(f, dict) or not good_name(f.get("name")) or f["name"] in names
                or not isinstance(f.get("size"), int) or isinstance(f["size"], bool) or f["size"] < 0):
            raise Fail("engine_unavailable", "bad_response")
        names.add(f["name"])
        total += f["size"]
        if total > MAX_RESPONSE:
            raise Fail("engine_unavailable", "bad_response")
    stage = None
    if out is not None:
        out, stage = stage_dir(out)
    try:
        for f in files:
            dst = os.path.join(stage, f["name"])
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                left = f["size"]
                while left > 0:
                    b = hr.read(min(1 << 16, left))
                    if not b:
                        raise Fail("engine_unavailable", "short_response")
                    os.write(fd, b)
                    left -= len(b)
            finally:
                os.close(fd)
        trailer = read_exact(resp, 32)
        if resp.read(1):
            raise Fail("engine_unavailable", "bad_response")        # trailing bytes: the frame lied
        if not hmac.compare_digest(trailer, response_mac(key, nonce, hr.sha.hexdigest())):
            raise Fail("engine_unavailable", "docs_response_unauthenticated")
    except BaseException:
        if stage:
            shutil.rmtree(stage, ignore_errors=True)
        raise
    return header, out, stage


def post_body(conn, size, chunks):
    try:
        for b in chunks:
            conn.sock.sendall(b)
    except OSError:
        pass                           # the service may refuse (busy / 401) and close before it has read the body: its answer is still readable


def fd_chunks(fd, size):
    body = FdBody(fd, size)
    while True:
        b = body.read(1 << 16)
        if not b:
            return
        yield b


def call(p, key, target, size, body_sha, chunks, timeout):
    """One signed POST. -> (conn, resp, nonce). Raises Fail('engine_unavailable', ...) when the service cannot be reached."""
    auth, nonce = sign(key, "POST", target, size, body_sha)
    try:
        conn = connect(p, CONNECT_TIMEOUT_S)
        conn.connect()
        conn.sock.settimeout(timeout)
        conn.putrequest("POST", target, skip_accept_encoding=True)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(size))
        conn.putheader("X-Docs-Body-Sha256", body_sha)
        conn.putheader("X-Docs-Auth", auth)
        conn.endheaders()
        post_body(conn, size, chunks)
        return conn, conn.getresponse(), nonce
    except (OSError, http.client.HTTPException):
        raise Fail("engine_unavailable", "docs_unreachable")


def check_status(resp):
    if resp.status == 503:
        raise Fail("busy", "busy")
    if resp.status == 401:
        raise Fail("engine_unavailable", "docs_auth_failed")
    if resp.status != 200 or not (resp.getheader("Content-Type") or "").startswith("application/x-basht-docs"):
        raise Fail("engine_unavailable", "docs_error")


def extract(a):
    """One extraction; when the service is busy, retry for up to --wait-lock seconds (the callers' flag from the local layout, max 60)."""
    wait = max(0.0, min(60.0, float(getattr(a, "wait_lock", 0.0) or 0.0)))
    t_end = time.monotonic() + wait
    while True:
        r = extract_once(a)
        if r.get("error") != "busy" or time.monotonic() + 2.0 >= t_end:
            return r
        time.sleep(2.0)


def extract_once(a):
    t0 = time.monotonic()
    kind = a.kind
    res = {"ok": False, "meta": empty_meta(kind), "sha256": None}
    fd = None
    size = 0
    stage = None
    try:
        if kind not in KINDS:
            raise Fail("unsupported_type", "kind_not_allowed")
        p = base_url()
        if p is None:
            raise Fail("engine_unavailable", "docs_service_not_configured")
        fd, size = open_input(a.input)                      # a bad INPUT is reported as safe_extract would, before anything about the service
        res["sha256"] = sha256_fd(fd)
        key = token_key()
        if key is None:
            raise Fail("engine_unavailable", "docs_auth_not_configured")
        conn, resp, nonce = call(p, key, "/extract?" + build_query(a), size, res["sha256"], fd_chunks(fd, size), CALL_TIMEOUT_S)
        try:
            check_status(resp)
            try:
                header, out, stage = receive(resp, a.out or tempfile.mkdtemp(prefix="basht-office-"), key, nonce)
            except (OSError, http.client.HTTPException):
                raise Fail("engine_unavailable", "docs_unreachable")
        finally:
            conn.close()
        if header.get("sha256") not in (None, res["sha256"]):
            raise Fail("engine_unavailable", "bad_response")
        if header.get("ok") is not True:
            err = header.get("error")
            shutil.rmtree(stage, ignore_errors=True)
            stage = None
            res.update(ok=False, error=err if err in CODES else "engine_unavailable",
                       reason=header.get("reason") if isinstance(header.get("reason"), str) else "internal_error")
            if isinstance(header.get("meta"), dict):
                res["meta"] = header["meta"]
            if res["error"] in QUARANTINE_CODES:
                quarantine(getattr(a, "quarantine", ""), res["sha256"], res["error"], res["reason"], kind, size)
            if isinstance(header.get("stats"), dict):
                res["stats"] = header["stats"]
            return res
        sent = {f["name"] for f in header.get("files") or []}
        refs = [header.get("derivativePath"), header.get("profilePath")] + list(header.get("csvPaths") or []) + list(header.get("rendered") or [])
        if any(r and r not in sent for r in refs):
            raise Fail("engine_unavailable", "bad_response")
        def rebase(rel):
            return os.path.join(out, rel) if isinstance(rel, str) and rel else None
        for key in ("derivativePath", "profilePath"):
            if header.get(key) and not good_name(header[key]):
                raise Fail("engine_unavailable", "bad_response")
        dp = header.get("derivativePath")
        if dp is None:
            if not header.get("rendered"):                  # an image-only (--render) result has no text derivative; anything else must
                raise Fail("engine_unavailable", "bad_response")
        elif not os.path.isfile(os.path.join(stage, dp)):
            raise Fail("engine_unavailable", "bad_response")
        for key in ("csvPaths", "rendered"):
            for rel in header.get(key) or []:
                if not good_name(rel) or not os.path.isfile(os.path.join(stage, rel)):
                    raise Fail("engine_unavailable", "bad_response")
        commit_out(out, stage)
        stage = None
        res.update(ok=True, meta=header.get("meta") if isinstance(header.get("meta"), dict) else empty_meta(kind),
                   derivativePath=rebase(header.get("derivativePath")),
                   csvPaths=[rebase(x) for x in header.get("csvPaths") or []],
                   profilePath=rebase(header.get("profilePath")),
                   rendered=[rebase(x) for x in header.get("rendered") or []],
                   sandbox=header.get("sandbox") if isinstance(header.get("sandbox"), dict) else None)
        if isinstance(header.get("stats"), dict):
            res["stats"] = header["stats"]
        return res
    except Fail as e:
        res.update(ok=False, error=e.error, reason=e.reason)
        if e.error in QUARANTINE_CODES and res.get("sha256"):
            quarantine(getattr(a, "quarantine", ""), res["sha256"], e.error, e.reason, kind, size)
        return res
    except Exception:
        res.update(ok=False, error="engine_unavailable", reason="internal_error")
        return res
    finally:
        if stage:
            shutil.rmtree(stage, ignore_errors=True)
        if fd is not None:
            os.close(fd)
        res.setdefault("stats", {})
        res["stats"].setdefault("client_s", round(time.monotonic() - t0, 3))


def probe():
    info = {"version": VERSION, "python": False, "imports": False, "ocr": False, "langs": [], "remote": True, "auth": False}
    p, key = base_url(), token_key()
    if p is None:
        return info
    if key is None:
        info["reason"] = "docs_auth_not_configured"
        return info
    auth, nonce = sign(key, "GET", "/probe", 0, "")
    try:
        conn = connect(p, CONNECT_TIMEOUT_S)
        try:
            conn.connect()
            conn.sock.settimeout(100.0)
            conn.putrequest("GET", "/probe", skip_accept_encoding=True)
            conn.putheader("X-Docs-Auth", auth)
            conn.endheaders()
            r = conn.getresponse()
            raw = r.read(MAX_HEADER + 1)
        finally:
            conn.close()
        if r.status != 200 or len(raw) > MAX_HEADER:
            info["reason"] = "docs_auth_failed" if r.status == 401 else "docs_error"
            return info
        mac = (r.getheader("X-Docs-Mac") or "").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", mac) or not hmac.compare_digest(bytes.fromhex(mac), response_mac(key, nonce, hashlib.sha256(raw).hexdigest())):
            info["reason"] = "docs_response_unauthenticated"
            return info
        d = json.loads(raw.decode("utf-8"))
    except (OSError, http.client.HTTPException, ValueError):
        return info
    if isinstance(d, dict):
        info["auth"] = True
        info.update({k: d.get(k) for k in ("python", "imports", "ocr", "langs", "sandbox", "separation") if k in d})
    return info


def validate(a):
    """validate_output.py's content checks, run INSIDE the service on a copy of the file (same script, --in-service). -> {ok, checks[]} or a refusal.
    Never validated locally: the reading of the file (zip, openpyxl, python-docx, the extractor) is parsing and happens only there."""
    wait = max(0.0, min(60.0, float(getattr(a, "wait_lock", 0.0) or 0.0)))
    t_end = time.monotonic() + wait
    while True:
        r = validate_once(a)
        if r.get("error") != "busy" or time.monotonic() + 2.0 >= t_end:
            return r
        time.sleep(2.0)


def validate_once(a):
    fd = None
    try:
        if a.kind not in ("xlsx", "docx", "pptx", "pdf", "csv", "md"):
            raise Fail("unsupported_type", "kind_not_allowed")
        p = base_url()
        if p is None:
            raise Fail("engine_unavailable", "docs_service_not_configured")
        spec = b""
        if a.spec:
            try:
                with open(a.spec, "rb") as fh:
                    spec = fh.read(MAX_SPEC + 1)
            except OSError:
                raise Fail("unsupported_type", "spec_unreadable")
            if len(spec) > MAX_SPEC:
                raise Fail("too_large", "spec_too_large")
        fd, size = open_input(a.input)
        h = hashlib.sha256(spec)
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
        os.lseek(fd, 0, os.SEEK_SET)
        key = token_key()
        if key is None:
            raise Fail("engine_unavailable", "docs_auth_not_configured")
        total = len(spec) + size
        if total > MAX_INPUT:
            raise Fail("too_large", "file_too_large")

        def chunks():
            if spec:
                yield spec
            yield from fd_chunks(fd, size)
        target = "/validate?" + urllib.parse.urlencode([("kind", a.kind), ("spec_len", str(len(spec)))])
        conn, resp, nonce = call(p, key, target, total, h.hexdigest(), chunks(), VALIDATE_TIMEOUT_S)
        try:
            check_status(resp)
            try:
                header, _out, _stage = receive(resp, None, key, nonce)
            except (OSError, http.client.HTTPException):
                raise Fail("engine_unavailable", "docs_unreachable")
        finally:
            conn.close()
        verdict = validate_verdict(header)
        if verdict is not None:
            return verdict
        err = header.get("error")
        return {"ok": False, "error": err if err in CODES else "engine_unavailable", "reason": header.get("reason") if isinstance(header.get("reason"), str) else "internal_error"}
    except Fail as e:
        return {"ok": False, "error": e.error, "reason": e.reason}
    except Exception:
        return {"ok": False, "error": "engine_unavailable", "reason": "internal_error"}
    finally:
        if fd is not None:
            os.close(fd)


def validate_verdict(header):
    """The service's /validate answer as {"ok", "checks"}, or None when it is not a complete verdict. An empty or partial verdict (`all([])` is True)
    is never a pass: validate_output always reports the extractor read, or a broken zip."""
    checks = header.get("checks") if isinstance(header, dict) else None
    if isinstance(checks, list) and all(isinstance(c, dict) and isinstance(c.get("check"), str) and isinstance(c.get("ok"), bool) for c in checks) \
            and header.get("ok") in (True, False) \
            and any(c["check"] == "extractor_reads_it" or (c["check"] == "zip_integrity" and not c["ok"]) for c in checks):
        return {"ok": header["ok"] and all(c["ok"] for c in checks), "checks": [
            {"check": c["check"][:60], "ok": c["ok"], "detail": str(c.get("detail", ""))[:300]} for c in checks[:60]]}
    return None


def main(argv):
    os.umask(0o077)
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("input", nargs="?")
    ap.add_argument("--kind", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--cursor", default="")
    ap.add_argument("--quarantine", default="")
    ap.add_argument("--python", default="")                 # accepted for safe_extract compatibility; there is no local worker
    ap.add_argument("--max-chars", type=int, default=0)
    ap.add_argument("--ocr", choices=("auto", "off"), default="auto")
    ap.add_argument("--render", default="")
    ap.add_argument("--pages", default="")
    ap.add_argument("--sheet", default="")
    ap.add_argument("--lock", default="")                   # ignored: the service serialises extractions
    ap.add_argument("--wait-lock", type=float, default=0.0)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--validate", action="store_true")      # run validate_output's content checks inside the service (with --spec for the spec file)
    ap.add_argument("--spec", default="")
    a = ap.parse_args(argv)
    if a.probe:
        print(json.dumps(probe()))
        return 0
    if not a.input or not a.kind:
        ap.print_usage(sys.stderr)
        return 2
    if a.validate:
        r = validate(a)
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r.get("ok") else 1
    print(json.dumps(extract(a), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
