#!/usr/bin/env python3
"""basht-docs launcher: the small supervisor that gives the document parser a different identity than the HTTP front.

It contains no parser and no HTTP code. In the container it runs as root with a REDUCED capability set and does exactly this:
  1. validates the configuration (token present and long enough, ids, sandbox level) and refuses to start otherwise;
  2. prepares the request directory, removes leftovers of an earlier run, and reduces its own capabilities
     (CHOWN, DAC_OVERRIDE, FOWNER, KILL, SETUID, SETGID are all it keeps);
  3. PROVES the separation before serving anything: it runs a probe through exactly the job spawn path and refuses to start unless the job
     process is the parse uid with no groups, an empty environment, no_new_privs, a seccomp filter that denies inet / inet6 / unix sockets
     and ptrace, and it cannot open the front's or the launcher's /proc memory, signal them, or list the request root;
  4. starts the HTTP front as the FRONT uid (the process that holds the authentication token, as `server.py --front FD`);
  5. runs the jobs the front asks for over a private socket pair (executor.run_job: parse uid, no network, killed and cleaned afterwards).
The token reaches the front through that socket, never through an environment, a file or a command line, and it is never visible to a job.

Single mode (not root, DOCS_ALLOW_UNPRIVILEGED=1; lab and CI only): the front runs the executor itself in its own uid. The group seccomp filter and the
directory discipline still apply; the uid separation does not, and the service says so (`separation.mode` in /probe).
"""
import ctypes
import json
import os
import re
import resource
import select
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import executor  # noqa: E402

LEVELS = ("seccomp", "kernel")           # audit-hook-only is never an acceptable level for hostile documents here
TEST_ENV = ("BASHT_OFFICE_NO_KERNEL_SANDBOX", "BASHT_OFFICE_DEADLINE_S", "BASHT_OFFICE_DEBUG")   # forwarded ONLY when DOCS_ALLOW_TEST_ENV=1
FRONT_ENV = ("PORT", "DOCS_BIND", "DOCS_TMP_ROOT", "DOCS_RECEIVE_DEADLINE_S", "DOCS_HEADER_DEADLINE_S", "DOCS_RESPONSE_DEADLINE_S")
TOKEN_RE = re.compile(r"[\x21-\x7e]{32,256}")
PEER_OK_ENV = {"LANG", "LC_ALL", "LC_CTYPE", "PATH", "HOME", "TMPDIR", "OFFICE_REQUIRE_SANDBOX", "OFFICE_PYTHON"}
_libc = ctypes.CDLL(None, use_errno=True)

# capability numbers
CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_KILL, CAP_SETGID, CAP_SETUID = 0, 1, 3, 5, 6, 7
KEEP_CAPS = sum(1 << c for c in (CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_KILL, CAP_SETGID, CAP_SETUID))
_NR_CAPGET = {"x86_64": 125, "aarch64": 90}
_NR_CAPSET = {"x86_64": 126, "aarch64": 91}


def log(msg):
    sys.stderr.write("[docs-launcher] %s\n" % msg)
    sys.stderr.flush()


def die(msg, code=2):
    log("refusing to start: " + msg)
    return code


# ---------------------------------------------------------------------------------------------------- capabilities
def _caps():
    import platform
    nr = _NR_CAPGET[platform.machine()]
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    if _libc.syscall(nr, hdr, data) != 0:
        raise OSError(ctypes.get_errno(), "capget failed")
    return data[0] | (data[3] << 32), data[1] | (data[4] << 32)          # effective, permitted


def reduce_caps(keep):
    """Drop every capability but `keep` (those the process really has) from the bounding set and from effective/permitted/inheritable."""
    import platform
    _eff, perm = _caps()
    keep &= perm
    for cap in range(64):
        if keep & (1 << cap):
            continue
        if _libc.prctl(23, cap, 0, 0, 0) == 1:                              # PR_CAPBSET_READ: is it in the bounding set?
            _libc.prctl(24, cap, 0, 0, 0)                                   # PR_CAPBSET_DROP (needs CAP_SETPCAP, still held here)
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)(keep & 0xFFFFFFFF, keep & 0xFFFFFFFF, 0, keep >> 32, keep >> 32, 0)
    if _libc.syscall(_NR_CAPSET[platform.machine()], hdr, data) != 0:
        raise OSError(ctypes.get_errno(), "capset failed")
    return keep


# ---------------------------------------------------------------------------------------------------- configuration
def load(env):
    """-> (cfg dict, error). The launcher's own view of the environment; DOCS_TOKEN is removed from it by the caller."""
    c = {}
    c["extractor"] = env.get("DOCS_EXTRACTOR") or "/app/tools/office/safe_extract.py"
    c["python"] = env.get("OFFICE_PYTHON") or "/opt/basht-office/bin/python"
    c["validate_script"] = env.get("DOCS_VALIDATE_SCRIPT") or "/app/skills/basht-office-documents/scripts/validate_output.py"
    c["req_root"] = env.get("DOCS_TMP_ROOT") or "/tmp/basht-docs"
    c["required"] = (env.get("DOCS_REQUIRE_SANDBOX") or "seccomp").strip()
    if c["required"] not in LEVELS:
        return None, "DOCS_REQUIRE_SANDBOX must be one of %s (audit-hook-only is not acceptable for hostile documents)" % ", ".join(LEVELS)
    kill_after = executor.EXTRACT_DEADLINE_S
    try:                                                                    # tests may only LOWER the limit
        kill_after = max(1.0, min(kill_after, float(env.get("DOCS_KILL_AFTER_S", "inf"))))
    except ValueError:
        pass
    c["kill_after"] = kill_after
    c["test_env"] = {k: env[k] for k in TEST_ENV if k in env} if env.get("DOCS_ALLOW_TEST_ENV") == "1" else {}
    c["netns_wanted"] = env.get("DOCS_NETNS") == "1"
    ids = []
    for name, default in (("DOCS_FRONT_UID", "10001"), ("DOCS_PARSE_UID", "10002")):
        v = env.get(name) or default
        if not re.fullmatch(r"[0-9]{1,5}", v) or int(v) < 1000 or int(v) > 65533:
            return None, "%s must be a uid between 1000 and 65533" % name
        ids.append(int(v))
    if ids[0] == ids[1]:
        return None, "DOCS_FRONT_UID and DOCS_PARSE_UID must differ"
    c["front_uid"], c["parse_uid"] = ids
    c["front_env"] = {k: env[k] for k in FRONT_ENV if k in env}
    return c, None


def make_cfg(c, split, netns):
    return executor.Config(extractor=c["extractor"], python=c["python"], req_root=c["req_root"], required=c["required"],
                           validate_script=c["validate_script"], front_uid=c["front_uid"] if split else None,
                           parse_uid=c["parse_uid"] if split else None, kill_after=c["kill_after"], test_env=c["test_env"], netns=netns)


# ---------------------------------------------------------------------------------------------------- self checks
def peer_probe_code(pids, req_root):
    return r'''
import os, json
pids = %r
req_root = %r
r = {"open": [], "kill": [], "list": False}
for pid in pids:
    for name in ("mem", "environ", "maps"):
        try:
            os.close(os.open("/proc/%%d/%%s" %% (pid, name), os.O_RDONLY))
            r["open"].append([pid, name])
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        r["kill"].append(pid)
    except OSError:
        pass
try:
    os.listdir(req_root)
    r["list"] = True
except OSError:
    pass
print(json.dumps(r))
''' % (list(pids), req_root)


def scratch_dir(cfg):
    import secrets
    req = os.path.join(cfg.req_root, "r-" + secrets.token_hex(8))
    os.mkdir(req, 0o700)
    if cfg.parse_uid is not None:
        os.chown(req, cfg.parse_uid, cfg.parse_uid)
    return req


def verify_isolation(cfg, srv_pids):
    """-> list of problems (empty = the separation is effective on THIS host)."""
    problems = []
    req = scratch_dir(cfg)
    try:
        r = executor.isolation_report(cfg, req)
        if not isinstance(r, dict):
            return ["the isolation probe did not run"]
        if cfg.parse_uid is not None and (r.get("uid") != cfg.parse_uid or r.get("gid") != cfg.parse_uid or r.get("groups") != []):
            problems.append("job identity is not the parse uid without groups")
        for k, what in (("inet", "inet sockets"), ("inet6", "inet6 sockets"), ("unix", "unix sockets"), ("socketpair", "socketpair"),
                        ("ptrace", "ptrace"), ("nnp", "no_new_privs"), ("shm", "SysV IPC"), ("clone3", "clone3"),
                        ("clone_ns", "clone with new namespaces")):
            if r.get(k) is not True:
                problems.append("%s not blocked/enforced for a job" % what)
        extra = set(r.get("env") or []) - PEER_OK_ENV - set(getattr(cfg, "test_env", None) or {})    # test-only names exist only with DOCS_ALLOW_TEST_ENV=1
        if extra:
            problems.append("unexpected environment in a job: %s" % ",".join(sorted(extra)))
        if cfg.parse_uid is not None and srv_pids:
            pr = executor.isolation_report(cfg, req, peer_probe_code(srv_pids, cfg.req_root))
            if not isinstance(pr, dict):
                problems.append("the peer probe did not run")
            else:
                if pr.get("open"):
                    problems.append("a job can open the front's or launcher's /proc memory/environ/maps")
                if pr.get("kill"):
                    problems.append("a job can signal the front or the launcher")
                if pr.get("list"):
                    problems.append("a job can list the request root")
    finally:
        executor.rm_tree(req)
    return problems


# ---------------------------------------------------------------------------------------------------- split mode
def spawn_front(srv_path, front_uid, front_env):
    parent, child = socket.socketpair()
    fd = child.fileno()
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update(front_env)

    def drop():
        os.setgroups([])
        os.setgid(front_uid)
        os.setuid(front_uid)
        _libc.prctl(1, signal.SIGKILL, 0, 0, 0)                             # PR_SET_PDEATHSIG: the front never outlives the launcher
        _libc.prctl(38, 1, 0, 0, 0)                                         # no_new_privs
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    p = subprocess.Popen([sys.executable, "-I", "-S", srv_path, "--front", str(fd)], cwd="/", env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, close_fds=True, pass_fds=(fd,), preexec_fn=drop)
    child.close()
    return p, parent


def prepare_root(cfg):
    os.makedirs(cfg.req_root, mode=0o711, exist_ok=True)
    fd = os.open(cfg.req_root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fchown(fd, cfg.front_uid, cfg.front_uid)
        os.fchmod(fd, 0o711)
    finally:
        os.close(fd)
    n = 0
    for name in os.listdir(cfg.req_root):                                  # nothing is running: every leftover goes
        p = os.path.join(cfg.req_root, name)
        if os.path.isdir(p) and not os.path.islink(p):
            executor.rm_tree(p)
        else:
            os.unlink(p)
        n += 1
    executor.purge_scratch(cfg)
    return n


class Chan:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.dead = False

    def _fill(self, block):
        r, _, _ = select.select([self.sock], [], [], None if block else 0)
        if not r:
            return
        b = self.sock.recv(65536)
        if not b:
            self.dead = True
            return
        self.buf += b
        if len(self.buf) > 1 << 20:
            self.dead = True

    def line(self):
        """Next complete line (blocking), or None when the front is gone."""
        while b"\n" not in self.buf and not self.dead:
            self._fill(True)
        if b"\n" not in self.buf:
            return None
        ln, self.buf = self.buf.split(b"\n", 1)
        return ln

    def cancelled(self):
        """Non-blocking: has the front asked to cancel (or vanished)?"""
        self._fill(False)
        if self.dead:
            return True
        while b"\n" in self.buf:
            ln, rest = self.buf.split(b"\n", 1)
            try:
                if json.loads(ln.decode("utf-8")).get("op") == "cancel":
                    self.buf = rest
                    return True
            except (ValueError, AttributeError):
                pass
            self.buf = rest
        return False


def serve_jobs(sock, cfg, front, stop):
    ch = Chan(sock)
    while True:
        ln = ch.line()
        if ln is None:
            return front.poll() if front.poll() is not None else 3
        try:
            msg = json.loads(ln.decode("utf-8"))
        except (ValueError, UnicodeError):
            continue
        if not isinstance(msg, dict) or msg.get("op") != "run":
            continue
        out, why = executor.run_job(cfg, msg.get("job"), lambda: stop[0] or ch.cancelled())
        body = out or b""
        try:
            sock.sendall(json.dumps({"n": len(body), "why": why}).encode("utf-8") + b"\n" + body)
        except OSError:
            return 3
        if stop[0]:
            return 0


def split_main(srv, c, token):
    netns = False
    if c["netns_wanted"]:
        netns = executor.detect_netns()
        if not netns:
            return die("DOCS_NETNS=1 but this host does not allow a network namespace")
    keep = KEEP_CAPS | ((1 << 21) if netns else 0)                         # CAP_SYS_ADMIN only when a netns was asked for and proven
    try:
        kept = reduce_caps(keep)
    except OSError as e:
        return die("could not reduce capabilities: %s" % e)
    cfg = make_cfg(c, True, netns)
    try:
        n = prepare_root(cfg)
    except (OSError, ValueError) as e:
        return die("request root not usable: %s" % e)
    if n:
        log("start-up sweep removed %d leftover entr(y/ies)" % n)
    if not os.path.isfile(cfg.extractor) or not os.access(cfg.python, os.X_OK):
        return die("extractor or its python is missing")
    problems = verify_isolation(cfg, [])
    if problems:
        return die("job isolation is not effective on this host: " + "; ".join(problems))
    front, sock = spawn_front(os.path.join(HERE, "server.py"), cfg.front_uid, c["front_env"])
    stop = [False]

    def on_term(signum, frame):
        stop[0] = True
        try:
            os.kill(front.pid, signal.SIGTERM)
        except OSError:
            pass
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    problems = verify_isolation(cfg, [front.pid, os.getpid()])
    if problems:
        front.kill()
        return die("separation from the front is not effective: " + "; ".join(problems))
    separation = {"mode": "split", "frontUid": cfg.front_uid, "parseUid": cfg.parse_uid, "netns": netns, "filter": "seccomp-group",
                  "caps": "0x%x" % kept, "verified": True}
    hello = {"token": token or "", "extractor": cfg.extractor, "python": cfg.python, "separation": separation}
    try:
        sock.sendall(json.dumps(hello).encode("utf-8") + b"\n")
    except OSError:
        return die("front did not start")
    hello = None
    log("separation verified: front uid %d, parse uid %d, netns=%s, caps=0x%x, auth=%s" % (
        cfg.front_uid, cfg.parse_uid, netns, kept, "on" if token else "OFF"))
    code = serve_jobs(sock, cfg, front, stop)
    try:
        front.kill()
        front.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    executor.kill_parse_uid(cfg)
    log("exiting (%s)" % code)
    return code


# ---------------------------------------------------------------------------------------------------- single mode (lab / CI)
def single_main(srv, c, token):
    cfg = make_cfg(c, False, False)
    os.makedirs(cfg.req_root, mode=0o711, exist_ok=True)
    if not os.path.isfile(cfg.extractor) or not os.access(cfg.python, os.X_OK):
        return die("extractor or its python is missing")
    problems = verify_isolation(cfg, [])
    if problems:
        return die("job isolation is not effective on this host: " + "; ".join(problems))
    separation = {"mode": "single", "frontUid": os.getuid(), "parseUid": os.getuid(), "netns": False, "filter": "seccomp-group",
                  "caps": "n/a", "verified": True}
    return srv.serve(srv.Auth(token or None), srv.LocalExec(cfg), cfg.extractor, cfg.python, separation)


def main(srv=None):
    if srv is None:
        import server as srv
    env = os.environ
    token = env.pop("DOCS_TOKEN", "")                                      # out of the environment at once: nothing started later inherits it
    split = os.geteuid() == 0
    if not split and env.get("DOCS_ALLOW_UNPRIVILEGED") != "1":
        return die("must start as root (the launcher drops to separate front and parse uids); DOCS_ALLOW_UNPRIVILEGED=1 is for lab/CI only")
    no_auth = env.get("DOCS_ALLOW_NO_AUTH") == "1" and not split
    if not no_auth and not TOKEN_RE.fullmatch(token):
        return die("DOCS_TOKEN is missing or weak (32-256 printable characters, no whitespace); "
                   "DOCS_ALLOW_NO_AUTH=1 is accepted only together with DOCS_ALLOW_UNPRIVILEGED=1")
    if no_auth:
        token = ""
    c, err = load(env)
    if err:
        return die(err)
    srv.set_not_dumpable()
    os.umask(0o077)
    return split_main(srv, c, token) if split else single_main(srv, c, token)


if __name__ == "__main__":
    sys.exit(main())
