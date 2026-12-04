#!/usr/bin/env python3
"""basht-docs: runs ONE job (extract, probe or validate) as a separate, unprivileged, network-less process group.

This module contains no parser. It starts the EXISTING extractor (tools/office/safe_extract.py, unchanged) or the EXISTING
skills/basht-office-documents/scripts/validate_output.py (unchanged logic, run with --in-service) and nothing else.

Two layouts use the same code:
  * container (the image): the launcher (root, tiny) calls run_job(); the job runs as PARSE_UID, the HTTP front (which holds the
    authentication secret) runs as FRONT_UID. The parse uid cannot read, signal or trace the front, and cannot open a socket;
  * lab / CI without root (DOCS_ALLOW_UNPRIVILEGED=1): the front calls run_job() itself and no uid is switched (parse_uid is None).

What every job process (the extractor parent, its worker, validate_output and anything they start) gets, before exec:
  uid/gid PARSE_UID with no supplementary groups · an empty environment of our own making · rlimits · no_new_privs · a seccomp filter that
  denies socket/connect/bind/listen/accept/sendto/... (no network, no unix sockets, so no way to reach the front or another service),
  ptrace/process_vm_*/io_uring/bpf/unshare/setns · a parent-death signal · its own session.
After the job (any outcome): its process group is killed, then EVERY process of PARSE_UID is killed, then the request directory is
handed back to FRONT_UID (links/specials removed, modes reset) and anything PARSE_UID left in /tmp, /var/tmp, /dev/shm is removed.
"""
import ctypes
import json
import os
import re
import resource
import select
import shutil
import signal
import stat
import struct
import subprocess
import time

KINDS = ("pdf", "docx", "xlsx", "pptx", "xls", "txt", "md", "csv", "json")
VALIDATE_KINDS = ("xlsx", "docx", "pptx", "pdf", "csv", "md")
STDOUT_MAX = 4 * 1024 * 1024
CURSOR_RE = re.compile(r"[A-Za-z0-9:._-]{0,40}")
RANGE_RE = re.compile(r"[0-9]{1,6}(-[0-9]{1,6})?")          # N or N-M, as the extractor's own parse_range accepts
REQ_DIR_RE = re.compile(r"r-[0-9a-f]{16}")
SCRATCH_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
EXTRACT_DEADLINE_S = 120.0
PROBE_DEADLINE_S = 90.0
VALIDATE_DEADLINE_S = 170.0

_libc = ctypes.CDLL(None, use_errno=True)

# ---------------------------------------------------------------------------------------------------- seccomp (group filter)
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_DENY = {
    # sockets of every kind, ptrace-class, IPC that outlives a job, kernel keyrings, namespaces / mounts / handles: none of it is needed to read a document
    "x86_64": dict(socket=41, connect=42, accept=43, sendto=44, recvfrom=45, sendmsg=46, recvmsg=47, bind=49, listen=50, socketpair=53,
                   ptrace=101, unshare=272, accept4=288, perf_event_open=298, recvmmsg=299, sendmmsg=307, setns=308,
                   process_vm_readv=310, process_vm_writev=311, bpf=321, userfaultfd=323, io_uring_setup=425, io_uring_enter=426,
                   io_uring_register=427,
                   shmget=29, shmat=30, shmctl=31, semget=64, semop=65, semctl=66, msgget=68, msgsnd=69, msgrcv=70, msgctl=71,
                   mount=165, umount2=166, pivot_root=155, chroot=161, semtimedop=220, mq_open=240, add_key=248, request_key=249, keyctl=250,
                   name_to_handle_at=303, open_by_handle_at=304, kcmp=312, open_tree=428, move_mount=429, fsopen=430, fsconfig=431,
                   fsmount=432, fspick=433, pidfd_getfd=438, process_madvise=440, mount_setattr=442),
    "aarch64": dict(socket=198, socketpair=199, bind=200, listen=201, accept=202, connect=203, sendto=206, recvfrom=207, sendmsg=211,
                    recvmsg=212, accept4=242, recvmmsg=243, sendmmsg=269, ptrace=117, process_vm_readv=270, process_vm_writev=271,
                    unshare=97, setns=268, bpf=280, perf_event_open=241, userfaultfd=282, io_uring_setup=425, io_uring_enter=426,
                    io_uring_register=427,
                    shmget=194, shmat=196, shmctl=195, semget=190, semop=193, semctl=191, msgget=186, msgsnd=189, msgrcv=188, msgctl=187,
                    mount=40, umount2=39, pivot_root=41, chroot=51, semtimedop=192, mq_open=180, add_key=217, request_key=218, keyctl=219,
                    name_to_handle_at=264, open_by_handle_at=265, kcmp=272, open_tree=428, move_mount=429, fsopen=430, fsconfig=431,
                    fsmount=432, fspick=433, pidfd_getfd=438, process_madvise=440, mount_setattr=442),
}
_CLONE = {"x86_64": 56, "aarch64": 220}
_CLONE3 = {"x86_64": 435, "aarch64": 435}                          # ENOSYS: glibc falls back to clone(), whose flags the filter can read
_CLONE_NEW = 0x7E020080                                            # NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWTIME
_BPF_LD_W_ABS, _BPF_JEQ_K, _BPF_JGE_K, _BPF_JSET_K, _BPF_RET_K = 0x20, 0x15, 0x35, 0x45, 0x06
_RET_ALLOW, _RET_KILL, _RET_EPERM, _RET_ENOSYS = 0x7FFF0000, 0x00000000, 0x00050001, 0x00050026


def _bpf(code, jt, jf, k):
    return struct.pack("=HBBI", code, jt, jf, k)


def build_filter():
    """Classic-BPF program: wrong architecture or x32 ABI -> kill; denied syscall -> EPERM; clone3 -> ENOSYS; clone with any CLONE_NEW* flag
    -> EPERM (no user/net/mount namespace for a job); everything else allowed. Jump targets are resolved by label."""
    import platform
    arch = platform.machine()
    if arch not in _AUDIT_ARCH:
        raise OSError("unsupported architecture for the group filter: %s" % arch)
    ins = []                                                       # (code, jt_label|int, jf_label|int, k, label_here)
    labels = {}

    def emit(code, jt=0, jf=0, k=0, label=None):
        if label:
            labels[label] = len(ins)
        ins.append([code, jt, jf, k])

    emit(_BPF_LD_W_ABS, k=4)                                       # seccomp_data.arch
    emit(_BPF_JEQ_K, 1, 0, _AUDIT_ARCH[arch])
    emit(_BPF_RET_K, k=_RET_KILL)
    emit(_BPF_LD_W_ABS, k=0)                                       # seccomp_data.nr
    if arch == "x86_64":                                           # x32 syscalls carry bit 30: they would dodge the list
        emit(_BPF_JGE_K, 0, 1, 0x40000000)
        emit(_BPF_RET_K, k=_RET_KILL)
    for nr in sorted(_DENY[arch].values()):
        emit(_BPF_JEQ_K, "eperm", 0, nr)
    emit(_BPF_JEQ_K, "enosys", 0, _CLONE3[arch])
    emit(_BPF_JEQ_K, "clone", 0, _CLONE[arch])
    emit(_BPF_RET_K, k=_RET_ALLOW)
    emit(_BPF_LD_W_ABS, k=16, label="clone")                       # seccomp_data.args[0] (low word, little endian) = clone flags
    emit(_BPF_JSET_K, "eperm", 0, _CLONE_NEW)
    emit(_BPF_RET_K, k=_RET_ALLOW)
    emit(_BPF_RET_K, k=_RET_ENOSYS, label="enosys")
    emit(_BPF_RET_K, k=_RET_EPERM, label="eperm")
    out = []
    for i, (code, jt, jf, k) in enumerate(ins):
        if isinstance(jt, str):
            jt = labels[jt] - i - 1
        if isinstance(jf, str):
            jf = labels[jf] - i - 1
        if not (0 <= jt <= 255 and 0 <= jf <= 255):
            raise OSError("seccomp jump out of range")
        out.append(_bpf(code, jt, jf, k))
    return b"".join(out), len(out)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


_FILTER_BYTES, _FILTER_LEN = build_filter()
_FILTER_BUF = ctypes.create_string_buffer(_FILTER_BYTES, len(_FILTER_BYTES))
_FPROG = _SockFprog(_FILTER_LEN, ctypes.cast(_FILTER_BUF, ctypes.c_void_p))


def install_group_filter():
    """no_new_privs + the filter. Irrevocable for this process and everything it ever starts. Raises (never silently skips)."""
    if _libc.prctl(38, 1, 0, 0, 0) != 0:                          # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
    if _libc.prctl(22, 2, ctypes.byref(_FPROG), 0, 0) != 0:       # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise OSError(ctypes.get_errno(), "seccomp filter install failed")


def _pdeathsig():
    _libc.prctl(1, signal.SIGKILL, 0, 0, 0)                       # PR_SET_PDEATHSIG


# ---------------------------------------------------------------------------------------------------- configuration
class Config:
    def __init__(self, *, extractor, python, req_root, required, validate_script, front_uid=None, parse_uid=None, kill_after=EXTRACT_DEADLINE_S,
                 test_env=None, netns=False):
        self.extractor, self.python, self.req_root, self.required = extractor, python, req_root, required
        self.validate_script = validate_script
        self.front_uid, self.parse_uid = front_uid, parse_uid     # parse_uid None = no uid switch (lab / CI)
        self.kill_after = kill_after
        self.test_env = test_env or {}                            # forwarded to the extractor ONLY in tests (DOCS_ALLOW_TEST_ENV=1)
        self.netns = netns


def src_name(op, kind):
    return "input.bin" if op == "extract" else "input.%s" % kind


def check_fields(op, job):
    """Pure validation of a job's option fields (the front applies it to a request, the executor applies it again to the job). -> fields dict."""
    f = {}
    if op == "extract":
        f = {k: str(job.get(k, "")) for k in ("kind", "cursor", "sheet", "pages", "render", "ocr", "max_chars")}
        f["ocr"] = f["ocr"] or "auto"
        if (f["kind"] not in KINDS or not CURSOR_RE.fullmatch(f["cursor"]) or f["ocr"] not in ("auto", "off")
                or len(f["sheet"]) > 31 or any(ord(c) < 32 or ord(c) == 127 for c in f["sheet"])
                or any(f[k] and not RANGE_RE.fullmatch(f[k]) for k in ("pages", "render"))
                or (f["max_chars"] and not re.fullmatch(r"[0-9]{1,6}", f["max_chars"]))):
            raise ValueError("fields")
    elif op == "validate":
        f = {"kind": str(job.get("kind", "")), "has_spec": job.get("has_spec") is True}
        if f["kind"] not in VALIDATE_KINDS:
            raise ValueError("fields")
    elif op != "probe":
        raise ValueError("job")
    return f


def check_job(cfg, job):
    """Strict validation of a job description (it comes from the front over a private socket, but is never trusted). -> (op, req, fields)."""
    if not isinstance(job, dict):
        raise ValueError("job")
    op, d = job.get("op"), job.get("dir")
    if op not in ("extract", "probe", "validate") or not isinstance(d, str) or not REQ_DIR_RE.fullmatch(d):
        raise ValueError("job")
    f = check_fields(op, job)
    req = os.path.join(cfg.req_root, d)
    st = os.lstat(req)
    if not stat.S_ISDIR(st.st_mode) or (cfg.front_uid is not None and st.st_uid != cfg.front_uid):
        raise ValueError("dir")
    return op, req, f


def child_env(cfg, req, op):
    env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin", "HOME": req, "TMPDIR": req,
           "OFFICE_REQUIRE_SANDBOX": cfg.required, "OFFICE_PYTHON": cfg.python}
    if op == "validate":
        env["BASHT_OFFICE_EXTRACTOR"] = cfg.extractor              # validate_output's own extractor step reads with the LOCAL extractor here
        env["OPENCLAW_WORKSPACE_DIR"] = req
        env["BASHT_DOCS_IN_SERVICE"] = "1"                         # validate_output.py honours --in-service only with this (never set on the engine)
    env.update(cfg.test_env)
    return env


# ---------------------------------------------------------------------------------------------------- uid hand-over / clean-up
_NOFOLLOW = os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK


def _own(name, dir_fd, uid, mode, want_dir=False, expect_uid=None, one_link=False):
    """chown + chmod a path WITHOUT ever following a link: open with O_NOFOLLOW, check what was actually opened, then use the descriptor.
    (This runs as root on names a less-privileged process could have swapped a moment ago.)"""
    flags = os.O_RDONLY | _NOFOLLOW | (os.O_DIRECTORY if want_dir else 0)
    fd = os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(name, flags)
    try:
        st = os.fstat(fd)
        if want_dir != stat.S_ISDIR(st.st_mode) or (not want_dir and not stat.S_ISREG(st.st_mode)):
            raise ValueError("unexpected entry")
        if one_link and st.st_nlink != 1:
            raise ValueError("hard link")
        if expect_uid is not None and st.st_uid != expect_uid:
            raise ValueError("unexpected owner")
        os.fchown(fd, uid, uid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def hand_over(cfg, req):
    """The request directory and what the front put in it (input file, spec) belong to the parse uid while the job runs."""
    if cfg.parse_uid is None:
        return
    rfd = os.open(req, os.O_RDONLY | _NOFOLLOW | os.O_DIRECTORY)
    try:
        st = os.fstat(rfd)
        if st.st_uid != cfg.front_uid:
            raise ValueError("unexpected owner")
        names = os.listdir(rfd)
        for name in names:
            _own(name, rfd, cfg.parse_uid, 0o600, expect_uid=cfg.front_uid, one_link=True)
        os.fchown(rfd, cfg.parse_uid, cfg.parse_uid)
        os.fchmod(rfd, 0o700)
    finally:
        os.close(rfd)


def sanitize_tree(path, uid, expect_uid=None):
    """After the job: everything under `path` belongs to `uid` (the front) again. Runs as root after every parse-uid task is gone (kill_parse_uid proves it); regular files must still belong to
    `expect_uid` (the job's uid) with one link, so an inode the job linked in from elsewhere (hard links are not protected on every host) is dropped.
    Symlinks are kept but never followed (the front refuses them); hard links, FIFOs, sockets and devices are removed."""
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fchown(fd, uid, uid)
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    seen = []                                                       # pass 1: look at everything BEFORE changing anything (removing one name of a
    for root, dirs, files in os.walk(path, topdown=True, followlinks=False):      # hard link would otherwise make the other look harmless)
        for name in dirs + files:
            p = os.path.join(root, name)
            try:
                seen.append((p, os.lstat(p)))
            except OSError:
                pass
    for p, st in seen:
        try:
            if stat.S_ISLNK(st.st_mode):
                os.lchown(p, uid, uid)
            elif stat.S_ISDIR(st.st_mode):
                _own(p, None, uid, 0o700, want_dir=True)
            elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                _own(p, None, uid, 0o600, expect_uid=expect_uid, one_link=True)
            else:
                os.unlink(p)
        except (OSError, ValueError):
            try:
                os.unlink(p)                                       # anything that does not pass is removed, never left behind
            except OSError:
                pass


def parse_uid_tasks(uid):
    """How many live (non-zombie) processes belong to `uid`."""
    n = 0
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            if os.stat("/proc/" + name).st_uid != uid:
                continue
            with open("/proc/%s/stat" % name, "rb") as fh:
                state = fh.read().rsplit(b")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue
        if state != b"Z":
            n += 1
    return n


def _kill_all_as(uid):
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            os.kill(-1, signal.SIGKILL)
        finally:
            os._exit(0)
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass


def kill_parse_uid(cfg):
    """Kill every process of the parse uid, whatever session or group it left to (a child that becomes that uid and sends kill(-1)), and repeat
    until /proc shows none left (a fork in flight survives one pass). -> True when no task of that uid remains."""
    if cfg.parse_uid is None:
        return True
    for _ in range(60):
        _kill_all_as(cfg.parse_uid)
        if parse_uid_tasks(cfg.parse_uid) == 0:
            return True
        time.sleep(0.05)
    return False


def rm_tree(path):
    """Remove a directory tree even when sub-directories were made unreadable (mode 000 / 500) by a job."""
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


def purge_scratch(cfg):
    if cfg.parse_uid is None:
        return
    for base in SCRATCH_DIRS:
        try:
            entries = list(os.scandir(base))
        except OSError:
            continue
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
                if st.st_uid != cfg.parse_uid or os.path.realpath(e.path) == os.path.realpath(cfg.req_root):
                    continue
                if stat.S_ISDIR(st.st_mode):
                    shutil.rmtree(e.path, ignore_errors=True)
                else:
                    os.unlink(e.path)
            except OSError:
                pass


# ---------------------------------------------------------------------------------------------------- the job
def _preexec(cfg, limits):
    uid, netns = cfg.parse_uid, cfg.netns

    def apply():
        if netns:
            _libc.unshare(0x40000000)                              # CLONE_NEWNET: best effort, only used where the launcher proved it works
        for res, val in limits:
            resource.setrlimit(res, val)
        if uid is not None:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            resource.setrlimit(resource.RLIMIT_NPROC, (512, 512))   # a fork bomb of the parse uid stops here (the count is per uid)
        _pdeathsig()                                               # after setuid: a credential change clears it
        install_group_filter()                                     # raises -> the job does not start
    return apply


def _limits(op):
    inf = resource.RLIM_INFINITY
    lim = [(resource.RLIMIT_CORE, (0, 0)), (resource.RLIMIT_FSIZE, (256 << 20, 256 << 20)), (resource.RLIMIT_NOFILE, (1024, 1024))]
    if op == "validate":
        lim.append((resource.RLIMIT_AS, (1536 << 20, inf)))
    return lim


def _read_capped(p, cap, deadline, cancel):
    """Read the child's stdout up to `cap`, never waiting for a process that is not ours. -> (bytes|None, why)."""
    buf = b""
    fd = p.stdout.fileno()
    os.set_blocking(fd, False)
    while True:
        if time.monotonic() >= deadline:
            return None, "timeout"
        if cancel():
            return None, "peer_gone"
        r, _, _ = select.select([fd], [], [], 0.5)
        if not r:
            continue
        try:
            chunk = os.read(fd, 1 << 16)
        except BlockingIOError:
            continue
        except OSError:
            chunk = b""
        if not chunk:
            return buf, None
        buf += chunk
        if len(buf) > cap:
            return None, "overflow"


def run_job(cfg, job, cancel=lambda: False):
    """-> (stdout bytes | None, why). why: None, 'timeout', 'peer_gone', 'overflow', 'bad_job', 'spawn_failed'."""
    try:
        op, req, f = check_job(cfg, job)
    except (ValueError, OSError):
        return None, "bad_job"
    py = cfg.python
    if op == "probe":
        argv, deadline = [py, "-I", "-S", cfg.extractor, "--probe", "--python", py], PROBE_DEADLINE_S
    elif op == "extract":
        argv = [os.path.join(req, src_name(op, f["kind"])), "--kind", f["kind"], "--out", os.path.join(req, "out"),
                "--quarantine", os.path.join(req, "q"), "--python", py, "--wait-lock", "0", "--ocr", f["ocr"],
                "--lock", os.path.join(req, "lock")]
        for flag, key in (("--cursor", "cursor"), ("--sheet", "sheet"), ("--pages", "pages"), ("--render", "render"),
                          ("--max-chars", "max_chars")):
            if f[key]:
                argv.append("%s=%s" % (flag, f[key]))             # ONE argument: a value that starts with "-" is never read as a flag
        argv, deadline = [py, "-I", "-S", cfg.extractor] + argv, cfg.kill_after
    else:
        # NOT -S: validate_output runs under the office venv's site-packages (openpyxl, python-docx, python-pptx), exactly as its docstring says
        argv = [py, "-I", cfg.validate_script, os.path.join(req, src_name(op, f["kind"])), "--in-service"]
        if f["has_spec"]:
            argv += ["--spec=" + os.path.join(req, "spec.json")]
        deadline = min(VALIDATE_DEADLINE_S, cfg.kill_after + 50.0)
    try:
        hand_over(cfg, req)
    except (ValueError, OSError):
        return None, "bad_job"
    p = None
    result = (None, "spawn_failed")
    try:
        try:
            p = subprocess.Popen(argv, cwd=req, env=child_env(cfg, req, op), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                                 preexec_fn=_preexec(cfg, _limits(op)))
        except (OSError, subprocess.SubprocessError):
            return None, "spawn_failed"
        result = _read_capped(p, STDOUT_MAX, time.monotonic() + deadline, cancel)
    finally:
        if p is not None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                p.stdout.close()
            except OSError:
                pass
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        clean = kill_parse_uid(cfg)
        if cfg.parse_uid is not None and clean:
            try:
                sanitize_tree(req, cfg.front_uid, cfg.parse_uid)
            except OSError:
                pass
        purge_scratch(cfg)
    if not clean:                                                      # a task of the parse uid would not die: nothing it touched is handed back
        return None, "cleanup_failed"
    return result


# ---------------------------------------------------------------------------------------------------- self checks
def detect_netns():
    """Can this host give a job its own empty network namespace? (needs CAP_SYS_ADMIN; Railway containers normally lack it)"""
    pid = os.fork()
    if pid == 0:
        os._exit(0 if _libc.unshare(0x40000000) == 0 else 1)
    _, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


ISOLATION_PROBE = r"""
import json, os, socket, ctypes
r = {"uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups()}
def blocked(fn):
    try:
        fn(); return False
    except PermissionError:
        return True
    except OSError as e:
        return e.errno == 1
r["inet"] = blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
r["inet6"] = blocked(lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
r["unix"] = blocked(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
r["socketpair"] = blocked(lambda: socket.socketpair())
libc = ctypes.CDLL(None, use_errno=True)
r["ptrace"] = libc.ptrace(0, 0, 0, 0) == -1 and ctypes.get_errno() == 1        # PTRACE_TRACEME: allowed unless the filter denies it
r["nnp"] = libc.prctl(39, 0, 0, 0, 0) == 1
import platform
A = platform.machine() == "aarch64"
libc.syscall.restype = ctypes.c_long
def sysblocked(nr, *args):
    args = list(args) + [0] * (6 - len(args))
    rc = libc.syscall(nr, *[ctypes.c_long(a) for a in args])
    if rc != -1:
        return False, rc
    return ctypes.get_errno() == 1, rc
ok, rc = sysblocked(194 if A else 29, 0, 4096, 0o1600)                  # shmget(IPC_PRIVATE): an IPC object that would outlive the job
if not ok and rc >= 0:
    libc.syscall(ctypes.c_long(195 if A else 31), ctypes.c_long(rc), ctypes.c_long(0), ctypes.c_long(0))   # IPC_RMID
r["shm"] = ok
r["clone3"] = (libc.syscall(ctypes.c_long(435), ctypes.c_long(0), ctypes.c_long(0)) == -1 and ctypes.get_errno() == 38)   # ENOSYS from the filter (EINVAL otherwise)
r["clone_ns"] = sysblocked(220 if A else 56, 0x10000000 | 0x10000)[0]   # CLONE_NEWUSER|CLONE_THREAD is invalid for the kernel (EINVAL, no task made); the filter answers EPERM first
r["env"] = sorted(os.environ)
print(json.dumps(r))
"""


def isolation_report(cfg, req, code=None):
    """What a job process is actually allowed to do on this host: run a tiny probe through exactly the job spawn path."""
    p = subprocess.Popen([cfg.python, "-I", "-S", "-c", code or ISOLATION_PROBE], cwd=req, env=child_env(cfg, req, "probe"), stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                         preexec_fn=_preexec(cfg, _limits("probe")))
    try:
        out, _ = p.communicate(timeout=30)
        return json.loads(out.decode("utf-8"))
    except Exception:
        return None
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
