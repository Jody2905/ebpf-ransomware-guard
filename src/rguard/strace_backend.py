"""A slower stand-in for the eBPF sensor, built on strace.

It produces the same Events, but only for one command and its children, and it slows them down a
lot (every system call stops the process). It exists so the pipeline can be tested on machines
where eBPF isn't available, and so the detector can be developed without root. Timing results
from it are not meaningful; detection counts are.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Iterator

from .events import O_CREAT, O_TRUNC, Enricher, Event

CALLS = "openat,creat,write,pwrite64,close,rename,renameat,renameat2,unlink,unlinkat,clone,clone3,fork,vfork,execve"
LINE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(\w+)\((.*)\)\s+=\s+(-?\d+)(?:<([^>]*)>)?")
STRINGS = re.compile(r'"((?:[^"\\]|\\.)*)"')
DIRFD = re.compile(r"(?:AT_FDCWD|\d+)<([^>]*)>")
FLAG_BITS = {"O_WRONLY": 0o1, "O_RDWR": 0o2, "O_CREAT": O_CREAT, "O_TRUNC": O_TRUNC, "O_APPEND": 0o2000,
             "O_EXCL": 0o200}


def _flags(text: str) -> int:
    return sum(v for k, v in FLAG_BITS.items() if re.search(rf"\b{k}\b", text))


def _join(dirpath: str | None, name: str) -> str:
    if name.startswith("/") or not dirpath:
        return name
    return os.path.normpath(os.path.join(dirpath, name))


class StraceRun:
    def __init__(self, cmd: str, cwd: str, env: dict | None = None, popen_kw: dict | None = None):
        r, w = os.pipe()
        self.proc = subprocess.Popen(
            ["strace", "-f", "-qq", "-ttt", "-y", "-s", "0", "-e", f"trace={CALLS}", "-e", "signal=none",
             "-o", f"/dev/fd/{w}", "bash", "-c", cmd],
            cwd=cwd, env=env, pass_fds=(w,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **(popen_kw or {}))
        os.close(w)
        self.out = os.fdopen(r, "r", errors="replace")
        self.root_pid: int | None = None

    def events(self) -> Iterator[Event]:
        enricher = Enricher()
        for ev in self._raw():
            yield from enricher.feed(ev)
        yield from enricher.flush()

    def _raw(self) -> Iterator[Event]:
        tgid: dict[int, int] = {}           # thread -> process
        parent: dict[int, int] = {}
        comm: dict[int, str] = {}
        open_w: dict[tuple[int, int], list] = {}   # (pid, fd) -> [path, bytes]
        pending: dict[int, str] = {}
        for raw in self.out:
            raw = raw.rstrip("\n")
            if raw.endswith("<unfinished ...>"):
                pid = int(raw.split()[0])
                pending[pid] = raw[: -len("<unfinished ...>")].rstrip()
                continue
            if "resumed>" in raw:
                pid = int(raw.split()[0])
                raw = pending.pop(pid, "") + raw.split("resumed>", 1)[1]
            m = LINE.match(raw)
            if not m:
                continue
            tid, ts, call, args, ret, retpath = int(m[1]), int(float(m[2]) * 1e9), m[3], m[4], int(m[5]), m[6]
            if self.root_pid is None:
                self.root_pid = tid
            pid = tgid.get(tid, tid)
            ppid = parent.get(pid, 0)
            name = comm.get(pid, "?")
            if call == "execve" and ret == 0:
                s = STRINGS.findall(args)
                comm[pid] = os.path.basename(s[0])[:15] if s else name
                continue
            if call in ("clone", "clone3", "fork", "vfork") and ret > 0:
                if "CLONE_THREAD" in args:
                    tgid[ret] = pid
                else:
                    parent[ret] = pid
                    comm[ret] = name
                    yield Event("F", ts, ret, pid, name, "")
                continue
            if call in ("openat", "creat") and ret >= 0 and retpath:
                fl = _flags(args) if call == "openat" else (0o1 | O_CREAT | O_TRUNC)
                if fl & 3 or fl & (O_CREAT | O_TRUNC):
                    open_w[(pid, ret)] = [retpath, 0]
                    yield Event("O", ts, pid, ppid, name, retpath, flags=fl)
                continue
            if call in ("write", "pwrite64") and ret > 0:
                fd = int(args.split("<", 1)[0].split(",", 1)[0])
                if (pid, fd) in open_w:
                    open_w[(pid, fd)][1] += ret
                continue
            if call == "close":
                fd = int(args.split("<", 1)[0])
                if (pid, fd) in open_w:
                    path, nbytes = open_w.pop((pid, fd))
                    yield Event("C", ts, pid, ppid, name, path, nbytes=nbytes)
                continue
            if call in ("rename", "renameat", "renameat2") and ret == 0:
                s, dirs = STRINGS.findall(args), DIRFD.findall(args)
                if len(s) >= 2:
                    old = _join(dirs[0] if dirs else None, s[0])
                    new = _join(dirs[1] if len(dirs) > 1 else (dirs[0] if dirs else None), s[1])
                    yield Event("R", ts, pid, ppid, name, old, path2=new)
                continue
            if call in ("unlink", "unlinkat") and ret == 0:
                s, dirs = STRINGS.findall(args), DIRFD.findall(args)
                if s:
                    yield Event("U", ts, pid, ppid, name, _join(dirs[0] if dirs else None, s[0]))
        self.proc.wait()
