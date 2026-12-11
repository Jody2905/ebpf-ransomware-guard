"""Run the eBPF program (via bpftrace) and turn its output into Events."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
from pathlib import Path
from queue import Queue
from typing import Iterator

from .events import Enricher, Event, parse_stream

SCRIPT = Path(__file__).resolve().parent / "rguard.bt"


def _strlen_env(exe: str, strlen: int) -> dict:
    """bpftrace renamed its string-length setting in 0.21."""
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"(\d+)\.(\d+)", out)
        major, minor = int(m[1]), int(m[2])
    except (OSError, TypeError, subprocess.TimeoutExpired):
        major, minor = 0, 21
    if (major, minor) >= (0, 21):
        return {"BPFTRACE_MAX_STRLEN": str(strlen)}
    return {"BPFTRACE_STRLEN": str(strlen)}       # older name (newer versions accept it with a warning)


def broken_headers() -> bool:
    """True when /lib/modules/<release>/build exists but is missing headers bpftrace needs."""
    build = Path(f"/lib/modules/{os.uname().release}/build")
    return build.is_dir() and not (build / "include/linux/kconfig.h").exists()


class Sensor:
    """Starts bpftrace, waits until the probes are attached, then yields Events.

    Needs root. Lost-event warnings from bpftrace (its buffer overflowing under heavy load) are
    counted in `self.lost` so experiments can report them.
    """

    def __init__(self, script: Path = SCRIPT, strlen: int = 128):
        if os.geteuid() != 0:
            raise SystemExit("the sensor needs root: run with sudo")
        exe = shutil.which("bpftrace")
        if not exe:
            raise SystemExit("bpftrace not found: sudo apt install bpftrace")
        env = {**os.environ, **_strlen_env(exe, strlen)}
        cmd = [exe, str(script)]
        if broken_headers():
            # WSL ships an incomplete kernel-headers folder. bpftrace finds it, tries to compile against
            # it and fails, instead of using the kernel's built-in type information (BTF). Hide that
            # folder from bpftrace only, in a private mount namespace; nothing else is affected.
            mods = f"/lib/modules/{os.uname().release}"
            cmd = ["unshare", "-m", "sh", "-c", f'mount -t tmpfs tmpfs "{mods}" && exec "$0" "$@"', *cmd]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1, env=env)
        self.lost = 0
        self.errors: list[str] = []
        self._stderr = threading.Thread(target=self._read_stderr, daemon=True)
        self._stderr.start()
        for line in self.proc.stdout:                       # wait until probes are attached
            if line.startswith("READY"):
                break
            if line.startswith("Attaching"):
                continue
        else:
            raise SystemExit("bpftrace exited before it was ready:\n" + "\n".join(self.errors[-20:]))

    def _read_stderr(self):
        for line in self.proc.stderr:
            if "Lost" in line and "events" in line:
                try:
                    self.lost += int(line.split()[1])
                except (IndexError, ValueError):
                    self.lost += 1
            else:
                self.errors.append(line.rstrip())

    def events(self) -> Iterator[Event]:
        enricher = Enricher()
        me = os.getpid()
        for ev in parse_stream(self.proc.stdout):
            if ev.pid != me:                          # rguard's own file activity
                yield from enricher.feed(ev)
        yield from enricher.flush()

    def threaded(self) -> "Queue[Event | None]":
        """Read events on a background thread; None marks the end."""
        q: Queue = Queue()

        def run():
            for ev in self.events():
                q.put(ev)
            q.put(None)

        threading.Thread(target=run, daemon=True).start()
        return q

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
