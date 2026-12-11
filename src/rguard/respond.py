"""What happens when the detector fires: pause the process (SIGSTOP).

Pausing rather than killing is deliberate: a paused process loses nothing, so a false alarm costs
only a delay (resume it with SIGCONT), while a real attack is frozen mid-way and can be inspected.
"""
from __future__ import annotations

import os
import signal

PROTECTED_COMMS = {"systemd", "init", "sshd", "bash", "sh", "zsh", "login", "sudo", "bpftrace"}


def stop(pids: set[int], protect_shells: bool = True, expect: dict[int, str] | None = None) -> list[int]:
    """Pause these processes. `expect` maps pid -> the name the sensor reported for it; a process
    whose current name differs is left alone (its pid may have been reused, or belong to someone else)."""
    stopped = []
    for pid in sorted(pids):
        if pid <= 1 or pid == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
        except OSError:
            continue                                  # already gone
        if protect_shells and comm in PROTECTED_COMMS:
            continue
        if expect and pid in expect and expect[pid] and comm[:15] != expect[pid][:15]:
            continue
        try:
            os.kill(pid, signal.SIGSTOP)
            stopped.append(pid)
        except (ProcessLookupError, PermissionError):
            pass
    return stopped


def resume(pids: list[int]) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass


def kill(pids: list[int]) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
