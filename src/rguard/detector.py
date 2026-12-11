"""Score processes on how ransomware-like their file activity is.

Each suspicious action adds weight to a score that decays over time (half-life H seconds), so a
burst of damage crosses the threshold T quickly, while the same actions spread thinly over hours
fade away. The three signals:

  random-looking write   a file is written with high-entropy content and no format signature
                         (+1.5 if it modified an existing file in place; +1 for a new file, or 0
                         with "destructive" scoring, which ignores new files that leave the original
                         intact, as encrypted backup tools do)
  extension change       a file is renamed to an extension that no ordinary program produces
  replace-and-delete     a file is deleted right after the same process wrote a random-looking
                         copy of it

Scores are kept per process ("pid"); also per parent ("family"), which catches ransomware that
splits the work across worker processes; or per process tree ("tree": the process and up to four
ancestors), which also catches one-process-per-file attacks, at the cost of adding up everything a
script or a shell session starts.
Optionally, decoy "canary" files trigger an alert the moment anything touches them.
"""
from __future__ import annotations

import math
import os
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .events import O_CREAT, Event

# extensions that ordinary programs write; a rename *to* anything else counts as suspicious
COMMON_EXT = set("""
txt md csv tsv json xml yaml yml ini cfg conf toml log html htm css js ts py c h cpp hpp java go rs rb php sh
doc docx xls xlsx ppt pptx odt ods pdf rtf jpg jpeg png gif bmp svg webp tif tiff mp3 mp4 wav avi mov mkv
zip gz tgz bz2 xz zst 7z tar rar o a so pyc whl db sqlite sqlite3 bak old orig swp tmp part lock pid sock
pack idx rev keep
""".split())


def ext(path: str) -> str:
    base = os.path.basename(path)
    return base.rsplit(".", 1)[1].lower() if "." in base.strip(".") else ""


def stem(path: str) -> str:
    """Path without its last extension: /a/report.docx.locked -> /a/report.docx"""
    d, b = os.path.split(path)
    return os.path.join(d, b.rsplit(".", 1)[0]) if "." in b.strip(".") else path


# ancestors that are the system itself, never scored (WSL's init and relays, systemd, ssh...)
SYSTEM_COMMS = {"systemd", "init", "Relay(", "SessionLeader", "sshd", "containerd", "dockerd", "login",
                "wsl", "plan9", "gnome-shell", "Xorg", "kthreadd", "su", "sudo"}


@dataclass
class Config:
    threshold: float = 8.0         # T: alert when a score reaches this
    half_life: float = 30.0        # H: seconds for a score to halve
    min_entropy: float = 7.2       # bits/byte that count as random-looking
    min_sample: int = 512          # ignore files smaller than this (entropy is unreliable)
    key: str = "pid"               # "pid", "family" or "tree"
    tree_depth: int = 4
    verify_magic: bool = True      # only trust a format signature if the file's structure matches it
    w_random: float = 1.0
    w_overwrite: float = 0.5       # extra for modifying an existing file in place
    w_random_new: float = 1.0      # a random-looking *new* file; 0 = "destructive" scoring, which only
                                   # counts writes that destroy an original (in place, renamed or deleted)
    w_ext: float = 1.0
    w_delete: float = 1.0
    canary_prefix: str | None = None   # basename prefix of decoy files, e.g. ".~rguard-"

    def label(self) -> str:
        return (f"T={self.threshold:g} H={self.half_life:g}s E={self.min_entropy:g} key={self.key} "
                f"scoring={self.scoring}{'' if self.verify_magic else ' no-verify'}")

    @property
    def scoring(self) -> str:
        return "destructive" if self.w_random_new == 0 else "naive"


@dataclass
class Alert:
    ts: int
    key: int               # pid (or parent pid in family mode)
    comm: str
    score: float
    reason: str
    pids: set[int] = field(default_factory=set)   # processes to stop


class Detector:
    def __init__(self, cfg: Config | None = None):
        self.cfg = cfg or Config()
        self.score: dict[int, float] = defaultdict(float)
        self.updated: dict[int, int] = {}
        self.open_flags: dict[tuple[int, str], int] = {}
        self.recent_random: dict[int, deque] = defaultdict(lambda: deque(maxlen=256))  # key -> stems written
        self.children: dict[int, set[int]] = defaultdict(set)
        self.parent: dict[int, int] = {}
        self.comm: dict[int, str] = {}
        self.alerted: set[int] = set()
        self.max_score: dict[int, float] = defaultdict(float)
        self.counts: dict[str, int] = defaultdict(int)
        self.log: list[tuple[int, int, float]] | None = None    # (ts, key, weight) when sweeping offline

    # ---- scoring ------------------------------------------------------------
    def keys_for(self, pid: int) -> list[int]:
        """The scores an action by this process counts towards."""
        if self.cfg.key == "pid":
            return [pid]
        depth = 1 if self.cfg.key == "family" else self.cfg.tree_depth
        keys, p = [pid], pid
        for _ in range(depth):
            p = self.parent.get(p, 0)
            if p <= 1 or self.comm.get(p, "").startswith(tuple(SYSTEM_COMMS)):
                break
            keys.append(p)
        return keys

    def _keys(self, ev: Event) -> list[int]:
        return self.keys_for(ev.pid)

    def descendants(self, pid: int) -> set[int]:
        out, todo = set(), [pid]
        while todo:
            for c in self.children.get(todo.pop(), ()):
                if c not in out:
                    out.add(c)
                    todo.append(c)
        return out

    def _add(self, key: int, w: float, ts: int) -> float:
        last = self.updated.get(key)
        if last is not None and self.cfg.half_life > 0:
            self.score[key] *= math.pow(0.5, max(0, ts - last) / 1e9 / self.cfg.half_life)
        self.score[key] += w
        self.updated[key] = ts
        self.max_score[key] = max(self.max_score[key], self.score[key])
        return self.score[key]

    def is_random(self, ev: Event) -> bool:
        if ev.kind != "C" or not ev.sampled or ev.sampled < self.cfg.min_sample:
            return False
        if ev.magic and not (self.cfg.verify_magic and ev.magic_ok is False):
            return False                      # a known compressed format (header and structure agree)
        ent = max(ev.ent_head or 0.0, ev.ent_mid or 0.0)
        return ent >= self.cfg.min_entropy

    def weight(self, ev: Event) -> tuple[float, str]:
        c = self.cfg
        if ev.kind == "O":
            self.open_flags[(ev.pid, ev.path)] = ev.flags or 0
            return 0.0, ""
        if ev.kind == "C":
            flags = self.open_flags.pop((ev.pid, ev.path), None)
            if self.is_random(ev):
                self.counts["random_write"] += 1
                for k in self._keys(ev):
                    self.recent_random[k].append(stem(ev.path))
                    self.recent_random[k].append(ev.path)
                in_place = flags is not None and not flags & O_CREAT      # opened an existing file to modify it
                w = c.w_random + c.w_overwrite if in_place else c.w_random_new
                return w, "random-looking write"
            return 0.0, ""
        if ev.kind == "R" and ev.path2:
            new_ext, old_ext = ext(ev.path2), ext(ev.path)
            if new_ext != old_ext and new_ext and new_ext not in COMMON_EXT:
                self.counts["ext_change"] += 1
                return c.w_ext, f"renamed to .{new_ext}"
            return 0.0, ""
        if ev.kind == "U":
            for k in self._keys(ev):
                recent = self.recent_random[k]
                if any(s == ev.path or stem(s) == ev.path or s == stem(ev.path) for s in recent):
                    self.counts["replace_delete"] += 1
                    return c.w_delete, "deleted original after writing a random copy"
            return 0.0, ""
        return 0.0, ""

    def is_canary(self, ev: Event) -> bool:
        p = self.cfg.canary_prefix
        return bool(p) and any(os.path.basename(x or "").startswith(p) for x in (ev.path, ev.path2))

    # ---- main entry ---------------------------------------------------------
    def feed(self, ev: Event) -> Alert | None:
        if ev.kind == "F":
            self.comm.setdefault(ev.pid, ev.comm)
        else:
            self.comm[ev.pid] = ev.comm
        if ev.ppid > 1:
            self.parent[ev.pid] = ev.ppid
            self.children[ev.ppid].add(ev.pid)
        if ev.kind == "F":
            return None
        if self.is_canary(ev) and ev.kind in "CRU":
            return self._alert(ev.pid, ev, self.cfg.threshold, "touched a canary file")
        w, why = self.weight(ev)
        if w <= 0:
            return None
        if self.log is not None:
            self.log.extend((ev.ts, k, w) for k in self._keys(ev))
        alert = None
        for k in self._keys(ev):
            s = self._add(k, w, ev.ts)
            if s >= self.cfg.threshold and k not in self.alerted and alert is None:
                alert = self._alert(k, ev, s, why)
        return alert

    def _alert(self, key: int, ev: Event, score: float, why: str) -> Alert | None:
        if key in self.alerted:
            return None
        self.alerted.add(key)
        pids = {key}
        if self.cfg.key != "pid" and key != ev.pid:
            pids |= self.descendants(key)
        return Alert(ev.ts, key, self.comm.get(key, ev.comm), round(score, 2), why, pids)
