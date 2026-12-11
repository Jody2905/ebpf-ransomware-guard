"""Events from the sensor, and what we learn by looking at a file's content when it is closed.

Encrypted data looks random: close to 8 bits of entropy per byte. So does compressed data (zip,
gzip, JPEG, PNG...), which is the main source of false alarms. Compressed formats announce
themselves with a "magic number" at the start of the file; ransomware output usually has none.
"""
from __future__ import annotations

import math
import os
import zlib
from collections import Counter
from dataclasses import asdict, dataclass

SAMPLE = 4096          # bytes read from the start and from the middle of a written file

# file signatures of formats that are normally high-entropy (compressed or already encrypted on purpose)
MAGIC = {
    b"PK\x03\x04": "zip",          # zip, docx, xlsx, pptx, jar, apk
    b"\x1f\x8b": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ\x00": "xz",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"\x28\xb5\x2f\xfd": "zstd",
    b"Rar!": "rar",
    b"\x89PNG": "png",
    b"\xff\xd8\xff": "jpeg",
    b"GIF8": "gif",
    b"RIFF": "riff",               # webp, wav, avi
    b"%PDF": "pdf",
    b"\x7fELF": "elf",
    b"OggS": "ogg",
    b"fLaC": "flac",
    b"ID3": "mp3",
    b"SQLite format 3": "sqlite",
    b"\x00\x00\x00": "iso-bmff",   # mp4/heic boxes start with a size; weak, checked with 'ftyp' below
}
ZLIB_FIRST = {0x78}                 # git objects are raw zlib streams: 0x78 0x01/0x5e/0x9c/0xda
ZLIB_SECOND = {0x01, 0x5E, 0x9C, 0xDA}


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 = constant, 8 = perfectly random)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def magic(head: bytes) -> str | None:
    for sig, name in MAGIC.items():
        if head.startswith(sig):
            if name == "iso-bmff" and head[4:8] != b"ftyp":
                continue
            return name
    if len(head) >= 2 and head[0] in ZLIB_FIRST and head[1] in ZLIB_SECOND and (head[0] * 256 + head[1]) % 31 == 0:
        return "zlib"
    return None


def magic_ok(kind: str | None, head: bytes, tail: bytes) -> bool | None:
    """Does the file really look like the format its first bytes claim? A header is trivial to
    fake (ransomware can prepend 'PK\\x03\\x04'); the rest of the structure is not.
    None = this format can't be checked cheaply, so the header is trusted."""
    if kind is None:
        return None
    if kind == "zip":
        return b"PK\x05\x06" in tail                          # end-of-central-directory record
    if kind == "png":
        return b"IEND" in tail[-16:]
    if kind == "jpeg":
        return tail.rstrip(b"\x00").endswith(b"\xff\xd9")
    if kind == "pdf":
        return b"%%EOF" in tail[-1024:]
    if kind in ("gzip", "zlib"):
        try:
            zlib.decompressobj(31 if kind == "gzip" else 15).decompress(head)
            return True
        except zlib.error:
            return False
    return None


def sample_file(path: str) -> dict:
    """Entropy of the start and the middle of a file, its format signature, and whether the
    rest of the file matches that signature."""
    try:
        with open(path, "rb") as f:
            head = f.read(SAMPLE)
            size = os.fstat(f.fileno()).st_size
            mid, tail = b"", head
            if size > 2 * SAMPLE:
                f.seek(size // 2)
                mid = f.read(SAMPLE)
            if size > SAMPLE:
                f.seek(max(0, size - SAMPLE))
                tail = f.read(SAMPLE)
    except OSError:
        return {}
    kind = magic(head)
    return {"size": size, "ent_head": round(entropy(head), 3), "ent_mid": round(entropy(mid), 3) if mid else None,
            "magic": kind, "magic_ok": magic_ok(kind, head, tail), "sampled": len(head)}


@dataclass
class Event:
    kind: str              # O open-for-write, C close-after-write, R rename, U unlink, F fork
    ts: int                # kernel monotonic nanoseconds
    pid: int
    ppid: int
    comm: str
    path: str
    path2: str | None = None   # rename destination
    flags: int | None = None   # open flags
    nbytes: int | None = None  # bytes written (close)
    size: int | None = None    # sampled at close
    ent_head: float | None = None
    ent_mid: float | None = None
    magic: str | None = None
    magic_ok: bool | None = None
    sampled: int | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        return cls(**{k: d.get(k) for k in cls.__dataclass_fields__})


O_CREAT, O_TRUNC = 0o100, 0o1000


def resolve(pid: int, path: str) -> str:
    """Absolute path, using the process's working directory for relative paths (best effort:
    a short-lived process may already be gone)."""
    if not path or path.startswith("/"):
        return path
    try:
        return os.path.normpath(os.path.join(os.readlink(f"/proc/{pid}/cwd"), path))
    except OSError:
        return path


def parse_line(line: str) -> Event | None:
    """One line of sensor output -> Event (None for anything else, e.g. READY or warnings)."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 5 and parts[0] == "F":
        try:
            return Event("F", int(parts[1]), int(parts[2]), int(parts[3]), parts[4], "")
        except ValueError:
            return None
    if len(parts) < 6 or parts[0] not in "OCRUr" or len(parts[0]) != 1:
        return None
    try:
        kind, ts, pid, ppid, comm = parts[0], int(parts[1]), int(parts[2]), int(parts[3]), parts[4]
        if kind == "O" and len(parts) >= 7:
            return Event(kind, ts, pid, ppid, comm, resolve(pid, parts[6]), flags=int(parts[5]))
        if kind == "C" and len(parts) >= 7:
            return Event(kind, ts, pid, ppid, comm, resolve(pid, parts[6]), nbytes=int(parts[5]))
        if kind == "R" and len(parts) >= 7:
            return Event(kind, ts, pid, ppid, comm, resolve(pid, parts[5]), path2=resolve(pid, parts[6]))
        if kind in "rR":                       # rename split over two lines: r old, then R new
            return Event(kind, ts, pid, ppid, comm, resolve(pid, parts[5]) if kind == "r" else "",
                         path2=resolve(pid, parts[5]) if kind == "R" else None)
        if kind == "U":
            return Event(kind, ts, pid, ppid, comm, resolve(pid, parts[5]))
    except ValueError:
        return None
    return None


def enrich(ev: Event, min_bytes: int = 1) -> Event:
    """At close, look at what was written. Must happen right away, before the file changes again."""
    if ev.kind == "C" and (ev.nbytes or 0) >= min_bytes and ev.path.startswith("/"):
        s = sample_file(ev.path)
        ev.size, ev.ent_head, ev.ent_mid = s.get("size"), s.get("ent_head"), s.get("ent_mid")
        ev.magic, ev.magic_ok, ev.sampled = s.get("magic"), s.get("magic_ok"), s.get("sampled")
    return ev


def parse_stream(lines):
    """Sensor output -> Events. The sensor prints each path once, so this joins the pieces:
    open (path) -> o (fd it got) -> C (close of that fd), and r (old name) -> R (new name)."""
    opening: dict[tuple[int, int], str] = {}     # (pid, tid) -> path being opened
    fdpath: dict[tuple[int, int], str] = {}      # (pid, fd) -> path
    renaming: dict[tuple[int, int], dict] = {}   # (pid, tid) -> {"r": old, "R": new} of a rename in progress
    for line in lines:
        p = line.rstrip("\n").split("\t")
        if len(p) < 5 or len(p[0]) != 1 or p[0] not in "OoCrRUF":
            continue
        try:
            kind, ts, pid, ppid, comm = p[0], int(p[1]), int(p[2]), int(p[3]), p[4]
            if kind == "O" and len(p) >= 8:
                path = resolve(pid, p[7])
                opening[(pid, int(p[6]))] = path
                yield Event("O", ts, pid, ppid, comm, path, flags=int(p[5]))
            elif kind == "o" and len(p) >= 7:
                path = opening.pop((pid, int(p[6])), None)
                if path:
                    fdpath[(pid, int(p[5]))] = path
            elif kind == "C" and len(p) >= 7:
                path = fdpath.pop((pid, int(p[6])), None)
                if path:
                    yield Event("C", ts, pid, ppid, comm, path, nbytes=int(p[5]))
            elif kind in "rR" and len(p) >= 7:
                part = renaming.setdefault((pid, int(p[5])), {})
                part[kind] = resolve(pid, p[6])
                if len(part) == 2:                   # both halves arrived, in either order
                    del renaming[(pid, int(p[5]))]
                    yield Event("R", ts, pid, ppid, comm, part["r"], path2=part["R"])
            elif kind == "U" and len(p) >= 6:
                yield Event("U", ts, pid, ppid, comm, resolve(pid, p[5]))
            elif kind == "F":
                yield Event("F", ts, pid, ppid, comm, "")
        except ValueError:
            continue


class Enricher:
    """Samples written files at close, coping with the race where a file is renamed (or deleted)
    before we get to read it - exactly what ransomware does: encrypt, close, rename to .locked.
    A close whose file has already vanished is held back until the rename shows where it went."""

    def __init__(self, max_wait_ns: int = 1_000_000_000, max_held: int = 500):
        self.held: dict[str, Event] = {}
        self.max_wait_ns, self.max_held = max_wait_ns, max_held

    def feed(self, ev: Event) -> list[Event]:
        out: list[Event] = []
        if ev.kind == "C":
            enrich(ev)
            if ev.sampled is None and (ev.nbytes or 0) > 0 and ev.path.startswith("/") and not os.path.exists(ev.path):
                self.held[ev.path] = ev
            else:
                out.append(ev)
        elif ev.kind in ("R", "U") and ev.path in self.held:
            c = self.held.pop(ev.path)
            if ev.kind == "R" and ev.path2:
                s = sample_file(ev.path2)
                c.size, c.ent_head, c.ent_mid = s.get("size"), s.get("ent_head"), s.get("ent_mid")
                c.magic, c.magic_ok, c.sampled = s.get("magic"), s.get("magic_ok"), s.get("sampled")
            out += [c, ev]
        else:
            out.append(ev)
        if self.held:                                   # give up on closes that never got a rename
            stale = [p for p, c in self.held.items() if ev.ts - c.ts > self.max_wait_ns]
            if len(self.held) > self.max_held:
                stale = list(self.held)
            out = [self.held.pop(p) for p in stale] + out
        return out

    def flush(self) -> list[Event]:
        out, self.held = list(self.held.values()), {}
        return out
