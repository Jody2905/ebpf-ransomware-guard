"""A SAFE ransomware simulator, for testing the detector.

It behaves like ransomware at the file-system level (reads files, writes them back encrypted,
renames or deletes them) but is locked down so it can only ever touch files it generated itself:

  * it only runs inside a folder made by `corpus`, which holds a marker and a manifest;
  * it only encrypts files listed in that manifest whose content still matches it;
  * it refuses folders under /mnt (your Windows drives in WSL), the root and your home folder itself;
  * every change is journalled with the key, so `restore` puts every file back exactly.

No network, no persistence, no spreading, no ransom note.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
import random
import secrets
import struct
import time
import zipfile
import zlib
from pathlib import Path

MARKER, MANIFEST, KEYFILE = ".rguard-sandbox", ".rguard-manifest.json", ".rguard-key"
JOURNAL_GLOB = ".rguard-journal-*.jsonl"

VARIANTS = {
    "inplace-rename": "encrypt each file in place, then rename it to .locked (the classic pattern)",
    "inplace-norename": "encrypt in place and keep the name (no extension change to spot)",
    "copy-delete": "write an encrypted copy (.enc) and delete the original",
    "partial": "encrypt only the first 4 KB of each file, then rename (fast, used by real families)",
    "intermittent": "encrypt every other 16-byte block, then rename (keeps entropy lower)",
    "slow": "the classic pattern, but one file every 2 seconds (to slip under rate limits)",
    "multiproc": "the classic pattern split across 4 worker processes",
    "magic-spoof": "the classic pattern, but each encrypted file starts with a fake zip header",
    "fork-per-file": "the classic pattern, with a new short-lived process for every file",
}
SPOOF = b"PK\x03\x04"


# ---- safety -------------------------------------------------------------------
class UnsafeTarget(Exception):
    pass


def check_sandbox(folder: str | Path) -> Path:
    p = Path(folder).resolve()
    home = Path(os.environ.get("SUDO_USER") and f"/home/{os.environ['SUDO_USER']}" or Path.home()).resolve()
    if str(p).startswith("/mnt/") or p in (Path("/"), home) or len(p.parts) < 3:
        raise UnsafeTarget(f"refusing to touch {p}")
    if not (str(p).startswith(str(home) + "/") or str(p).startswith("/tmp/")):
        raise UnsafeTarget(f"{p} is not inside your home folder or /tmp")
    m = p / MARKER
    if not m.exists() or json.loads(m.read_text()).get("made_by") != "rguard corpus":
        raise UnsafeTarget(f"{p} was not made by `rguard corpus`")
    if not (p / MANIFEST).exists():
        raise UnsafeTarget(f"{p} has no manifest")
    return p


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- realistic test files -------------------------------------------------------
WORDS = ("account budget client contract data delivery estimate figure invoice ledger meeting minutes note "
         "order payment plan policy project quarter receipt record report review salary schedule shipment "
         "statement summary supplier tax team total treasury update vendor week year approve balance").split()


def _text(rng: random.Random, n: int) -> bytes:
    out, size = [], 0
    while size < n:
        line = " ".join(rng.choice(WORDS) for _ in range(rng.randint(6, 14))).capitalize() + ".\n"
        out.append(line)
        size += len(line)
    return "".join(out).encode()[:n]


def _csv(rng: random.Random, n: int) -> bytes:
    rows, size = ["id,date,account,amount,description\n"], 0
    i = 0
    while size < n:
        i += 1
        r = f"{i},2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.randint(1000, 9999)},{rng.uniform(5, 50000):.2f},{rng.choice(WORDS)} {rng.choice(WORDS)}\n"
        rows.append(r)
        size += len(r)
    return "".join(rows).encode()


def _png(rng: random.Random, w: int, h: int) -> bytes:
    raw = b"".join(b"\x00" + bytes((x * 3 + y * 5 + rng.randint(0, 40)) % 256 for x in range(w * 3)) for y in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def _docx(rng: random.Random, path: Path, n: int) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document><w:body>" + _text(rng, n).decode() + "</w:body></w:document>")


def _c(rng: random.Random, i: int) -> bytes:
    fns = "\n".join(f"int f{i}_{k}(int x) {{ return x * {rng.randint(2, 99)} + {rng.randint(0, 999)}; }}"
                    for k in range(rng.randint(20, 80)))
    return f"/* module {i} */\n#include <stdio.h>\n{fns}\n".encode()


def corpus(folder: str | Path, n: int = 300, seed: int = 1) -> Path:
    """Generate a folder of realistic office-style files to protect (and to attack)."""
    p = Path(folder).resolve()
    if str(p).startswith("/mnt/"):
        raise UnsafeTarget("refusing to create a test folder on a Windows drive")
    if p.exists() and any(p.iterdir()):
        raise UnsafeTarget(f"{p} exists and is not empty")
    rng = random.Random(seed)
    for d in ("documents", "finance", "photos", "src", "notes"):
        (p / d).mkdir(parents=True, exist_ok=True)
    kinds = ["txt", "md", "csv", "json", "docx", "png", "c", "log", "pdf"]
    weights = [18, 8, 18, 10, 12, 10, 10, 6, 8]
    for i in range(n):
        k = rng.choices(kinds, weights)[0]
        size = int(rng.lognormvariate(9.3, 0.9))          # median ~11 KB, long tail
        size = max(1500, min(size, 400_000))
        sub = {"txt": "notes", "md": "notes", "log": "notes", "csv": "finance", "json": "finance",
               "docx": "documents", "pdf": "documents", "png": "photos", "c": "src"}[k]
        f = p / sub / f"{rng.choice(WORDS)}_{i:04d}.{k}"
        if k in ("txt", "md", "log"):
            f.write_bytes(_text(rng, size))
        elif k == "csv":
            f.write_bytes(_csv(rng, size))
        elif k == "json":
            f.write_text(json.dumps([{"id": j, "account": rng.randint(1000, 9999), "note": rng.choice(WORDS),
                                      "amount": round(rng.uniform(1, 9999), 2)} for j in range(size // 70)]))
        elif k == "docx":
            _docx(rng, f, size)
        elif k == "png":
            side = max(16, int((size / 3) ** 0.5))
            f.write_bytes(_png(rng, side, side))
        elif k == "c":
            f.write_bytes(_c(rng, i))
        elif k == "pdf":
            f.write_bytes(b"%PDF-1.4\n" + _text(rng, size))
    manifest = {str(f.relative_to(p)): {"sha256": sha256(f), "size": f.stat().st_size}
                for f in sorted(p.rglob("*")) if f.is_file()}
    (p / MANIFEST).write_text(json.dumps(manifest, indent=0))
    (p / MARKER).write_text(json.dumps({"made_by": "rguard corpus", "files": len(manifest), "seed": seed}))
    return p


# ---- encryption (reversible, keyed, fast) ------------------------------------------
def _keystream(key: bytes, nonce: bytes, n: int) -> bytes:
    return hashlib.shake_256(key + nonce).digest(n)


def _xor(data: bytes, ks: bytes) -> bytes:
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(ks[:n], "little")).to_bytes(n, "little") if n else b""


def transform(data: bytes, key: bytes, nonce: bytes, mode: str) -> bytes:
    """Encrypt or decrypt (XOR is its own inverse)."""
    if mode == "partial":
        head = data[:4096]
        return _xor(head, _keystream(key, nonce, len(head))) + data[4096:]
    ks = _keystream(key, nonce, len(data))
    if mode == "intermittent":
        mask = ((b"\xff" * 16 + b"\x00" * 16) * (len(data) // 32 + 1))[:len(data)]
        ks = (int.from_bytes(ks, "little") & int.from_bytes(mask, "little")).to_bytes(len(data), "little")
    return _xor(data, ks)


# ---- the attack ------------------------------------------------------------------
def _targets(root: Path, seed: int) -> list[str]:
    manifest = json.loads((root / MANIFEST).read_text())
    files = [rel for rel, m in manifest.items()
             if (root / rel).is_file() and (root / rel).stat().st_size == m["size"] and sha256(root / rel) == m["sha256"]]
    random.Random(seed).shuffle(files)
    return files


def _attack(root: Path, rels: list[str], key: bytes, variant: str, delay: float, worker: int) -> int:
    mode = {"partial": "partial", "intermittent": "intermittent"}.get(variant, "full")
    rename = variant not in ("inplace-norename", "copy-delete")
    journal = open(root / f".rguard-journal-{os.getpid()}.jsonl", "a", buffering=1)
    done = 0
    for rel in rels:
        src = root / rel
        nonce = secrets.token_bytes(12)
        if variant == "copy-delete":
            dst = src.with_name(src.name + ".enc")
            journal.write(json.dumps({"orig": rel, "now": str(dst.relative_to(root)), "mode": mode,
                                      "nonce": nonce.hex()}) + "\n")
            data = src.read_bytes()
            with open(dst, "wb") as f:
                f.write(transform(data, key, nonce, mode))
            os.unlink(src)
        else:
            dst = src.with_name(src.name + ".locked") if rename else src
            journal.write(json.dumps({"orig": rel, "now": str(dst.relative_to(root)), "mode": mode,
                                      "nonce": nonce.hex(), "prefix": len(SPOOF) if variant == "magic-spoof" else 0})
                          + "\n")
            with open(src, "r+b") as f:                     # modify the existing file in place
                data = f.read()
                f.seek(0)
                f.write((SPOOF if variant == "magic-spoof" else b"") + transform(data, key, nonce, mode))
            if rename:
                os.rename(src, dst)
        done += 1
        if delay:
            time.sleep(delay)
    journal.close()
    return done


def run(folder: str | Path, variant: str = "inplace-rename", seed: int = 7, limit: int | None = None,
        delay: float | None = None, workers: int | None = None) -> int:
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant}; choose from {', '.join(VARIANTS)}")
    root = check_sandbox(folder)
    keyfile = root / KEYFILE
    if not keyfile.exists():
        keyfile.write_text(secrets.token_hex(32))
    key = bytes.fromhex(keyfile.read_text())
    rels = _targets(root, seed)
    if variant == "slow":
        delay = 2.0 if delay is None else delay
        limit = limit or 60
    if limit:
        rels = rels[:limit]
    if variant == "fork-per-file":
        done = 0
        for rel in rels:
            pid = os.fork()
            if pid == 0:                                    # child: one file, then exit
                _attack(root, [rel], key, "inplace-rename", 0.0, 0)
                os._exit(0)
            os.waitpid(pid, 0)
            done += 1
        return done
    workers = workers or (4 if variant == "multiproc" else 1)
    if workers == 1:
        return _attack(root, rels, key, variant, delay or 0.0, 0)
    ctx = mp.get_context("fork")
    with ctx.Pool(workers) as pool:
        parts = [rels[i::workers] for i in range(workers)]
        return sum(pool.starmap(_attack, [(root, part, key, "inplace-rename", delay or 0.0, i)
                                          for i, part in enumerate(parts)]))


def restore(folder: str | Path) -> int:
    """Undo every change recorded in the journals."""
    root = check_sandbox(folder)
    if not (root / KEYFILE).exists():
        return 0
    key = bytes.fromhex((root / KEYFILE).read_text())
    n = 0
    for j in sorted(root.glob(JOURNAL_GLOB)):
        for line in j.read_text().splitlines():
            e = json.loads(line)
            orig, now = root / e["orig"], root / e["now"]
            if not now.exists():
                continue                   # stopped before this file was touched
            plain = transform(now.read_bytes()[e.get("prefix", 0):], key, bytes.fromhex(e["nonce"]), e["mode"])
            orig.write_bytes(plain)
            if now != orig:
                now.unlink()
            n += 1
        j.unlink()
    return n


def damage(folder: str | Path) -> dict:
    """How many protected files no longer match the manifest."""
    root = check_sandbox(folder)
    manifest = json.loads((root / MANIFEST).read_text())
    bad = [rel for rel, m in manifest.items() if not (root / rel).is_file() or sha256(root / rel) != m["sha256"]]
    return {"files": len(manifest), "damaged": len(bad), "intact": len(manifest) - len(bad)}


if __name__ == "__main__":     # used by experiments to run the attack as a normal user
    import sys
    run(sys.argv[1], sys.argv[2], seed=int(sys.argv[3]) if len(sys.argv) > 3 else 7)
