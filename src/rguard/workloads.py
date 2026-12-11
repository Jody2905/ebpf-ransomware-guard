"""The scenarios each experiment runs: the simulator's variants, and ordinary programs that also
write lots of files (the false-alarm test). Each runs in a fresh copy of the test folder."""
from __future__ import annotations

import shutil
import sys

from .ransim import VARIANTS

PY = sys.executable

_JSON = ("import json,pathlib\n"
         "for f in pathlib.Path('.').rglob('*.json'):\n"
         "    f.write_text(json.dumps(json.loads(f.read_text()), indent=2))")
_SQLITE = ("import sqlite3,random\n"
           "c=sqlite3.connect('../ledger.db'); c.execute('create table t(id,acct,amt,note)')\n"
           "for i in range(200):\n"
           "    c.executemany('insert into t values(?,?,?,?)',[(i*100+j,random.randint(1,9999),random.random()*1e4,'x'*40) for j in range(100)]); c.commit()\n"
           "c.close()")
_PHOTOS = ("import pathlib,zlib,struct\n"
           "for f in pathlib.Path('photos').glob('*.png'):\n"
           "    d=f.read_bytes(); f.write_bytes(d)\n")      # re-save every photo in place (like a batch edit)

_BACKUP = ("import pathlib,hashlib,zlib,os\n"
           "repo=pathlib.Path('../backup-repo/data'); key=os.urandom(32)\n"
           "for f in sorted(pathlib.Path('.').rglob('*')):\n"
           "    if not f.is_file(): continue\n"
           "    d=zlib.compress(f.read_bytes()); h=hashlib.sha256(d).hexdigest()\n"
           "    ks=hashlib.shake_256(key+h.encode()).digest(len(d))\n"
           "    out=repo/h[:2]/h; out.parent.mkdir(parents=True,exist_ok=True)\n"
           "    out.write_bytes((int.from_bytes(d,'little')^int.from_bytes(ks,'little')).to_bytes(len(d),'little'))")

# name: (label, shell command, tools it needs)
BENIGN = {
    "tar-gzip": ("benign", "tar czf ../archive.tgz .", ["tar", "gzip"]),
    "zip": ("benign", "zip -qr ../archive.zip .", ["zip"]),
    "gzip-in-place": ("benign", "gzip -r .", ["gzip"]),
    "xz-keep": ("benign", "find . -name '*.csv' -exec xz -k -T1 {} +", ["xz"]),
    "copy": ("benign", "cp -r . ../copy", ["cp"]),
    "rsync-backup": ("benign", "rsync -a . ../backup/", ["rsync"]),
    "sed-in-place": ("benign", "find . -name '*.txt' -exec sed -i 's/report/REPORT/g' {} +", ["sed"]),
    "git-commit": ("benign", "git init -q && git add -A && git -c user.name=t -c user.email=t@t commit -qm init",
                   ["git"]),
    "compile": ("benign", "mkdir -p ../build && for f in src/*.c; do gcc -O1 -c \"$f\" -o ../build/$(basename \"$f\" .c).o; done",
                ["gcc"]),
    "json-rewrite": ("benign", f"{PY} -c \"{_JSON}\"", []),
    "sqlite-inserts": ("benign", f"{PY} -c \"{_SQLITE}\"", []),
    "photo-resave": ("benign", f"{PY} -c \"{_PHOTOS}\"", []),
    "encrypted-backup": ("benign", f"{PY} -c \"{_BACKUP}\"", []),     # like restic/borg: encrypted chunks
    "openssl-encrypt": ("benign-encryption",
                        "find . -name '*.csv' -exec sh -c 'openssl enc -aes-256-cbc -pbkdf2 -pass pass:x "
                        "-in \"$1\" -out \"$1.enc\" && rm \"$1\"' _ {} \\;", ["openssl"]),
}


def ransomware(data_dir: str, variant: str, seed: int) -> str:
    return f"{PY} -m rguard.ransim {data_dir} {variant} {seed}"


def scenarios() -> dict[str, tuple[str, str | None, list[str]]]:
    """name -> (label, command or None for simulator, missing tools)"""
    out = {f"ransim-{v}": ("ransomware", None, []) for v in VARIANTS}
    for name, (label, cmd, tools) in BENIGN.items():
        out[name] = (label, cmd, [t for t in tools if not shutil.which(t)])
    return out
