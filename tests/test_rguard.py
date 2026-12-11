import os
import random
from pathlib import Path

import pytest

from rguard import ransim
from rguard.detector import Config, Detector, ext, stem
from rguard.events import O_CREAT, O_TRUNC, Enricher, Event, entropy, magic, parse_line, sample_file
from rguard.experiment import crossing, evaluate, workload_pids

S = 1_000_000_000          # one second in nanoseconds


# ---- content checks --------------------------------------------------------------
def test_entropy_bounds():
    assert entropy(b"") == 0
    assert entropy(b"a" * 1000) == 0
    assert entropy(bytes(range(256)) * 16) == pytest.approx(8.0)
    assert 3.5 < entropy(b"the quick brown fox jumps over the lazy dog " * 50) < 4.5


def test_magic_and_structure(tmp_path):
    import gzip
    import zipfile
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("x.txt", os.urandom(20000).hex())
    assert sample_file(str(z))["magic"] == "zip" and sample_file(str(z))["magic_ok"] is True
    g = tmp_path / "a.gz"
    g.write_bytes(gzip.compress(b"hello world " * 5000))
    assert sample_file(str(g))["magic_ok"] is True
    fake = tmp_path / "fake.zip"                       # a zip header in front of random bytes
    fake.write_bytes(b"PK\x03\x04" + os.urandom(20000))
    s = sample_file(str(fake))
    assert s["magic"] == "zip" and s["magic_ok"] is False and s["ent_head"] > 7.9
    assert magic(b"%PDF-1.7") == "pdf" and magic(b"hello") is None


# ---- sensor output parsing ----------------------------------------------------------
def test_parse_lines():
    o = parse_line(f"O\t100\t42\t1\tpython3\t{0o1 | O_CREAT | O_TRUNC}\t/tmp/a.txt\n")
    assert o.kind == "O" and o.pid == 42 and o.path == "/tmp/a.txt" and o.flags & O_CREAT
    c = parse_line("C\t200\t42\t1\tpython3\t4096\t/tmp/a.txt")
    assert c.kind == "C" and c.nbytes == 4096
    r = parse_line("R\t300\t42\t1\tmv\t/tmp/a.txt\t/tmp/a.txt.locked")
    assert r.path2 == "/tmp/a.txt.locked"
    u = parse_line("U\t400\t42\t1\trm\t/tmp/a.txt")
    assert u.kind == "U"
    f = parse_line("F\t500\t43\t42\tpython3")
    assert f.kind == "F" and f.pid == 43 and f.ppid == 42
    for junk in ["READY", "Attaching 12 probes...", "", "X\t1\t2", "C\tnotanumber\t1\t1\tx\t1\t/a"]:
        assert parse_line(junk) is None


def test_parse_stream_joins_pieces():
    """the sensor prints each path once; open -> fd -> close and old -> new are joined here"""
    from rguard.events import parse_stream
    lines = [
        "READY",
        f"O\t100\t42\t1\tpython3\t{0o2}\t42\t/tmp/a.txt",
        "o\t101\t42\t1\tpython3\t3\t42",
        "C\t200\t42\t1\tpython3\t4096\t3",
        "C\t201\t42\t1\tpython3\t10\t9",                 # an fd we never saw opened: ignored
        "R\t300\t42\t1\tpython3\t42\t/tmp/a.txt.locked",     # halves may arrive in either order
        "r\t300\t42\t1\tpython3\t42\t/tmp/a.txt",
        "U\t400\t42\t1\trm\t/tmp/x",
        "F\t500\t43\t42\tpython3",
    ]
    evs = list(parse_stream(lines))
    assert [e.kind for e in evs] == ["O", "C", "R", "U", "F"]
    assert evs[1].path == "/tmp/a.txt" and evs[1].nbytes == 4096
    assert evs[2].path == "/tmp/a.txt" and evs[2].path2 == "/tmp/a.txt.locked"


def test_enricher_follows_rename(tmp_path):
    """encrypt, close, rename before we read it: the content check must still happen"""
    f = tmp_path / "doc.txt"
    f.write_bytes(os.urandom(8192))
    f.rename(tmp_path / "doc.txt.locked")                      # renamed before the close is processed
    en = Enricher()
    assert en.feed(Event("C", 1, 5, 1, "x", str(f), nbytes=8192)) == []        # held back
    out = en.feed(Event("R", 2, 5, 1, "x", str(f), path2=str(tmp_path / "doc.txt.locked")))
    assert [e.kind for e in out] == ["C", "R"] and out[0].ent_head > 7.9


def test_ext_and_stem():
    assert ext("/a/report.docx.locked") == "locked" and ext("/a/.bashrc") == "" and ext("/a/noext") == ""
    assert stem("/a/report.docx.enc") == "/a/report.docx"


# ---- detector ----------------------------------------------------------------------
def rnd(ts, pid, path, ppid=1, in_place=True):
    """open + close of a random-looking write"""
    flags = 0o2 if in_place else (0o1 | O_CREAT | O_TRUNC)
    return [Event("O", ts, pid, ppid, "evil", path, flags=flags),
            Event("C", ts + 1, pid, ppid, "evil", path, nbytes=8192, sampled=4096, ent_head=7.95)]


def test_classic_attack_is_caught_quickly():
    det = Detector(Config(threshold=8, half_life=30))
    alert, ts = None, 0
    for i in range(50):
        for e in rnd(ts, 100, f"/h/f{i}.txt") + [Event("R", ts + 2, 100, 1, "evil", f"/h/f{i}.txt", path2=f"/h/f{i}.txt.locked")]:
            alert = alert or det.feed(e)
        ts += S // 100
        if alert:
            break
    assert alert and alert.key == 100
    assert i + 1 <= 4                                          # 2.5 points per file -> 4 files


def test_compressed_output_is_not_suspicious():
    det = Detector(Config(threshold=4))
    for i in range(200):
        e = Event("C", i * S // 10, 7, 1, "gzip", f"/h/f{i}.txt.gz", nbytes=9000, sampled=4096, ent_head=7.9,
                  magic="gzip", magic_ok=True)
        assert det.feed(e) is None
        assert det.feed(Event("U", i * S // 10 + 1, 7, 1, "gzip", f"/h/f{i}.txt")) is None


def test_fake_header_is_caught_only_with_structure_check():
    def run(verify):
        det = Detector(Config(threshold=8, verify_magic=verify))
        hit = None
        for i in range(30):
            hit = hit or det.feed(Event("C", i, 9, 1, "evil", f"/h/{i}", nbytes=9000, sampled=4096, ent_head=7.95,
                                        magic="zip", magic_ok=False))
        return hit
    assert run(True) is not None and run(False) is None


def test_slow_attack_fades_with_short_half_life_but_not_long():
    def run(H):
        det = Detector(Config(threshold=8, half_life=H))
        hit = None
        for i in range(60):                                    # one file every 10 s
            for e in rnd(i * 10 * S, 3, f"/h/{i}"):
                hit = hit or det.feed(e)
        return hit
    assert run(5) is None and run(600) is not None


def test_worker_split_needs_family_or_tree_key():
    def run(key):
        det = Detector(Config(threshold=8, key=key))
        det.feed(Event("F", 0, 50, 1, "evil", ""))
        hit = None
        for i in range(40):
            pid = 60 + i                                       # a new process for every file
            det.feed(Event("F", i * 1000, pid, 50, "evil", ""))
            for e in rnd(i * 1000 + 1, pid, f"/h/{i}", ppid=50):
                hit = hit or det.feed(e)
        return hit
    assert run("pid") is None
    hit = run("family")
    assert hit is not None and hit.key == 50


def test_canary_triggers_immediately():
    det = Detector(Config(threshold=100, canary_prefix=".~rguard-"))
    a = det.feed(Event("R", 1, 77, 1, "evil", "/h/.~rguard-budget.xlsx", path2="/h/.~rguard-budget.xlsx.locked"))
    assert a and a.reason == "touched a canary file"


def test_crossing():
    pts = [(i * S, 1.0) for i in range(10)]
    assert crossing(pts, half_life=1e9, threshold=4.9) == 4 * S
    assert crossing(pts, half_life=0.1, threshold=5) is None


# ---- simulator safety and correctness ------------------------------------------------
@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("SUDO_USER", raising=False)
    return ransim.corpus(tmp_path / "lab" / "data", n=60, seed=3)


@pytest.mark.parametrize("variant", list(ransim.VARIANTS))
def test_every_variant_encrypts_and_restores(box, variant):
    n = ransim.run(box, variant, limit=12, delay=0 if variant == "slow" else None)
    assert n == 12 and ransim.damage(box)["damaged"] == 12
    assert ransim.restore(box) == 12
    assert ransim.damage(box)["damaged"] == 0


def test_simulator_refuses_unsafe_places(box, tmp_path):
    for bad in ["/", "/mnt/c/Users", str(tmp_path), "/etc"]:
        with pytest.raises(ransim.UnsafeTarget):
            ransim.run(bad)
    plain = tmp_path / "lab" / "plain"
    plain.mkdir()
    (plain / "x.txt").write_text("my real file")
    with pytest.raises(ransim.UnsafeTarget):
        ransim.run(plain)


def test_simulator_only_touches_its_own_files(box):
    mine = box / "notes" / "my_own_file.txt"                  # added later, not in the manifest
    mine.write_text("do not touch")
    ransim.run(box, "inplace-rename")
    assert mine.read_text() == "do not touch"
    ransim.restore(box)


# ---- end to end offline evaluation on a synthetic recording -------------------------
def test_evaluate_counts_files_lost(tmp_path):
    data = str(tmp_path / "data")
    evs = [Event("F", 0, 11, 10, "python3", "")]
    for i in range(20):
        evs += rnd(i * S // 50, 11, f"{data}/f{i}.txt", ppid=10)
    evs += [Event("C", 5, 999, 1, "systemd", "/var/log/x", nbytes=100)]   # background noise
    meta = {"scenario": "ransim-x", "label": "ransomware", "rep": 0, "root_pid": 10, "data_dir": data}
    assert workload_pids(meta, evs) == {10, 11}
    df = evaluate([(meta, evs)], Config(), [30], [2.9, 5.9])      # 1.5 points per in-place file
    lost = dict(zip(df["T"], df["files_lost"]))
    assert lost == {2.9: 2, 5.9: 4} and df["flagged"].all() and (df["noise_alerts"] == 0).all()
