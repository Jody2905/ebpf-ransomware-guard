"""rguard: an eBPF ransomware detector, and the experiments that evaluate it.

  sudo rguard selftest          check the eBPF sensor sees file activity
  sudo rguard protect           watch the whole system and pause ransomware-like processes
  rguard corpus DIR             make a folder of test files (the only place the simulator works)
  rguard ransim DIR -v VARIANT  run the safe ransomware simulator on it
  rguard restore DIR            undo the simulator completely
  sudo rguard record            record every scenario under the sensor           (~10-20 min)
  rguard sweep                  replay recordings for many settings -> results/  (offline)
  sudo rguard live              run attacks with real stopping, count files lost (~10 min)
  sudo rguard all               record + sweep + live + report
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from pathlib import Path

from . import ransim


def _owner_fix(*paths: Path) -> None:
    """Files written under sudo belong to root; hand them back to the real user."""
    user = os.environ.get("SUDO_USER")
    if os.geteuid() != 0 or not user:
        return
    import pwd
    pw = pwd.getpwnam(user)
    for p in paths:
        if p.exists():
            for q in [p, *p.rglob("*")]:
                try:
                    os.chown(q, pw.pw_uid, pw.pw_gid)
                except OSError:
                    pass


def _lab() -> Path:
    user = os.environ.get("SUDO_USER")
    home = Path(f"/home/{user}") if user else Path.home()
    return home / "rguard-lab"


def cmd_selftest(a) -> None:
    from .sensor import Sensor
    s = Sensor()
    q = s.threaded()
    import subprocess
    import sys
    d = Path(tempfile.mkdtemp(prefix="rguard-selftest-"))
    # done by a child process: the sensor ignores rguard's own activity
    child = subprocess.Popen([sys.executable, "-c", (
        "import os,pathlib\n"
        f"d=pathlib.Path('{d}'); f=d/'test.txt'; f.write_bytes(os.urandom(8192))\n"
        "f.rename(d/'test.txt.locked'); (d/'test.txt.locked').unlink()")])
    child.wait()
    d.rmdir()
    seen, pids, t0 = set(), set(), time.time()
    while time.time() - t0 < 5 and seen != {"O", "C", "R", "U"}:
        try:
            ev = q.get(timeout=0.5)
        except Exception:
            continue
        if ev and str(d) in (ev.path or "") + (ev.path2 or ""):
            seen.add(ev.kind)
            pids.add(ev.pid)
            print(f"  {ev.kind}  {ev.comm:12s} {ev.path}" + (f" -> {ev.path2}" if ev.path2 else "")
                  + (f"  entropy {ev.ent_head}" if ev.ent_head else ""))
    s.stop()
    missing = {"O", "C", "R", "U"} - seen
    print("sensor OK: saw open, close, rename and delete" if not missing else f"MISSING event kinds: {missing}")
    print(f"process ids OK: sensor and system agree (pid {child.pid})" if pids == {child.pid}
          else f"PROCESS ID MISMATCH: sensor saw {sorted(pids)}, the test process was {child.pid}")
    if s.lost:
        print(f"lost events: {s.lost}")


def cmd_protect(a) -> None:
    from . import respond
    from .detector import Config, Detector
    from .sensor import Sensor
    cfg = Config(threshold=a.threshold, half_life=a.half_life, key=a.key,
                 w_random_new=0.0 if a.scoring == "destructive" else 1.0,
                 canary_prefix=".~rguard-" if a.canary else None)
    det, s = Detector(cfg), Sensor()
    print(f"watching ({cfg.label()}){' - dry run, nothing will be stopped' if a.dry_run else ''}. Ctrl+C to quit.")
    try:
        for ev in s.events():
            alert = det.feed(ev)
            if alert:
                stopped = [] if a.dry_run else respond.stop(alert.pids, expect={q: det.comm.get(q, "") for q in alert.pids})
                print(f"ALERT {time.strftime('%H:%M:%S')}  {alert.comm} (pid {alert.key})  score {alert.score}  "
                      f"{alert.reason}  -> {'paused ' + str(stopped) if stopped else 'not paused'}")
                if stopped:
                    print(f"      resume with: sudo kill -CONT {' '.join(map(str, stopped))}"
                          f"   or end it: sudo kill -9 {' '.join(map(str, stopped))}")
    except KeyboardInterrupt:
        pass
    finally:
        s.stop()


def cmd_record(a) -> None:
    from .experiment import record, record_strace
    out = Path(a.traces)
    fn = record_strace if a.backend == "strace" else record
    fn(out, _lab(), reps=a.reps, n_files=a.files, only=a.only)
    _owner_fix(out, _lab())


def cmd_sweep(a) -> None:
    from . import report
    from .experiment import load, sweep
    files = sorted(Path(a.traces).glob("*.jsonl"))
    df = sweep(Path(a.traces))
    backend = load(files[0])[0].get("backend", "eBPF") if files else "eBPF"
    live = None
    if (Path(a.out) / "live.csv").exists():
        import pandas as pd
        live = pd.read_csv(Path(a.out) / "live.csv")
    events = sum(sum(1 for _ in open(f)) - 1 for f in files)
    report.write(df, Path(a.out), live, {"runs": len(files), "backend": backend, "events": events})
    _owner_fix(Path(a.out))
    print((Path(a.out) / "summary.md").read_text())


def cmd_live(a) -> None:
    from . import report
    from .detector import Config
    from .experiment import live
    ops = report.load_ops(Path(a.out))
    if a.key:
        op = next((o for o in ops if o["key"] == a.key), {"key": a.key, "T": 8, "H": 30, "scoring": "destructive"})
    elif ops:
        op = min(ops, key=lambda o: (o["files_lost"], o["key"] == "tree"))   # prefer the narrower key on ties
    else:
        op = {"key": "family", "T": 8, "H": 30, "scoring": "destructive"}
    cfg = Config(key=op["key"], threshold=float(op["T"]), half_life=float(op["H"]),
                 w_random_new=0.0 if op.get("scoring", "destructive") == "destructive" else 1.0)
    print(f"live runs with {cfg.label()}")
    df = live(_lab(), cfg, reps=a.reps, n_files=a.files, only=a.only)
    Path(a.out).mkdir(parents=True, exist_ok=True)
    df.to_csv(Path(a.out) / "live.csv", index=False)
    _owner_fix(Path(a.out), _lab())


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="rguard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    p = sub.add_parser("protect")
    p.add_argument("--threshold", type=float, default=8.0)
    p.add_argument("--half-life", type=float, default=30.0)
    p.add_argument("--key", choices=["pid", "family", "tree"], default="family")
    p.add_argument("--scoring", choices=["destructive", "naive"], default="destructive")
    p.add_argument("--canary", action="store_true", help="also alert on any change to files named .~rguard-*")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("corpus")
    p.add_argument("dir")
    p.add_argument("--files", type=int, default=500)
    p = sub.add_parser("ransim")
    p.add_argument("dir")
    p.add_argument("-v", "--variant", default="inplace-rename", choices=list(ransim.VARIANTS))
    for name in ("restore", "damage"):
        sub.add_parser(name).add_argument("dir")
    for name in ("record", "live", "all"):
        p = sub.add_parser(name)
        p.add_argument("--reps", type=int, default=3)
        p.add_argument("--files", type=int, default=500)
        p.add_argument("--only", nargs="*", help="scenario names, e.g. ransim-slow zip")
        p.add_argument("--traces", default="traces")
        p.add_argument("--out", default="results")
        p.add_argument("--backend", choices=["ebpf", "strace"], default="ebpf")
        p.add_argument("--key", choices=["pid", "family", "tree"])
    p = sub.add_parser("sweep")
    p.add_argument("--traces", default="traces")
    p.add_argument("--out", default="results")
    a = ap.parse_args(argv)

    if a.cmd == "selftest":
        cmd_selftest(a)
    elif a.cmd == "protect":
        cmd_protect(a)
    elif a.cmd == "corpus":
        print(f"made {ransim.corpus(a.dir, n=a.files)} ({a.files} files)")
    elif a.cmd == "ransim":
        print(f"encrypted {ransim.run(a.dir, a.variant)} files - undo with: rguard restore {a.dir}")
    elif a.cmd == "restore":
        print(f"restored {ransim.restore(a.dir)} files; {ransim.damage(a.dir)}")
    elif a.cmd == "damage":
        print(json.dumps(ransim.damage(a.dir)))
    elif a.cmd == "record":
        cmd_record(a)
    elif a.cmd == "sweep":
        cmd_sweep(a)
    elif a.cmd == "live":
        cmd_live(a)
    elif a.cmd == "all":
        cmd_record(a)
        cmd_sweep(a)
        cmd_live(a)
        cmd_sweep(a)                     # again, so the summary includes the live runs


if __name__ == "__main__":
    main()
