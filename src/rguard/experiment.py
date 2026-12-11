"""Experiments.

record   run every scenario under the eBPF sensor and save the raw events (needs root, ~15 min)
sweep    replay the recordings through the detector for many settings (offline, no root)
live     run the simulator and the ordinary programs with the detector really stopping processes,
         and count the files actually lost (needs root)
"""
from __future__ import annotations

import json
import math
import os
import pwd
import shutil
import subprocess
import time
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

import pandas as pd

from . import ransim, respond
from .detector import Config, Detector
from .events import Event
from .workloads import ransomware, scenarios


# ---- running a scenario as the normal user ------------------------------------------
def _user():
    name = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    pw = pwd.getpwnam(name)
    return pw.pw_uid, pw.pw_gid, pw.pw_dir, name


def _chown(path: Path, uid: int, gid: int):
    for p in [path, *path.rglob("*")]:
        os.chown(p, uid, gid)


def prepare(lab: Path, run_name: str, seed: int, n_files: int) -> Path:
    uid, gid, _, _ = _user()
    run = lab / "runs" / run_name
    if run.exists():
        shutil.rmtree(run)
    data = ransim.corpus(run / "data", n=n_files, seed=seed)
    _chown(lab, uid, gid)
    return data


def _env_kw():
    uid, gid, home, name = _user()
    src = str(Path(__file__).resolve().parents[1])
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "USER": name, "LANG": "C.UTF-8",
           "PYTHONPATH": src}
    kw = {"user": uid, "group": gid, "extra_groups": []} if os.geteuid() == 0 and uid != 0 else {}
    return env, kw


def launch(cmd: str, cwd: Path) -> subprocess.Popen:
    env, kw = _env_kw()
    return subprocess.Popen(["bash", "-c", cmd], cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, **kw)


# ---- record -------------------------------------------------------------------------
def record_strace(out_dir: Path, lab: Path, reps: int = 3, n_files: int = 500, only: list[str] | None = None,
                  log=print) -> None:
    """Same recordings, captured with strace instead of eBPF (no root needed, much slower)."""
    from .strace_backend import StraceRun
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, (label, cmd, missing) in scenarios().items():
        if (only and name not in only) or missing:
            continue
        for rep in range(reps):
            data = prepare(lab, f"{name}-{rep}", seed=rep + 1, n_files=n_files)
            command = ransomware(str(data), name.removeprefix("ransim-"), rep + 1) if cmd is None else cmd
            env, kw = _env_kw()
            run = StraceRun(command, str(data), env, kw)
            evs = list(run.events())
            meta = {"scenario": name, "label": label, "rep": rep, "root_pid": run.root_pid,
                    "start": evs[0].ts if evs else 0, "end": evs[-1].ts if evs else 0, "backend": "strace",
                    "returncode": run.proc.returncode, "data_dir": str(data)}
            with open(out_dir / f"{name}-{rep}.jsonl", "w") as f:
                f.write(json.dumps({"meta": meta}) + "\n")
                for e in evs:
                    f.write(json.dumps(e.to_dict()) + "\n")
            log(f"  {name:22s} rep {rep}  {len(evs):6d} events")
            shutil.rmtree(data.parent, ignore_errors=True)


def record(out_dir: Path, lab: Path, reps: int = 3, n_files: int = 500, only: list[str] | None = None,
           log=print) -> None:
    from .sensor import Sensor
    out_dir.mkdir(parents=True, exist_ok=True)
    sensor = Sensor()
    q = sensor.threaded()
    buffer: list[Event] = []

    def drain():
        while not q.empty():
            ev = q.get_nowait()
            if ev is not None:
                buffer.append(ev)

    try:
        for name, (label, cmd, missing) in scenarios().items():
            if only and name not in only:
                continue
            if missing:
                log(f"  skip {name}: missing {', '.join(missing)}")
                continue
            for rep in range(reps):
                data = prepare(lab, f"{name}-{rep}", seed=rep + 1, n_files=n_files)
                command = ransomware(str(data), name.removeprefix("ransim-"), rep + 1) if cmd is None else cmd
                time.sleep(0.5)
                drain()
                buffer.clear()
                start = time.monotonic_ns()
                p = launch(command, data)
                try:
                    p.wait(timeout=900)
                except subprocess.TimeoutExpired:
                    p.kill()
                end = time.monotonic_ns()
                time.sleep(1.0)                               # let the last events arrive
                drain()
                evs = sorted((e for e in buffer if start - 50_000_000 <= e.ts <= end + 500_000_000), key=lambda e: e.ts)
                meta = {"scenario": name, "label": label, "rep": rep, "root_pid": p.pid, "start": start,
                        "end": end, "returncode": p.returncode, "lost_events_total": sensor.lost,
                        "data_dir": str(data), "files": ransim.damage(data)["files"] if label == "ransomware" else None}
                with open(out_dir / f"{name}-{rep}.jsonl", "w") as f:
                    f.write(json.dumps({"meta": meta}) + "\n")
                    for e in evs:
                        f.write(json.dumps(e.to_dict()) + "\n")
                err = (p.stderr.read() or b"").decode(errors="replace").strip()
                log(f"  {name:22s} rep {rep}  {len(evs):6d} events  {(end - start) / 1e9:6.1f}s"
                    f"{'  exit ' + str(p.returncode) + ': ' + err[-120:] if p.returncode else ''}")
                shutil.rmtree(data.parent, ignore_errors=True)
    finally:
        sensor.stop()
    log(f"lost events (sensor buffer overflow): {sensor.lost}")


def load(path: Path) -> tuple[dict, list[Event]]:
    with open(path) as f:
        meta = json.loads(f.readline())["meta"]
        return meta, [Event.from_dict(json.loads(line)) for line in f]


# ---- offline sweep ----------------------------------------------------------------
def workload_pids(meta: dict, events: list[Event]) -> set[int]:
    """The scenario's own processes: everything descended from the process we launched."""
    parent = {}
    for e in events:
        parent.setdefault(e.pid, e.ppid)
        if e.kind == "F":
            parent[e.pid] = e.ppid
    root, mine = meta["root_pid"], set()
    for pid in parent:
        p, seen = pid, 0
        while p and p != root and seen < 64:
            p, seen = parent.get(p), seen + 1
        if p == root:
            mine.add(pid)
    return mine | {root}


def crossing(points: list[tuple[int, float]], half_life: float, threshold: float) -> int | None:
    """First time a decaying score built from (ts, weight) points reaches the threshold."""
    score, last = 0.0, None
    for ts, w in points:
        if last is not None:
            score *= math.pow(0.5, (ts - last) / 1e9 / half_life)
        score += w
        last = ts
        if score >= threshold:
            return ts
    return None


def _damage_events(meta: dict, events: list[Event], mine: set[int]) -> list[Event]:
    """Writes by the simulator to protected files (each one is a file lost)."""
    data = meta["data_dir"]
    return [e for e in events if e.kind == "C" and e.pid in mine and (e.nbytes or 0) > 0
            and e.path.startswith(data) and "/.rguard-" not in e.path]


def evaluate(traces: list[tuple[dict, list[Event]]], base: Config, half_lives, thresholds) -> pd.DataFrame:
    rows = []
    for meta, events in traces:
        mine = workload_pids(meta, events)
        det = Detector(replace(base, threshold=float("inf")))
        det.log = []
        parent = {}
        for e in events:
            parent.setdefault(e.pid, e.ppid)
            det.feed(e)
        keys = {pid: det.keys_for(pid) for pid in set(parent) | mine}
        per_key: dict[int, list] = defaultdict(list)
        for ts, k, w in det.log:
            per_key[k].append((ts, w))
        dmg = _damage_events(meta, events, mine) if meta["label"] == "ransomware" else []
        first = dmg[0].ts if dmg else None
        for H in half_lives:
            for T in thresholds:
                fire = {k: crossing(p, H, T) for k, p in per_key.items()}
                fire = {k: t for k, t in fire.items() if t is not None}

                def stop_time(pid):
                    ts = [fire[k] for k in keys.get(pid, [pid]) if k in fire]
                    return min(ts) if ts else None

                mine_fired = sorted(t for t in (stop_time(p) for p in mine) if t is not None)
                noise = [k for k in fire if k not in mine and not (det.descendants(k) & mine)]
                row = {"scenario": meta["scenario"], "label": meta["label"], "rep": meta["rep"],
                       "key": base.key, "scoring": base.scoring, "E": base.min_entropy, "verify": base.verify_magic,
                       "H": H, "T": T, "flagged": bool(mine_fired), "noise_alerts": len(noise)}
                if meta["label"] == "ransomware":
                    lost = sum(1 for e in dmg if (st := stop_time(e.pid)) is None or e.ts <= st)
                    total = len({e.path for e in dmg})
                    row.update(files_total=total, files_lost=lost, stopped=bool(mine_fired) and lost < total,
                               latency_ms=(mine_fired[0] - first) / 1e6 if mine_fired and first else None)
                rows.append(row)
    return pd.DataFrame(rows)


def sweep(trace_dir: Path, log=print) -> pd.DataFrame:
    files = sorted(trace_dir.glob("*.jsonl"))
    if not files:
        raise SystemExit(f"no traces in {trace_dir}: run `rguard record` first")
    traces = [load(f) for f in files]
    log(f"{len(traces)} recordings, {sum(len(e) for _, e in traces):,} events")
    H = [5, 30, 120, 600]
    T = [2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 24, 32, 48]
    parts = []
    for key in ("pid", "family", "tree"):
        for w_new in (1.0, 0.0):                         # naive vs destructive scoring
            parts.append(evaluate(traces, Config(key=key, w_random_new=w_new), H, T))
        log(f"  key={key} done")
    for E in (6.0, 6.5, 7.0, 7.5):                       # entropy cut-off, at the default T/H
        parts.append(evaluate(traces, Config(key="tree", w_random_new=0.0, min_entropy=E), [30], [8]))
    parts.append(evaluate(traces, Config(key="tree", w_random_new=0.0, verify_magic=False), [30], T))
    return pd.concat(parts, ignore_index=True)


# ---- live: really stop processes -----------------------------------------------------
def live(lab: Path, cfg: Config, reps: int = 3, n_files: int = 500, only: list[str] | None = None,
         log=print) -> pd.DataFrame:
    from .sensor import Sensor
    sensor = Sensor()
    q = sensor.threaded()
    rows = []
    try:
        for name, (label, cmd, missing) in scenarios().items():
            if (only and name not in only) or missing:
                continue
            for rep in range(reps):
                data = prepare(lab, f"live-{name}-{rep}", seed=rep + 1, n_files=n_files)
                command = ransomware(str(data), name.removeprefix("ransim-"), rep + 1) if cmd is None else cmd
                det = Detector(cfg)
                while not q.empty():
                    q.get_nowait()
                p = launch(command, data)
                start, alert, stopped, t_stop = time.monotonic_ns(), None, [], None
                mine, last_mine = {p.pid}, time.monotonic()
                while True:
                    try:
                        ev = q.get(timeout=0.05)
                    except Exception:
                        ev = None
                    if ev:
                        if ev.ppid in mine or ev.pid in mine:
                            mine.add(ev.pid)
                            last_mine = time.monotonic()
                        a = det.feed(ev)
                        if a and (a.pids & mine or a.key in mine):
                            alert = alert or a
                            stopped += respond.stop(a.pids, expect={q: det.comm.get(q, "") for q in a.pids})
                            t_stop = t_stop or time.monotonic_ns()
                    if p.poll() is not None:
                        break
                    if stopped and time.monotonic() - last_mine > 1.5:
                        break                     # every process of the scenario is frozen or idle
                    if time.monotonic_ns() - start > 900e9:
                        break
                late = False
                if p.poll() is not None and not alert:        # finished first: would the alert have come at all?
                    t_end = time.monotonic()
                    while time.monotonic() - t_end < 1.5:
                        try:
                            ev = q.get(timeout=0.05)
                        except Exception:
                            continue
                        if ev:
                            if ev.ppid in mine:
                                mine.add(ev.pid)
                            a = det.feed(ev)
                            late = late or bool(a and (a.pids & mine or a.key in mine))
                respond.kill(stopped + [p.pid])
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                row = {"scenario": name, "label": label, "rep": rep, "stopped": bool(alert), "alert_too_late": late,
                       "reason": alert.reason if alert else None, "comm": alert.comm if alert else None,
                       "time_to_stop_ms": (t_stop - start) / 1e6 if t_stop else None}
                if label == "ransomware":
                    d = ransim.damage(data)
                    row.update(files=d["files"], files_lost=d["damaged"])
                    ransim.restore(data)
                rows.append(row)
                status = "STOPPED " + str(alert.comm) if alert else ("alert came too late" if late else "not stopped")
                log(f"  {name:22s} rep {rep}  {status:24s}"
                    f"{'  lost ' + str(row.get('files_lost')) + '/' + str(row.get('files')) if label == 'ransomware' else ''}")
                shutil.rmtree(data.parent, ignore_errors=True)
    finally:
        sensor.stop()
    return pd.DataFrame(rows)
