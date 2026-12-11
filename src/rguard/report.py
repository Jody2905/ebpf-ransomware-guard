"""Turn sweep (and live) results into figures and a Markdown summary."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

# categorical slots in a validated order (adjacent pairs pass colour-blind and normal-vision checks)
SLOTS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"]
INK, MUTED, GRID, FALSE_ALARM = "#191919", "#666666", "#e6e6e6", "#f3d1d1"
KEYS = {"pid": "per process", "family": "per process + parent", "tree": "per process tree"}

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.titlesize": 11, "axes.titleweight": "bold",
    "axes.titlelocation": "left", "figure.dpi": 150,
})


def grid(df: pd.DataFrame) -> pd.DataFrame:
    """The main sweep (default entropy cut-off, format check on)."""
    return df[(df["E"] == 7.2) & df["verify"]]


SCORING = {"naive": "every random-looking write counts", "destructive": "only writes that destroy an original count"}


def summarize(df: pd.DataFrame) -> pd.DataFrame:
    """One row per setting: how attacks fared and how many ordinary runs were flagged."""
    rows = []
    for (key, scoring, H, T, E, verify), g in df.groupby(["key", "scoring", "H", "T", "E", "verify"]):
        r, b, enc = g[g["label"] == "ransomware"], g[g["label"] == "benign"], g[g["label"] == "benign-encryption"]
        rows.append({
            "key": key, "scoring": scoring, "H": H, "T": T, "E": E, "verify": verify,
            "stopped": r["stopped"].mean(), "files_lost": r["files_lost"].mean(),
            "share_lost": (r["files_lost"] / r["files_total"].where(r["files_total"] > 0)).mean(),
            "latency_ms": r["latency_ms"].median(),
            "false_alarm_runs": int(b["flagged"].sum()), "benign_runs": len(b),
            "noise_alerts": int(g["noise_alerts"].sum()),
            "legit_encryption_flagged": enc["flagged"].mean() if len(enc) else None,
        })
    return pd.DataFrame(rows)


def operating_points(s: pd.DataFrame) -> pd.DataFrame:
    """Per scoring key: the setting with no false alarms (ordinary programs and background noise)
    that loses the fewest files."""
    ok = s[(s["false_alarm_runs"] == 0) & (s["noise_alerts"] == 0)]
    if ok.empty:
        return ok
    ok = ok.assign(_k=ok["key"].map({k: i for i, k in enumerate(KEYS)}))
    return ok.sort_values(["_k", "files_lost", "T", "H"]).groupby(["key", "scoring"], as_index=False, sort=False).first() \
        .sort_values("_k").drop(columns="_k")


def fig_tradeoff(df: pd.DataFrame, s: pd.DataFrame, path: Path) -> None:
    keys = [k for k in KEYS if k in set(s["key"])]
    scorings = [x for x in SCORING if x in set(s["scoring"])]
    fig, axes = plt.subplots(len(scorings), len(keys), figsize=(4.2 * len(keys), 3.3 * len(scorings)),
                             sharey=True, sharex=True, squeeze=False)
    for r, scoring in enumerate(scorings):
        for c, key in enumerate(keys):
            ax = axes[r][c]
            sk = s[(s["key"] == key) & (s["scoring"] == scoring)]
            for i, (H, g) in enumerate(sk.groupby("H")):
                g = g.sort_values("T")
                ax.plot(g["T"], g["files_lost"], color=SLOTS[i % 5], lw=2, marker="o", ms=4,
                        label=f"half-life {H:g} s")
                fa = g[(g["false_alarm_runs"] > 0) | (g["noise_alerts"] > 0)]
                ax.scatter(fa["T"], fa["files_lost"], s=70, facecolors="none", edgecolors=INK, lw=1.2, zorder=3)
            ax.set_title(f"{KEYS[key]}, {scoring} scoring", fontsize=10)
            ax.set_xscale("log", base=2)
            ax.set_yscale("symlog", linthresh=1)
            ax.set_yticks([0, 1, 2, 5, 10, 20, 50, 100, 300])
            ax.yaxis.set_major_formatter(matplotlib.ticker.ScalarFormatter())
            ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
            ax.grid(color=GRID, lw=0.6)
            ax.set_axisbelow(True)
            if r == len(scorings) - 1:
                ax.set_xlabel("alert threshold T")
        axes[r][0].set_ylabel("files lost per attack (mean)")
    h, l = axes[0][0].get_legend_handles_labels()
    h.append(plt.Line2D([], [], marker="o", ls="", mfc="none", mec=INK, ms=8))
    l.append("an ordinary program or background process is flagged")
    fig.legend(h, l, loc="lower center", ncol=len(l), frameon=False, bbox_to_anchor=(0.5, -0.02))
    fig.suptitle("Lower thresholds stop attacks sooner, until ordinary programs start getting flagged",
                 x=0.01, ha="left", fontweight="bold", color=INK)
    fig.tight_layout(rect=(0, 0.05, 1, 0.95))
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def fig_variants(df: pd.DataFrame, ops: pd.DataFrame, path: Path) -> None:
    r = df[df["label"] == "ransomware"]
    variants = sorted(r["scenario"].unique())
    fig, ax = plt.subplots(figsize=(8, 0.5 * len(variants) + 1.6))
    n = len(ops)
    for i, op in enumerate(ops.itertuples()):
        sel = r[(r["key"] == op.key) & (r["scoring"] == op.scoring) & (r["H"] == op.H) & (r["T"] == op.T)]
        lost = sel.groupby("scenario")["files_lost"].mean().reindex(variants)
        y = [v + (i - (n - 1) / 2) * 0.8 / n for v in range(len(variants))]
        ax.barh(y, lost, height=0.8 / n - 0.03, color=SLOTS[i % 5],
                label=f"{KEYS[op.key]}, {op.scoring} (T={op.T:g}, H={op.H:g}s)")
    ax.set_yticks(range(len(variants)), [v.removeprefix("ransim-") for v in variants])
    ax.invert_yaxis()
    ax.set_xscale("symlog", linthresh=1)
    ax.set_xticks([0, 1, 2, 5, 10, 20, 50, 100, 300])
    ax.xaxis.set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax.xaxis.set_minor_locator(matplotlib.ticker.NullLocator())
    ax.set_xlabel("files encrypted before the attack was stopped (mean of runs)")
    ax.set_title("Damage per attack variant, at each key's best false-alarm-free setting")
    ax.grid(axis="x", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0, colors=INK)
    ax.legend(frameon=False, loc="lower right", fontsize=9)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


PCT = {"share_lost", "legit_encryption_flagged", "stopped"}


def _md(t: pd.DataFrame) -> str:
    t = t.reset_index(drop=True)
    cols = [str(c) for c in t.columns]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for row in t.itertuples(index=False):
        cells = []
        for col, v in zip(cols, row):
            if isinstance(v, (float, int)) and not isinstance(v, bool) and pd.isna(v):
                cells.append("")
            elif col in PCT and isinstance(v, (float, int)) and not isinstance(v, bool):
                cells.append(f"{v:.0%}")
            elif isinstance(v, float):
                cells.append(f"{v:.3g}" if abs(v) < 100 else f"{v:,.0f}")
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def write(df: pd.DataFrame, out: Path, live: pd.DataFrame | None = None, meta: dict | None = None) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    figs = out / "figures"
    figs.mkdir(exist_ok=True)
    df.to_csv(out / "sweep.csv", index=False)
    g = grid(df)
    s = summarize(g)
    ops = operating_points(s)
    fig_tradeoff(g, s, figs / "tradeoff.png")
    if not ops.empty:
        fig_variants(g, ops, figs / "variants.png")

    r = g[g["label"] == "ransomware"]
    lines = ["# Results", ""]
    if meta:
        lines += [f"{meta.get('runs', '?')} recorded runs ({meta.get('backend', 'eBPF')}), "
                  f"{meta.get('events', 0):,} file events.", ""]
    lines += ["## Best setting per scoring key (no false alarms)", "",
              "A false alarm is any ordinary program flagged in any run, or any alert on a background process. "
              "\"stopped\" = the attack was halted before it finished; \"files_lost\" = files encrypted first.", ""]
    for (key, scoring), g2 in s.groupby(["key", "scoring"]):
        if not ((g2["false_alarm_runs"] == 0) & (g2["noise_alerts"] == 0)).any():
            worst = (g[(g["key"] == key) & (g["scoring"] == scoring) & (g["label"] == "benign") & g["flagged"]]
                     ["scenario"].value_counts().index.tolist())
            lines += [f"- {KEYS[key]}, {scoring} scoring: **no setting is free of false alarms** "
                      f"(always flags: {', '.join(worst[:3]) or 'background processes'})."]
    lines += [""]
    if ops.empty:
        lines += ["No setting was free of false alarms.", ""]
    else:
        lines += [_md(ops[["key", "scoring", "T", "H", "stopped", "files_lost", "share_lost", "latency_ms",
                           "legit_encryption_flagged"]].round(3)), "", "![](figures/tradeoff.png)", "",
                  "## Damage per attack variant", "", "![](figures/variants.png)", ""]
        per = []
        for op in ops.itertuples():
            sel = r[(r["key"] == op.key) & (r["scoring"] == op.scoring) & (r["H"] == op.H) & (r["T"] == op.T)]
            t = sel.groupby("scenario").agg(stopped=("stopped", "mean"), files_lost=("files_lost", "mean"),
                                            of_files=("files_total", "mean"), latency_ms=("latency_ms", "median"))
            t.insert(0, "setting", f"{op.key}/{op.scoring}")
            per.append(t.reset_index())
        lines += [_md(pd.concat(per).round(1)), ""]

    b = g[g["label"] != "ransomware"]
    first = (b[b["flagged"]].groupby(["key", "scoring", "scenario", "H"])["T"].max().unstack("H"))
    lines += ["## Ordinary programs: highest threshold at which each is flagged", "",
              "(empty = never flagged at any threshold tested; higher = more ransomware-like)", "",
              _md(first.reset_index()) if not first.empty else "No ordinary program was ever flagged.", ""]

    abl_e = df[(df["H"] == 30) & (df["T"] == 8) & (df["key"] == "tree") & (df["scoring"] == "destructive") & df["verify"]]
    if abl_e["E"].nunique() > 1:
        t = abl_e[abl_e["label"] == "ransomware"].pivot_table(index="scenario", columns="E", values="files_lost")
        lines += ["## Entropy cut-off (process tree, destructive scoring, T=8, H=30 s): files lost", "",
                  _md(t.round(1).reset_index()), ""]
        fa = abl_e[abl_e["label"] == "benign"].groupby("E")["flagged"].sum()
        lines += ["False alarm runs by cut-off: " + ", ".join(f"{e:g} bits: {int(v)}" for e, v in fa.items()), ""]
    nv = df[~df["verify"] & (df["key"] == "tree") & (df["H"] == 30)]
    if len(nv):
        yes = g[(g["key"] == "tree") & (g["scoring"] == "destructive") & (g["H"] == 30)]
        spoof = lambda d: d[d["scenario"] == "ransim-magic-spoof"].groupby("T")["files_lost"].mean()  # noqa: E731
        t = pd.DataFrame({"format check on": spoof(yes), "format check off": spoof(nv)})
        if not t.empty:
            lines += ["## Faked file headers (magic-spoof, process tree, H=30 s): files lost", "",
                      "Without checking the file's structure, a fake zip header hides the encryption, and only the "
                      "renames are left to catch it.", "", _md(t.round(1).reset_index()), ""]
    if live is not None and len(live):
        lines += ["## Live runs (processes really stopped)", ""]
        rr = live[live["label"] == "ransomware"].groupby("scenario").agg(
            stopped=("stopped", "mean"), files_lost=("files_lost", "mean"), of_files=("files", "mean"),
            time_to_stop_ms=("time_to_stop_ms", "median"))
        lines += [_md(rr.round(1).reset_index()), ""]
        bb = live[live["label"] != "ransomware"].groupby("scenario")["stopped"].sum()
        lines += ["Ordinary programs stopped: " + (", ".join(f"{k} ({int(v)})" for k, v in bb.items() if v) or "none"), ""]
        live.to_csv(out / "live.csv", index=False)
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "operating_points.json").write_text(ops.to_json(orient="records", indent=1) if not ops.empty else "[]")
    return out


def load_ops(out: Path) -> list[dict]:
    f = out / "operating_points.json"
    return json.loads(f.read_text()) if f.exists() else []
