# rguard: catching ransomware in the Linux kernel with eBPF

Ransomware does something ordinary programs rarely do: it rewrites many of your files, one after another,
with content that looks like random noise, and often renames or deletes the originals. **rguard** watches
every process's file activity from inside the kernel with eBPF, scores how ransomware-like it is, and
**pauses** the process the moment it crosses a threshold.

The research question is the trade-off at the heart of every behavioural detector:
**how many files are lost before an attack is stopped, versus how often ordinary programs get flagged**
(compressing a folder, a `git commit`, a backup, a batch edit all write many files too).

## How it works

```
 kernel (eBPF, via bpftrace)          user space (Python)
 ───────────────────────────          ─────────────────────────────────────────────
 openat / write / close     ──┐
 rename / unlink            ──┼──►  events ──► content check ──► score ──► SIGSTOP
 fork (process tree)        ──┘     per process   at close        decays    (pause,
 bytes summed in-kernel,                          entropy +       over      reversible)
 reported once per file                           format check    time
```

**Signals** (each adds to a process's score):

| Signal | Weight | Why |
|---|---|---|
| Random-looking write: entropy ≥ 7.2 bits/byte and no genuine file-format signature | +1.5 if it modified an existing file in place; a new file +1 ("naive" scoring) or 0 ("destructive" scoring) | Encrypted data looks random. So does compressed data, but zip, gzip, PNG, JPEG and others announce their format |
| Rename to an extension no ordinary program uses (`.locked`, `.enc`, ...) | +1 | The classic ransomware calling card |
| Deleting a file right after writing a random-looking copy of it | +1 | The copy-then-delete pattern |
| (optional) touching a decoy "canary" file | instant alert | |

"Destructive" scoring exists because of encrypted backup tools (restic, borg): they too write many
random-looking files with no format signature, but into new files, leaving the originals intact.
Ransomware's writes destroy the original: in place, then renamed, or followed by a delete.

The score **decays** with a half-life *H*, so a burst of damage crosses the threshold *T* quickly, while
the same actions spread thinly over hours fade away. Scores are kept **per process**, **per process and
parent**, or **per process tree**: the last two catch attacks that split the work across many processes.

Two details matter more than they look:

- **Format signatures are verified, not trusted.** A zip header costs an attacker 4 bytes. rguard checks the
  rest of the structure (the zip directory at the end, PNG's end chunk, that gzip data really decompresses...),
  so a fake header doesn't hide encrypted content.
- **The close-then-rename race.** Ransomware encrypts a file, closes it and renames it within microseconds,
  so by the time user space reads the file, it has moved. rguard holds the close back until the rename shows
  where the file went. Without this, the content check silently misses most files of fast attacks.

## The test ransomware (safe by construction)

`rguard ransim` behaves like ransomware at the file-system level, in nine variants:

| Variant | What it does |
|---|---|
| inplace-rename | encrypt each file in place, rename to `.locked` |
| inplace-norename | encrypt in place, keep the name |
| copy-delete | write an encrypted `.enc` copy, delete the original |
| partial | encrypt only the first 4 KB of each file (fast; used by real families) |
| intermittent | encrypt every other 16-byte block (keeps entropy lower) |
| slow | one file every 2 seconds |
| multiproc | split across 4 worker processes |
| fork-per-file | a new short-lived process for every file |
| magic-spoof | prepend a fake zip header to each encrypted file |

It **cannot** harm real files. It only works inside a folder made by `rguard corpus` (500 realistic office
files: documents, spreadsheets, photos, source code). It only encrypts files listed in that folder's manifest
whose content still matches. It refuses `/mnt` (the Windows drives in WSL). Every change is journalled with
the key, so `rguard restore` puts everything back exactly. There is no network, persistence or spreading.

**Ordinary programs** used for the false-alarm test: `tar czf`, `zip -r`, `gzip -r` (compresses and deletes
originals), `xz`, `cp -r`, `rsync`, `sed -i` on many files, `git add && commit`, compiling C files, rewriting
JSON, SQLite inserts, re-saving photos, an encrypted backup tool (restic-style encrypted chunks), and `openssl enc` on many files (legitimate bulk encryption, reported
separately because no behavioural detector can tell it apart from ransomware).

## Results

Recorded on a laptop running WSL2 (Ubuntu 24.04, Linux 6.18, bpftrace 0.20.2): **69 runs** (every scenario
three times, 500 files each), **65,820 file events** captured by eBPF. Two kinds of measurement:

- **Replay:** the recordings are fed back through the detector for every setting (3 scoring keys × 2 scoring
  modes × 4 half-lives × 13 thresholds), with an instant decision. This is how many files the *method* lets
  through.
- **Live:** the attacks run again while rguard really pauses them, so the time to get events from the kernel to
  a decision is included. This is how many files the *system* lets through.

Full tables are in [`results/summary.md`](results/summary.md).

### 1. Every attack variant was stopped within a few files, with no false alarms

![Files lost versus threshold](results/figures/tradeoff.png)

The best setting groups each process with its parent, and counts only writes that destroy an original
(threshold 2, half-life 5 s). Replayed, it **stopped all 27 attack runs, losing 1-3 files out of 500 (1.6 on
average)**. It did that **without flagging any of the 14 ordinary programs**, in any run, or any background
process on the system.

Live, with processes really paused:

| Attack variant | Files lost (of 500) |
|---|---|
| slow (one file every 2 s) | 1 |
| fork-per-file | 3 |
| inplace-rename (classic) | 3.3 |
| magic-spoof (fake zip header) | 3.7 |
| partial (first 4 KB only) | 5.3 |
| copy-delete | 6.3 |
| intermittent (every other block) | 7.7 |
| inplace-norename | 8.7 |
| multiproc (4 parallel workers) | 151 |

No ordinary program was paused.

### 2. Counting every random-looking write is unusable: encrypted backups always trip it

With "naive" scoring, where every random-looking new file counts, **no setting was free of false alarms**, for
any way of grouping processes. The encrypted backup workload (restic-style encrypted chunks) was flagged at
every threshold tested, up to 48. Counting only writes that destroy an original (in place, then renamed, or
followed by a delete) **removed every false alarm, and caught every attack just as fast**.

### 3. Scoring each process alone is beaten by one process per file

![Damage per attack variant](results/figures/variants.png)

Per-process scoring stopped 8 of 9 variants after 1-4 files. It **never stopped fork-per-file**, which
encrypts each file in a new short-lived process, so no single process ever looks suspicious: **all 500 files
were lost**. Adding each process's score to its parent's catches it after 1 file. Scoring the whole process
tree catches it too, but also flagged legitimate bulk encryption (`openssl enc` on many files) at thresholds up
to 8, which the parent-level score never did.

### 4. Detection in user space is the bottleneck for parallel attacks

Replayed with instant decisions, the parallel attack lost **1 file**. Live, it lost **151**. Single-process
attacks lost a few more files live than replayed (3-9 against 1-3). Four workers encrypting in parallel produce
events faster than they can travel from the kernel through bpftrace and Python to a pause. The method is fast
enough; the plumbing isn't. Enforcing inside the kernel (BPF LSM hooks or `bpf_send_signal`) is the fix this
points to.

### 5. Checking file structure halves the damage from faked headers

Prepending a 4-byte zip header hides encrypted content from a check that only reads the header. Checking the
rest of the structure (the zip directory at the end of the file) catches it. At threshold 8, with process-tree
scoring and half-life 30 s, a faked header **cost 9 files without the structure check, and 4 with it** (1
against 3 at threshold 2).

### 6. A lower entropy cut-off catches intermittent encryption sooner, at no cost here

Encrypting every other 16-byte block keeps entropy around 6.8 bits per byte, under the default 7.2 cut-off, so
only the renames give it away (7.3 files lost at threshold 8). At a cut-off of 6.5 it lost **4**, like every
other variant, and still produced **no false alarms**. 6.5 is a better default than 7.2 on this evidence.

### Caveats

These are 14 ordinary programs and one simulator, not a live user's whole week. Threshold 2 is the edge of the
range tested, so a busier machine might need a higher one (the default for `rguard protect` is a more
conservative 8). The simulator is fast: it encrypts 500 small files in a fraction of a second, which is what
makes the live delay visible.

## Run it

Needs Linux with eBPF (tested on WSL2, Ubuntu 24.04, kernel 6.18) and bpftrace.

```bash
sudo apt install -y bpftrace python3-venv zip xz-utils rsync
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                                    # 25 offline tests, no root needed

sudo .venv/bin/rguard selftest            # the sensor sees open/close/rename/delete
sudo .venv/bin/rguard all                 # record, sweep, live runs, report -> results/  (~30-40 min)

sudo .venv/bin/rguard protect --dry-run   # watch your own system; prints alerts, stops nothing
```

Try the protection yourself:

```bash
rguard corpus ~/rguard-lab/demo                     # a folder of test files
sudo .venv/bin/rguard protect                       # terminal 1
rguard ransim ~/rguard-lab/demo                     # terminal 2: the attack gets paused
rguard restore ~/rguard-lab/demo                    # put everything back
```

Two things specific to WSL, both handled automatically:

- bpftrace 0.20 fails with `kconfig.h file not found`, because WSL ships an incomplete kernel-headers folder.
  rguard runs bpftrace in a private mount namespace that hides the folder, so bpftrace uses the kernel's
  built-in type information (BTF) instead.
- WSL runs each distro in its own PID namespace, so the kernel's process numbers differ from the ones Linux
  programs see. The eBPF program translates every pid into the distro's numbering (from `struct pid`'s
  per-namespace list), so alerts name the right process. `rguard selftest` checks this. Before pausing anything,
  rguard also checks that the process's current name matches the one that raised the alert.

## Layout

```
src/rguard/
  rguard.bt          the eBPF program (bpftrace): file events and process tree from kernel tracepoints
  sensor.py          runs it, parses its output, samples written files at close
  events.py          event format, entropy, file-format signatures and structure checks, rename-race handling
  detector.py        the decaying score, three ways of grouping processes, canaries
  respond.py         pause / resume / kill
  ransim.py          the safe ransomware simulator, test corpus, restore
  workloads.py       the scenarios
  experiment.py      record, offline sweep, live runs
  strace_backend.py  slower stand-in sensor for machines without eBPF (used in development)
  report.py          figures and summary
```

## Limitations

- Detection happens in user space. Every event crosses from the kernel to Python before a decision, so a very
  fast attack can finish many files in that time: 151 files for the parallel attack (result 4). Enforcing inside the kernel (BPF LSM hooks, or
  `bpf_send_signal`) would close that gap, and is the natural next step.
- Content is sampled at the start, middle and end of each file. An attack that encrypts only regions in between
  would not raise entropy there, and would be caught only by its renames.
- A process that encrypts in place, without renaming, using a cipher that keeps entropy low (or that writes
  very slowly) is hard for any behavioural detector.
- The simulator imitates ransomware's file-system behaviour, not a particular real family.
- Paths longer than 128 characters are cut short by the sensor (a bpftrace string limit).

## Author

Jody-Ann Trimmingham ([@Jody2905](https://github.com/Jody2905)).
