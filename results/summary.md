# Results

69 recorded runs (eBPF), 65,820 file events.

## Best setting per scoring key (no false alarms)

A false alarm is any ordinary program flagged in any run, or any alert on a background process. "stopped" = the attack was halted before it finished; "files_lost" = files encrypted first.

- per process + parent, naive scoring: **no setting is free of false alarms** (always flags: encrypted-backup).
- per process, naive scoring: **no setting is free of false alarms** (always flags: encrypted-backup).
- per process tree, naive scoring: **no setting is free of false alarms** (always flags: encrypted-backup).

| key | scoring | T | H | stopped | files_lost | share_lost | latency_ms | legit_encryption_flagged |
|---|---|---|---|---|---|---|---|---|
| pid | destructive | 2 | 5 | 89% | 57.3 | 12% | 0.085 | 0% |
| family | destructive | 2 | 5 | 100% | 1.56 | 0% | 0.085 | 0% |
| tree | destructive | 2 | 5 | 100% | 1.56 | 0% | 0.085 | 100% |

![](figures/tradeoff.png)

## Damage per attack variant

![](figures/variants.png)

| scenario | setting | stopped | files_lost | of_files | latency_ms |
|---|---|---|---|---|---|
| ransim-copy-delete | pid/destructive | 100% | 3 | 500 | 1.6 |
| ransim-fork-per-file | pid/destructive | 0% | 500 | 500 | 0.1 |
| ransim-inplace-norename | pid/destructive | 100% | 2 | 500 | 0.4 |
| ransim-inplace-rename | pid/destructive | 100% | 1 | 500 | 0.1 |
| ransim-intermittent | pid/destructive | 100% | 3 | 500 | 1.1 |
| ransim-magic-spoof | pid/destructive | 100% | 1 | 500 | 0.1 |
| ransim-multiproc | pid/destructive | 100% | 4 | 500 | 0 |
| ransim-partial | pid/destructive | 100% | 1 | 500 | 0.1 |
| ransim-slow | pid/destructive | 100% | 1 | 60 | 0.1 |
| ransim-copy-delete | family/destructive | 100% | 3 | 500 | 1.6 |
| ransim-fork-per-file | family/destructive | 100% | 1 | 500 | 0.1 |
| ransim-inplace-norename | family/destructive | 100% | 2 | 500 | 0.4 |
| ransim-inplace-rename | family/destructive | 100% | 1 | 500 | 0.1 |
| ransim-intermittent | family/destructive | 100% | 3 | 500 | 1.1 |
| ransim-magic-spoof | family/destructive | 100% | 1 | 500 | 0.1 |
| ransim-multiproc | family/destructive | 100% | 1 | 500 | 0 |
| ransim-partial | family/destructive | 100% | 1 | 500 | 0.1 |
| ransim-slow | family/destructive | 100% | 1 | 60 | 0.1 |
| ransim-copy-delete | tree/destructive | 100% | 3 | 500 | 1.6 |
| ransim-fork-per-file | tree/destructive | 100% | 1 | 500 | 0.1 |
| ransim-inplace-norename | tree/destructive | 100% | 2 | 500 | 0.4 |
| ransim-inplace-rename | tree/destructive | 100% | 1 | 500 | 0.1 |
| ransim-intermittent | tree/destructive | 100% | 3 | 500 | 1.1 |
| ransim-magic-spoof | tree/destructive | 100% | 1 | 500 | 0.1 |
| ransim-multiproc | tree/destructive | 100% | 1 | 500 | 0 |
| ransim-partial | tree/destructive | 100% | 1 | 500 | 0.1 |
| ransim-slow | tree/destructive | 100% | 1 | 60 | 0.1 |

## Ordinary programs: highest threshold at which each is flagged

(empty = never flagged at any threshold tested; higher = more ransomware-like)

| key | scoring | scenario | 5 | 30 | 120 | 600 |
|---|---|---|---|---|---|---|
| family | naive | encrypted-backup | 48 | 48 | 48 | 48 |
| pid | naive | encrypted-backup | 48 | 48 | 48 | 48 |
| tree | destructive | openssl-encrypt | 8 | 8 | 8 | 8 |
| tree | naive | encrypted-backup | 48 | 48 | 48 | 48 |
| tree | naive | openssl-encrypt | 48 | 48 | 48 | 48 |

## Entropy cut-off (process tree, destructive scoring, T=8, H=30 s): files lost

| scenario | 6.0 | 6.5 | 7.0 | 7.2 | 7.5 |
|---|---|---|---|---|---|
| ransim-copy-delete | 9 | 9 | 9 | 9 | 9 |
| ransim-fork-per-file | 4 | 4 | 4 | 4 | 4 |
| ransim-inplace-norename | 6 | 6 | 6 | 6 | 6 |
| ransim-inplace-rename | 4 | 4 | 4 | 4 | 4 |
| ransim-intermittent | 4 | 4 | 6.3 | 7.3 | 7.3 |
| ransim-magic-spoof | 4 | 4 | 4 | 4 | 4 |
| ransim-multiproc | 4 | 4 | 4 | 4 | 4 |
| ransim-partial | 4 | 4 | 4 | 4 | 4 |
| ransim-slow | 4 | 4 | 4 | 4 | 4 |

False alarm runs by cut-off: 6 bits: 0, 6.5 bits: 0, 7 bits: 0, 7.2 bits: 0, 7.5 bits: 0

## Faked file headers (magic-spoof, process tree, H=30 s): files lost

Without checking the file's structure, a fake zip header hides the encryption, and only the renames are left to catch it.

| T | format check on | format check off |
|---|---|---|
| 2 | 1 | 3 |
| 3 | 2 | 4 |
| 4 | 2 | 5 |
| 5 | 3 | 6 |
| 6 | 3 | 7 |
| 8 | 4 | 9 |
| 10 | 5 | 11 |
| 12 | 5 | 13 |
| 16 | 7 | 17 |
| 20 | 9 | 21 |
| 24 | 10 | 25 |
| 32 | 13 | 33 |
| 48 | 20 | 49 |

## Live runs (processes really stopped)

| scenario | stopped | files_lost | of_files | time_to_stop_ms |
|---|---|---|---|---|
| ransim-copy-delete | 100% | 6.3 | 500 | 120 |
| ransim-fork-per-file | 100% | 3 | 500 | 105 |
| ransim-inplace-norename | 100% | 8.7 | 500 | 106 |
| ransim-inplace-rename | 100% | 3.3 | 500 | 116 |
| ransim-intermittent | 100% | 7.7 | 500 | 114 |
| ransim-magic-spoof | 100% | 3.7 | 500 | 116 |
| ransim-multiproc | 100% | 151 | 500 | 162 |
| ransim-partial | 100% | 5.3 | 500 | 117 |
| ransim-slow | 100% | 1 | 500 | 116 |

Ordinary programs stopped: none

