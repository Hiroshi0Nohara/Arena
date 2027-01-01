# NetForge Reach13 — true-nature upgrade of your 2022 PS1

For: Windows 11 Pro 26H2 (26300.10251) · HP EliteBook 845 G8 · Ryzen 7 PRO 5850U ·
Realtek RTL8822CE · BSNL home 2.4 GHz (ground floor, ch 6) + office 5 GHz ·
60–80% on AC (solar), battery lectures = YouTube 1080p for 6 h without buffering.

> **STATUS CORRECTION (2026-12-31) — read this first:** Earlier "production-ready /
> ship-and-forget" claims for this project are **withdrawn**. v1.3.0 is a
> *statically validated prototype*, not production-ready software. What is actually
> proven: PowerShell grammar parse (tree-sitter; this sandbox has no `pwsh` or
> `powershell`), Python-mirror unit tests, and deterministic packaging. What is
> **not** proven: execution of any mode on your Windows 11 PC; any measured
> stock-vs-Reach13 A/B speed difference on identical hardware (`tools/benchmark.py`
> is ordinal mechanism scoring, and the PS `-Mode Benchmark` has never run on the
> target machine — since corrected in part: GitHub Actions run 53044617233 executes
> the real pwsh Parser API, PSScriptAnalyzer (errors-only), and read-only `-Mode Audit`
> green on windows-latest, but on a pwsh 7.x runner without RTL8822CE/Wi-Fi hardware,
> not PS 5.1 on your PC); eBPF/XDP installation (probe-only — nothing is installed); and
> access-daemon creation (Reach13 manages an *existing* `C:\NetForge\NetForge.exe`,
> it does not embed or build one). Do not treat `[GATE_PASS]` as on-device proof —
> it only passed the sandbox checks listed in `ops/verify_cmds.json`.

Your existing NetForge tray daemon (`C:\NetForge\NetForge.exe`) is **kept as-is**.
Reach13 adds the layer it never had: dual AC/battery power personalities, a
SSID/band watcher, encrypted DNS done properly, anti-stall radio registry values
with backup + read-back verification, and a custom XDP/eBPF packet-path ladder with an invented attach broker
that self-heals the all-zero-GUID provider failure (ebpf-for-windows
#3748; see `docs/XDP_EBPF_CUSTOM.md` find #42).

## Run it (in this order, on your PC)

Copy `NetForge-Reach13.ps1` anywhere (e.g. Desktop). **v1.3.0 access-first (prototype, see status correction above):**
mutating modes auto-relaunch through UAC when not elevated — no more "run as
admin" dead ends. Read-only modes (Audit/XdpProbe) never elevate.

```powershell
# 0. ONE-CALL COMPLETE INSTALL (2022 parity + Reach13 superset - see docs/PARITY_2022.md):
#    apply profile -> build+install access daemon (embedded C#, csc.exe) -> watcher task
#    -> daily benchmark task -> XDP/eBPF ladder -> full benchmark. Idempotent; per-rung verdicts logged.
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode InstallAll
#    trims: -SkipDaemon (no daemon build) / -SkipEbpfXdp (no XDP/eBPF rung)

# 1. READ-ONLY audit first. Changes nothing. Writes C:\NetForgeReach13\audit-<stamp>.json
#    (falls back to %TEMP%\NetForgeReach13 automatically if C:\ root is not writable)
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode Audit

# 2. XDP/eBPF applicability report (read-only)
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode XdpProbe

# 3. Apply the profile for where you are (creates a full backup bundle FIRST, then UAC if needed)
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode ApplyHome    # BSNL 2.4GHz home
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode ApplyOffice  # 5GHz office (PreferBand flips)

# 4. Battery lecture mode (run before unplugging for a long lecture; cheap to toggle)
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode LectureOn
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode LectureOff

# 5. Optional automation: watcher switches AC/battery + home/office personalities for you
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode InstallWatcherTask
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode Watch        # or run manually

# 5a. Access daemon (proxy/DPI-split/SSTP layer for SNI/IP/WAF blocks - priority #1):
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode DaemonStatus        # read-only health probe
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode InstallDaemonTask   # autostart task + start now (needs the 2022 exe at C:\NetForge\NetForge.exe)

# 5b. Daily self-check (the PC tests itself - you never run tests):
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode Benchmark            # on-demand, read-only, exit 1 on FAIL
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode InstallBenchmarkTask  # daily 09:00 + logon, -Remediate (AC-guarded)

# 6. Undo everything recorded in the newest backup (Restore), or full removal (Uninstall:
#    watcher task removed + recorded values restored; backups and C:\NetForge untouched)
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode Restore
powershell -ExecutionPolicy Bypass -File .\NetForge-Reach13.ps1 -Mode Uninstall
```

Logs: `C:\NetForgeReach13\reach13.log` (auto-rotates at 2 MB to `reach13.log.1`) ·
Backups: `C:\NetForgeReach13\Backup\<stamp>\`
(`manifest.json` + `.reg` exports + powercfg/tcp/dns dumps).

Optional on-PC lint (needs internet once, PowerShell 5.1 OK):
`Install-Module PSScriptAnalyzer -Scope CurrentUser; Invoke-ScriptAnalyzer .\NetForge-Reach13.ps1`

Release zip: `dist/NetForge-Reach13-1.3.0.zip` (built by `tools/package_release.py`,
SHA-256 recorded in `release-manifest.json`).

## What changes vs the 2022 script (the short list)

| 2022 behaviour | Reach13 |
|---|---|
| AC-only powercfg (`/setacvalueindex`) | AC **and** DC personalities; Lecture DC wireless = Low Power Saving (1), ASPM moderate (1) |
| `[OK]` logs without checking | Every value read back; `[VERIFY-FAIL]` counted and reported |
| Advanced props set with `-NoRestart`, never restarted | One adapter restart, then verification |
| Manual Cloudflare DNS, plain UDP/53 (DoH table empty) | DoH templates registered (`doh=auto`, UDP fallback kept) |
| Global 2.4G-first band preference | Watcher flips PreferBand: home 2.4G / office 5G |
| Registry "stall killers" already 0 in your snapshot (placebo) | Same values, but now backup-first + verified + audit tells you if WinUpdate resets them |
| MTU blind-set | DF-ping binary probe (measured 1486 on your line), clamped, persisted |
| XDP/eBPF ignored | Probed honestly (Server-only upstream); QUIC+BBR2+anti-stall is the client-side fast path |
| Driver version never mentioned | Audit flags 2024.10.230.1 < known HP latest 2024.10.231.0; never auto-installs |

## 6-hour battery lecture checklist (the physics)

53 Wh design · at 85% health ≈ 45 Wh → **7.51 W average for 6 h**.
LectureOn drops brightness to 35% and kills display/sleep timeouts; keep
Edge/Chrome hardware decode on (check `edge://gpu` → Video Decode:
Hardware accelerated) and YouTube quality at 1080p. The radio anti-stall
settings cost a little power but prevent the stalls that cause buffering —
display and decode path are the bigger levers (§REACH13_EVIDENCE #17 notes a
study where HW decode *lost* on 30-second Shorts; for a steady 1080p lecture
the VP9 hardware path is the right default on your Ryzen iGPU).

## Repo layout

- `NetForge-Reach13.ps1` — built single-file deliverable (do not edit; rebuild below)
- `src/ps/00..05-*.ps1` — source modules (PowerShell 5.1 only)
- `tools/build_ps1.py` — concatenates modules, embeds SHA-256 header (`--check` verifies)
- `tools/audit_snapshot.py` — offline mirror of the audit rules + snapshot scorer
- `tools/dashboard.py` — stdlib HTTP report server for the audit (`/`, `/api/report.json`, `/health`)
- `fixtures/sample_snapshot.json` — your 2026-12-31 snapshot as data
- `docs/ARCHITECTURE.md`, `docs/REACH13_EVIDENCE.md` (REACH/PROOF scoring),
  `docs/XDP_EBPF_VERDICT.md`
- `tests/` — unittest suite (audit rules, PS static contract, build, live HTTP smoke)

## Develop / verify (Linux sandbox or any dev box)

```bash
python3 tools/build_ps1.py            # rebuild the deliverable
python3 tools/build_ps1.py --check    # verify committed file matches modules
python3 -m unittest discover -s tests -v
python3 tests/smoke_dashboard.py      # live HTTP probe via ops/browser_probe.py
python3 tools/audit_snapshot.py fixtures/sample_snapshot.json
```

Requires Python 3 stdlib only. No npm/pip dependencies by design (the optional
grammar check uses `tree-sitter` + `tree-sitter-powershell` if installed).
Validation status (v1.1.0): the .ps1 now passes a **real PowerShell grammar
parse** via tree-sitter-powershell 0.26.4 (7 files, 0 error nodes — see
`tools/check_ps_parse.py`); execution on Windows hardware is still proven by
the read-only Audit-first runbook above, since no pwsh runtime exists in the
sandbox (release-assets host blocked, recorded SD-010).
