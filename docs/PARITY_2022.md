# Parity matrix — 2022 original vs Reach13 v1.5.0 (every feature, honestly mapped)

Rule for this table (user directive, SD-027): a row only counts as parity if
Reach13 ships the same capability, and as "exceeds" only with a named mechanism
added on top. Evidence is static (source hashes, grammar parses, mirror tests)
until on-device logs exist (SD-021) — this table does not claim runtime proof.

| # | 2022 original feature | Reach13 v1.5.0 equivalent | Verdict |
|---|----------------------|---------------------------|---------|
| 1 | Stop previous NetForge processes; rasdial-disconnect NetFix/CF-Only/NetForge-Split; remove NetFix/CF-Only VPN connections | `Install-R13AccessDaemon` step 1 (same names, every action logged) | Matches, +logged |
| 2 | `.reg` exports (NIC class, AFD, Tcpip) before touching keys | `Export-R13Backup` bundle: same keys **plus** Dnscache/MMCS, powercfg query, TCP/DNS state, JSON manifest | Exceeds |
| 3 | Embedded C# Gold Master source, compiled by built-in `csc.exe` to silent winexe | `src/daemon/NetForge.cs` extracted byte-for-byte from the user's 2022 file (105,142 B, sha256 `c125032f…222d45`), base64-embedded at build, compiled with the same csc.exe path/flags; integrity pinned by unit test | Matches (identical source), +hash-pinned |
| 4 | `NetForge.exe --tune-platform` (MTU, TCP global, AFD/MMCSS/Dnscache, RSC, bindings, flushdns) | Daemon `--tune-platform` **and** Reach13 guarded equivalents with read-back (`Apply-R13PlatformTuning`, `Apply-R13TcpStack`, `Apply-R13MtuProbed`) | Exceeds |
| 5 | 16 RTL8822CE registry "stall killer" keys | `$script:AntiStallReg` 16/16 keys incl. SAR pair and `RxReorder_PendTime=40`, `*WdiRscIPv4/6` (count-tested) | Matches |
| 6 | MSI IRQ affinity (DevicePolicy=4, DevicePriority=3, AssignmentSetOverride core-set bytes) | Same values/bytes in `Apply-R13PlatformTuning`, guarded + logged | Matches |
| 7 | Blind `Set-NetAdapterAdvancedProperty` (Roaming Lowest, MCC Disabled) | Valid-value-guarded sets for 11+ properties (incl. those two) — invalid tokens are skipped with the candidate list logged, never silently no-oped | Exceeds |
| 8 | Auto-start task `NetForge_GoldMaster` (logon, Highest, restart ×999, no time limit) | `Install-R13DaemonTask` — identical settings; **plus** watcher task and daily-benchmark task | Exceeds |
| 9 | Start daemon, poll `/health`, print GOLD MASTER LIVE AUDIT block | `Ensure-R13DaemonRunning` + 5-attempt poll + same LIVE AUDIT fields (binary KB, pid, health, task) | Matches, +retry |
| 10 | Tray daemon with 127.0.0.1:18080 dashboard | The daemon itself (same source) | Matches |
| 11 | Local proxy + PAC, per-domain learned routing, WAF shadow probe, DPI-split, auto-SSTP fallback with relay discovery | The daemon itself (same source); Reach13 adds DoH (row 20) beneath it | Matches, +DoH |
| 12 | Secondary-NIC (phone/USB) discovery, metric isolation, speed/TTFB verification | The daemon itself (same source) | Matches |
| 13 | Dynamic path MTU (ICMP DF probe) | `Test-R13PathMtu` + `Apply-R13MtuProbed` with live read-back; daemon's own dynamic MTU also active | Matches, +read-back |
| 14 | AFD buffer deletions, FastSend=1500, MMCSS NetworkThrottlingIndex=max, Dnscache negative-cache zeros | `Apply-R13PlatformTuning` — plus `SystemResponsiveness=10` (present in the user's live snapshot, set by neither 2022 code path explicitly) | Matches, +SR=10 |
| 15 | AC powercfg MaxPerf (wireless/ASPM), DC untouched | AC MaxPerf **and** DC Lecture-safe indexes (wireless=1, ASPM=1) + display/brightness lecture profile sized to the 53 Wh/6 h budget | Exceeds |
| 16 | Disable lltdio/rspndr/lldp bindings, disable RSC, `ipconfig /flushdns` | Same, each logged with explicit OK/SKIP | Matches, +logged |
| 17 | `Uninstall-NetForge.cmd` (task delete, kill, `--restore-all`) | `-Mode UninstallAccessDaemon` (same three actions) **plus** Reach13 `-Mode Uninstall` (manifest restore + all Reach13 tasks) | Exceeds |
| 18 | Remove stale Desktop `NetForge.lnk` | Same line in daemon install | Matches |
| 19 | Single-run installer (compile→tune→task→start→audit) | `-Mode InstallAll`: apply → daemon build/install → watcher task → daily benchmark task → XDP/eBPF ladder → full benchmark, per-rung verdicts, idempotent rerun | Exceeds |
| 20 | *(absent in 2022)* DoH templates + `doh=auto` (2022 set plain Cloudflare DNS only) | `Apply-R13DnsDoh` with read-back verification | Exceeds (new) |
| 21 | *(absent in 2022)* XDP/eBPF packet path | Custom `r13_xdp_shield` eBPF program (compiled, embedded), pinned/signature-verified install ladder, daily `EBPF-XDP` benchmark check | Exceeds (new) |
| 22 | *(absent in 2022)* Drift detection beyond a `/health` string | Daily self-benchmark vs stock baseline with AC-guarded auto-remediation | Exceeds (new) |
| 23 | *(absent in 2022)* Home/Office band personalities | SSID/band-aware watcher switching PreferBand + lecture mode | Exceeds (new) |
| 24 | *(absent in 2022)* Manifest-based restore, grammar-parse validation, test suite, deterministic release zip | All present (36+ tests, tree-sitter PS + C# parses, SHA-256 manifest) | Exceeds (new) |

## What "better in every sense" does and does not claim here

- **Capability superset:** rows 1–19 show no 2022 capability is missing;
  rows 20–24 are capabilities 2022 never had.
- **Not claimed:** on-device runtime proof. The daemon C# is grammar-parsed
  here and hash-identical to the source the user audited and ran in 2022;
  csc compilation and every PS mode still execute first on the target PC
  (SD-021 criteria). Any future "production-ready" wording requires those logs.
