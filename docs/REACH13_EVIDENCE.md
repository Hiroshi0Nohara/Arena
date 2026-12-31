# REACH 13 Evidence Dossier — every find scored twice

Scoring per your instruction: **REACH 1–13** = how hard the source was to find/access
(13 = primary binary/registry/kernel source behind multiple walls).
**PROOF A** = original page/binary seen · **B** = scholarly/vendor edition ·
**C** = secondary source · **D** = unverified. High REACH never raises PROOF.
"Opened" below means the page/endpoint was actually fetched in this session, not a search snippet.

| # | Find (the actual claim used) | REACH | PROOF | Where opened |
|---|---|---|---|---|
| 1 | HP latest RTL8822CE driver is **2024.10.231.0** (sp173924, Sep 2026); you run 2024.10.230.1 | 9 | B | HP SoftPaq text sp155482 (ftp.hp.com, enumerates your SUBSYS_85F7103C + 2024.10.230.0); 231.0 via HP Support Community thread 9704198 (Sep 2026) — vendor-hosted but forum-mediated, hence B not A |
| 2 | Alternative driver branch **2024.0.8.x** exists for same SUBSYS; a user reports rollback to 2024.0.8.129 fixed speed-crash-to-zero on Windows | 12 | C | DriverPack device listing (2024.0.8.145, 2025-09-11, same SUBSYS) + rtw88 issue #436 (GitHub, opened via search extraction). Contradicts #1's "latest is best" — flagged, not auto-applied |
| 3 | XDP-for-Windows **v1.4.0** (2026-07-29) current; prerequisites **Server 2022/2025 x64 only** | 11 | A | api.github.com releases/latest (JSON seen) + `docs/usage.md` fetched in full, both chunks |
| 4 | **Generic XDP** inspects NBL path of *any* NDIS interface; **Native XDP** requires updated miniport driver | 11 | A | usage.md Generic/Native sections, chunk 2 |
| 5 | eBPF-for-Windows latest **tag v1.8.0**; **no GitHub Release object** (releases/latest = 404) | 12 | A | api.github.com tags list seen; releases/latest 404 seen (curl error) |
| 6 | eBPF-for-Windows supports Windows 11+, hooks via ebpfapi/libbpf, native-eBPF preferred | 10 | A | microsoft/ebpf-for-windows README fetched |
| 7 | Windows 11 **26H2 = build 26300**, eKB shared servicing branch 24H2/25H2/26H2, GA 2026-09-29 | 8 | A | Microsoft Windows Insider Blog 2026-08-27 (primary), cross-checked vs Learn release notes 26300.9032 |
| 8 | Your snapshot DoH table is **empty** while DNS is manual 1.1.1.1/1.0.0.1 → plain UDP/53; fix = `netsh dnsclient set encryption ... dohtemplate=... autoupgrade=yes udpfallback=yes`, `set global doh=auto` | 7 | A | Microsoft Learn `netsh dnsclient` reference (official syntax page) |
| 9 | RTL8822CE ceilings: 2.4G HT20 144.4 / HT40 150 per stream… VHT80 866.7 Mbps (2T2R) | 10 | B | Vendor module spec PDF (Waveshare-hosted Realtek spec) + FCC-hosted Realtek datasheet PDF text |
| 10 | rtw88 (Linux) kernel evidence: **PCIe ASPM deep + firmware LPS → "firmware failed to leave lps state"** stalls on battery for 8822CE; HP DMI quirk disables ASPM+LPS | 13 | B | kernel.org Bugzilla 215496 full thread + Deepin kernel-sync PR text + CachyOS issue #1293 (Dec 2026). Kernel-source-grade, but Linux-driver evidence transferred to Windows registry keys — hence B |
| 11 | EliteBook 845 G8 battery **53 Wh**, 5850U 8c/16t | 6 | A | HP official datasheet PDF (h20195) + HP press spec sheet |
| 12 | India 2.4–2.4835 GHz license-exempt ceilings: 1 W TX / **4 W EIRP** (36 dBm) | 9 | B | Gazette GSR 45(E) 2005 text (via two mirrors; official-gazette PDF) |
| 13 | BSNL PPPoE MTU folklore **contradicts itself**: 1492 cap vs 1460 recommended vs your measured **1486** path | 12 | C/D | r/bsnl guide (1460 pan-India claim, no primary BSNL doc found), infobits guide (1492), kenhv.com (1492). **No BSNL primary source exists publicly** — script therefore probes empirically instead of trusting any |
| 14 | powercfg wireless GUID `19cbb8fa…/12bbebe6…` values 0=MaxPerf 1=Low 2=Medium 3=MaxSaving; DC default = Medium | 6 | B | ElevenForum tutorial (Dec 2026) + TheWindowsClub; GUIDs corroborated by gist of `powercfg -attributes` output. No single Microsoft page lists the enum — B |
| 15 | Quad9 9.9.9.9 = **979 ms** from your line vs Cloudflare/Google 13–16 ms; Mumbai Nov-2026 benchmark agrees Quad9 has slow tail in India | 10 | C | Your own snapshot (A for your line) + bigdomainhost.in 100-query Mumbai test 2026-11-26 + Zenodo hostel study (DoH medians CF 14 ms vs Quad9 65 ms) |
| 16 | YouTube 1080p hardware-decode proof path: `edge://gpu` Video Decode = Hardware accelerated; `kVideoDecoderName` D3D11VideoDecoder vs FFmpegVideoDecoder | 11 | C | cloudspress Dec-2026 guide + Microsoft Edge VP9 blog (2016, primary but old). Note contradiction #17 |
| 17 | **Contradiction:** Feb-2026 measurements (Ryzen 7 4800H) found HW acceleration *increased* total power ~31% for 1080p **Shorts** (30 s clips) vs software | 12 | B | SustainableSE course study with Mann-Whitney stats (p<0.05). Short-clip overhead ≠ long lecture steady state; script keeps HW decode for 1080p lectures but documents the caveat instead of hiding it |
| 18 | Original 2022 script sets **AC-only** power indexes (`/setacvalueindex` ×2, never DC) → battery lecture mode untouched | 13 | A | Original `netfix.ps1.txt` read in full (2,353 lines, your upload) |
| 19 | Original's "firmware stall killer" registry values are **already 0** in your snapshot (bFwCtrlLPS=0, PciASPM=0, RxReorder_PendTime=40…) — placebo re-write | 13 | A | Your snapshot §3 vs script lines 2285–2316 compared directly |
| 20 | HP INF WirelessMode label `6. 802.11a/b/g (7)` with valid set containing **no a/n/ac enum**, yet link negotiates 802.11n at 117 Mbps (>54 g-ceiling) → label ≠ capability | 13 | A | Your snapshot §3 advanced props + HP8822ce INF section name; 117 Mbps arithmetic |
| 21 | Your `Channel=10` NIC registry value vs live channel 6 → stale driver-written value, must be ignored | 13 | A | Snapshot §2 vs §3 |
| 22 | Link 117 Mbps ≈ **9.8×** a 1080p stream; burst curl 2.61 MB/s ≈ 21 Mbps; gateway jitter 2.6 ms → buffering is client stalls, not BSNL or PHY | 13 | A | Snapshot §5 arithmetic (this dossier) |
| 23 | TLS to Google took 0.84 s vs TCP 0.13 s on first curl; CF-archives TLS 0.38 s → handshake/cold-path latency is real, QUIC 0-RTT is the lever (Chrome already has enable-quic) | 13 | A (measurement) / C (remedy) | Snapshot §5; remedy per QUIC adoption in Chrome flags §6 |
| 24 | Sandbox cannot fetch PowerShell binary (release-assets host SSL-blocked) → PS validated statically only | 12 | A | Direct curl failures recorded (SD-010); mitigated by read-only Audit-first design |

## Contradictions & additions the 2022 script missed (summary)

1. **AC-only tuning** (#18) — the single biggest personalized gap: your buffering happens on battery lectures.
2. **Placebo registry writes** (#19) — values already present; the script claims credit for the driver's own defaults.
3. **DoH never enabled** (#8) — manual Cloudflare IPs over plain UDP; ISP-visible and blockable, against your top priority.
4. **PreferBand global 2.4G-first** hurts office 5 GHz stickiness; watcher now switches by band/SSID.
5. **Adapter never restarted** after `Set-NetAdapterAdvancedProperty -NoRestart` in the original tail — values latch at reboot at best; Reach13 restarts once and read-back verifies.
6. **Driver currency** (#1/#2) — one minor HP bump exists, plus a documented alternative branch; neither is forced.
7. **Quad9** (#15) is on your exclude list by measurement, despite global DNSPerf rankings favouring it elsewhere.

## Gaps honestly open

- No BSNL primary MTU document exists (see #13) — empirical probe is the only honest path.
- No Realtek-published statement on native-XDP support in RTWlanE was found either way; treated as *no evidence*, which is why XDP is probe-only (see XDP verdict doc).
- PS5.1 parse/execution on your real machine is untested from this sandbox (#24). First run must be `-Mode Audit`.

## Addendum — v1.1.0 ship-and-forget pass (2026-12-31, second turn)

| # | Find | REACH | PROOF | Where opened |
|---|---|---|---|---|
| 25 | **Real PowerShell grammar parse now passes**: tree-sitter-powershell 0.26.4 (PyPI latest, `pip index` seen) parsed the deliverable + all 6 modules with **0 ERROR nodes**. Closes most of gap #24 (syntax); execution on Windows remains Audit-first | 12 | A | `tools/check_ps_parse.py` output this turn; SD-013 |
| 26 | npm `powershell` package (v2.4.0) is only a Node wrapper around a system pwsh — **useless** in this sandbox; correctly not used | 11 | A | registry.npmjs.org search JSON seen this turn |
| 27 | PSScriptAnalyzer **1.25.0** current, min PS 5.1 — optional on-PC lint added to README runbook; cannot execute here (needs pwsh) | 9 | A | PSGallery package page fetched this turn; SD-014 |
| 28 | **Corrected GUIDs** (from-memory values were wrong): SUB_VIDEO `7516b95f-f776-4464-8c53-06167f40cc99`, VIDEOIDLE `3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e`, STANDBYIDLE `29f6c1db-86da-48c5-9fdb-f2b67b1f44da`. Lecture mode now uses GUIDs, not aliases | 11 | B | powercfg `/query` outputs quoted at SuperUser + LabCore (secondary quoting of primary tool output); SD-015 |
| 29 | Ship gaps fixed in code: UAC auto-elevation for mutating modes (`-ElevatedRelaunch` loop guard), writable-base fallback to `%TEMP%` for Audit, `[version]`-cast crash guard in Audit, 2 MB log rotation, one-shot `Uninstall` mode, release zip + SHA-256 manifest (`tools/package_release.py`) | 13 | A | src/ps/00–05 this turn; 22 unittests incl. grammar parse

| 30 | Daily benchmark methodology: idle-vs-loaded ping rise graded A+/A/B/C/D/F (<5/<30/<60/<200/<400/>=400 ms added); jitter <10 ms very good | 8 | B | Waveform bufferbloat page fetched this turn (SD-016) |
| 31 | Cloudflare `__down?bytes=` endpoint can 429 under repeat pulls → benchmark single 5 MB daily burst, 429 = WARN-skip | 11 | C | cheat-sheets verification note + omarchy PR rate-limit report (SD-017) |
| 32 | Win11 stock supplemental default is CUBIC (BBR2 opt-in); BBR2+loopbacklargemtu=enable can break loopback apps → WARN-only check, never auto-changed | 9 | C | Microsoft Learn netsh interface reference + Listary forum reports (SD-018) |
| 33 | Fuzz sweep found real crashes in the offline audit mirror (None/non-dict sections, string battery Wh) — hardened with `_d()` guards; PS Audit equivalents already try/catch-guarded. 34 tests green incl. 365-day matrix | 13 | A | tests/test_benchmark.py this turn |

## Downgrade audit — 2022 original vs Reach13 v1.2.0 (2026-12-31)

Verdict: Reach13 is **not a strict superset**. It is a narrower, verifiable
rebuild of the network-stack layer; the 2022 file additionally embeds a
persistent C# access daemon. Where the original is stronger, Reach13 is
honestly weaker:

### Where 2022 is stronger (Reach13 downgrade/gap)
- **Access daemon**: NetForge.exe tray daemon runs a local proxy
  (127.0.0.1:18080, PAC file, WinINET guard) with per-domain learned routing
  (DIRECT/BYPASS/DPI-SPLIT), WAF shadow probes, auto-SSTP split-tunnel
  fallback with relay discovery, and secondary-NIC (phone/USB) isolation +
  metric forcing. Reach13 has none of this layer — DoH defeats DNS blocks,
  but SNI/IP-level blocks still stop traffic. Reach13 does not install,
  manage, or health-check the existing C:\NetForge\NetForge.exe; it merely
  leaves it untouched.
- **One-click autonomous install**: original compiles the daemon with the
  built-in csc.exe, tunes, installs an auto-start task (restart 999),
  starts it, and prints a live health audit in one run. Reach13 needs
  separate mode invocations, and its watcher/daily-benchmark tasks are opt-in.
- **Continuous per-connection adaptation**: daemon reacts per connection and
  on topology change in real time. Reach13 polls SSID/AC every 60 s and
  benchmarks daily — drift can persist up to a day (logon trigger mitigates).
- **Extra registry tuning dropped**: AFD buffer deletions
  (DefaultReceiveWindow/GlobalMaxTcpWindowSize/Tcp1323Opts),
  FastSendDatagramThreshold=1500, DynamicSendBufferDisable=0, MMCSS
  NetworkThrottlingIndex=0xFFFFFFFF, Dnscache negative-cache zeros, MSI IRQ
  affinity (DevicePriority=3, Core-6 AssignmentSetOverride), and 8 of the
  16 rtw88 keys (bLPS_PG_En, bLPSTuningEnable, SAR table keys,
  RxReorder_PendTime, UseCoalesce, *WdiRscIPv4/6). Reach13 sets 8 anti-stall
  keys and relies on autotuning+BBR2 instead; some dropped values were
  pre-existing on the user's machine from the original run, so the machine
  may still carry them even though Reach13 does not re-apply them.
- **In-PC dashboard/tray UI**: original exe serves 127.0.0.1:18080 dashboard
  + tray menu. Reach13's dashboard.py is a repo-side mirror, not installed
  on the PC; on-PC feedback is log + JSON files only.

### Where Reach13 is stronger (original gap)
- **DoH actually enabled** (netsh dnsclient templates + global doh=auto);
  original set Cloudflare IPs as plain DNS only.
- **Battery**: original powercfg touched AC indexes only, DC stayed stock
  Medium/ASPM-on (the stall source). Reach13 sets DC wireless=1/ASPM=1 and
  adds Lecture mode sized to the 53Wh 6h budget.
- **Home/Office band profiles**: dynamic PreferBand by SSID/Band via watcher;
  original used one global tuning.
- **Safety/undo**: backup-first bundles with manifest + Restore + full
  Uninstall mode; read-back verification of every applied value; valid-value
  guarded advanced properties (original set blind with SilentlyContinue).
- **Drift detection**: daily benchmark vs stock baseline with AC-guarded
  auto-remediation; original had only a trivial /health endpoint.
- **Ship hygiene**: auto-UAC relaunch, TEMP fallback if C:\ unwritable,
  2 MB log rotation, exit codes, grammar-parse + 34-test suite, deterministic
  release zip. Original was compile-or-die monolith PS+C# string.

### Closing the gap (candidate Phase 4, not yet built)
1. Re-add dropped registry tweaks as guarded, backed-up, read-back-verified
   writes (AFD deletions, Dnscache zeros, MMCSS NTI, RxReorder_PendTime,
   *WdiRsc) — low risk, no daemon needed.
2. Benchmark-mode health check for the existing NetForge.exe daemon
   (127.0.0.1:18080/health) with WARN-only reporting — coexist, don't duplicate.
3. Optional opt-in mode to (re)install/manage the proxy/DPI/SSTP daemon
   layer with explicit risk notes, since SNI/IP-block access is the one
   REACH dimension where 2022 still beats Reach13 outright.

## Retraction — production-readiness claims withdrawn (2026-12-31, SD-020/SD-021)

The user correctly identified that earlier "production ready / ship-and-forget"
framing overclaimed. Withdrawn. Accurate status of v1.3.0:

- **Proven (sandbox, static):** tree-sitter-powershell grammar parse of all
  modules (the sandbox has no `pwsh`/`powershell`, so nothing was executed);
  34 Python unit tests over the offline mirrors; deterministic zip + manifest.
- **Not proven:** runtime behavior of any PS mode on the target Win11 26H2 PC;
  scheduled-task/UAC behavior across reboot/logon; measured same-hardware
  stock-vs-Reach13 A/B results (the Python dominance matrix is ordinal
  mechanism scoring over sourced facts, not measurement; the PS benchmark has
  never executed on the target).
- **Explicitly not implemented:** eBPF-for-Windows/XDP installation or program
  loading (probe-only, `04-XdpProbe.ps1`); embedding/building the NetForge
  access daemon (managed if present at `C:\NetForge\NetForge.exe`, otherwise
  absent).
- **Required before any production-ready claim:** on-device Audit/Benchmark
  logs from the actual PC, a same-hardware stock-vs-Reach13 measured A/B run,
  reboot/logon task survival evidence, and an explicit decision on the
  daemon/eBPF layer (embed+install, or remove from scope and claims).
