# Custom XDP + eBPF for RTL8822CE / Windows 11 client — research & build log

Date: 2026-12-31 · Continues the Phase-4 priority correction (SD-020) and the
production-claim retraction (SD-021). This document separates three things that
were previously blurred: what upstream *supports*, what upstream *actually
runs*, and what Reach13 *builds*. Scoring: REACH 1–13 (how hard to find/access),
PROOF A (original page seen) / B (scholarly edition) / C (secondary) / D
(unverified). High REACH never raises PROOF.

## Findings

| # | Find | REACH | PROOF | Source actually opened |
|---|------|-------|-------|------------------------|
| 34 | XDP-for-Windows document support matrix says Server 2022/2025 only, but the project maintainer (nibanks) answered discussion #133 (2023-01-14): *"It already supports running on most recent versions of Windows, including Win11."* The driver is an NDIS LWF; nothing in the install path hard-blocks client SKUs. Contradiction recorded, not resolved by assertion — the installer tries it and reports the real exit code. | 12 | A | github.com/microsoft/xdp-for-windows/discussions/133 (fetched verbatim this turn) |
| 35 | The v1.4.0 GitHub Release contains **no MSI asset** (tests zips only). The supported MSI channel is `https://aka.ms/xdp-v1.msi` per usage.md. eBPF component installs with `ADDLOCAL=xdp_ebpf`; post-install requires `xdp-setup.ps1 -Install xdpebpf` and running `xdpbpfexport.exe` before XDP eBPF programs can verify. | 11 | A | api.github.com releases/tags/v1.4.0 (asset list parsed) + usage.md |
| 36 | eBPF-for-Windows v1.8.0 **does** publish a signed-channel MSI asset: `ebpf-for-windows.x64.1.8.0.msi`, 16,936,960 bytes, digest `sha256:f3e6269d…ecd375d54`. Earlier phase notes ("no Release object") were for a stale `releases/latest` probe — corrected. | 9 | A | api.github.com releases/tags/v1.8.0 (assets parsed) |
| 37 | XDP program load path on Windows: `netsh ebpf add program filename=<o> type=xdp/pass interface="Wi-Fi" pinned=first` (param form) after `netsh ebpf show verification <o>`; positional form `netsh ebpf add program <o> xdp` also documented. `xdp_md_t` uses 64-bit `data`/`data_end` pointers (source-compatible with Linux, not binary-compatible); actions are only `XDP_PASS=1/XDP_DROP/XDP_TX` in the eBPF-for-Windows hook header. | 10 | A/B | ebpf-for-windows docs/tutorial.md + tests/sample/droppacket.c from v1.8.0 tarball (code opened) |
| 38 | Loading an XDP eBPF program **without** the XDP extension installed fails with attach-GUID-all-zeroes on Win11 (issue #3748, Win11 Enterprise 22H2, official release MSI): the eBPF core alone has no XDP hook provider — `netebpfext` covers bind/sockaddr, XDP-for-Windows provides the XDP hook. Hence install order matters: eBPF runtime → XDP extension (`xdp_ebpf`) → `xdpbpfexport` → load. | 11 | A | github issue #3748 (search excerpt + corroborating tutorial text) |
| 39 | Driver signing state is contradictory across upstream docs: GettingStarted.md says binaries "not yet signed by Microsoft" (need KD/test-signing), while 2026 secondary write-ups describe signed release packages. Resolution path in Reach13: install as-is first; if the drivers refuse to load, the installer reports the exact state (testsigning flag, Secure Boot) and offers the explicit `-AllowTestSigning` ladder (`bcdedit /set testsigning on` + reboot + re-run). No silent firmware changes. | 12 | B | GettingStarted.md vs release assets; on-device `sc.exe query` in installer is the final arbiter |
| 40 | Generic XDP LWF has a known severe open bug class in v1.4.0 (#1111, Nov 2026: NBLs never returned after AF_XDP generic use → "No resources", 0x9F at shutdown; Server 2022, Intel X710). That report uses AF_XDP socket forwarding, not passive eBPF PASS/DROP programs, but it caps how aggressively Reach13 may auto-attach: load is opt-in via mode, unload is one command, and the daily benchmark only *reports* state. | 13 | A | github issue #1111 (full text via search result) |
| 41 | RTL8822CE RF ceiling is regulatory-table bound, not driver-toggle bound: mainline rtw88 carries per-regdomain TX-power-limit tables (FCC/ETSI/MKK columns, units of dBm×4 on 8822C); the Windows INF's `ForcedCustomTxPwrLmtTableID=17` selects among vendor tables. TxPwrLevel is already Highest and Dot11d is disabled (US table forced) in the user snapshot, so no honest "more power" registry write exists beyond table selection — forcing an unlisted table ID is undocumented and excluded. The available RF win is channel width: the user's own scan shows **only his AP** on 2.4 GHz ch6, so HT40 (BW40MHzFor2G=Auto already permits it; AP decides) is un-congested airtime when the AP offers it. | 12 | B | kernel.googlesource rtw8822c.h + LKML rtw88 TX-power table thread (opened via search) + user snapshot §2/§3 |

## The workaround ladder (what Reach13 v1.4.0 implements)

"Workaround instead of impossible" applied literally — five independent rungs,
each attempted and reported, none silently faking the next:

1. **eBPF runtime** — pinned v1.8.0 MSI, SHA-256 verified before install.
2. **XDP extension on a client SKU** — aka.ms MSI with `ADDLOCAL=xdp_ebpf`
   (maintainer statement #34 says it runs on Win11; installer captures the
   real exit code instead of trusting either doc).
3. **Program-type registration** — `xdpbpfexport.exe` + `xdp-setup.ps1
   -Install xdpebpf` when present in the install tree (finding #35); skip is
   logged, not hidden.
4. **Custom program** — Reach13's own `r13_xdp_shield` (source:
   `src/ebpf/r13_xdp_shield.c`, compiled in-sandbox to a 2,240-byte ELF64
   BPF object, SHA-256 `870451259e…a0dd`, embedded base64 in the PS1):
   drops UDP 137/138/5355 and multicast mDNS 5353 noise/spoof surface,
   counts pass/drop/v4/v6 in an ARRAY map, passes everything else untouched.
   Loaded via `netsh ebpf` after an on-device `show verification` pass.
5. **Signing ladder** — if drivers won't load unsigned: explicit
   `-AllowTestSigning` sets `testsigning on` and tells the user to reboot
   and re-run. Secure Boot firmware settings are never touched by script.

## Find #42 — invented attach broker (ebpf-for-windows #3748) — REACH 12 / PROOF A

Primary source inspected 2027-01-01 (GitHub API, SD-033): issue #3748
"bpf object load - NMR Attach failing with attach guid all zeroes" plus the
maintainer (shpalani) resolution. Contradiction resolved: earlier notes
framed this as "XDP extension must be installed first" (PROOF I). The
primary source is precise — the all-zero attach GUID / "Program information
provider module ID mismatch" means the **XDP eBPF provider is not enabled**
for program type `xdp` (legacy `xdp_test` provider registered instead), even
when both MSIs are present. Prescribed enable sequence: trust `xdp.cer`
(`certutil -addstore Root` + `TrustedPublisher`), set
`HKLM\SYSTEM\CurrentControlSet\Services\xdp\Parameters\XdpEbpfEnabled=1`
(REG_DWORD), `net stop/start xdp`, then load canonically:
`netsh ebpf add program <file> interface=<ifIndex>` (type from `SEC("xdp")`).

Invention shipped in `09-EbpfXdp.ps1` (v1.5.3): `Enable-R13XdpEbpfProvider`
(idempotent cert stores + registry enable + conditional service restart),
`Get-R13WifiIfIndex`, `Test-R13AttachFailureSignature` (error 22 / module ID
mismatch / all-zero GUID), and `Invoke-R13ShieldLoadAttempt` driving
canonical-ifIndex → param → positional attempts with one signature-triggered
repair+retry cycle. Also fixed in passing: attempts used `type=xdp/pass`,
which is not the registered program-type name — now `type=xdp` (inferred
from `SEC("xdp")` in the canonical form). Version pairing still matters
(xdp-for-windows #768): pinned eBPF v1.8.0 + XDP v1.4.0 channel. Status
gains `xdp_ebpf_enabled` read-back. On-device load remains the verifier
(SD-021 unchanged).

## Honest limits (carried over from SD-021)

- The .o was compiled here (zig cc 0.17.1, `-target bpfel-linux-gnu`, upstream
  v1.8.0 headers) but **not yet verifier/load-tested on Windows** — the
  installer's `netsh ebpf show verification` step is that test, and its
  output is logged verbatim on-device.
- No claim is made that XDP/eBPF raises the 117 Mbps PHY ceiling (it cannot;
  finding #41) or that generic-LWF risk (#40) is zero. The gain being bought
  is kernel-fast drop of noise traffic and a programmable packet path —
  the same layer the 2022 daemon approximated in user mode.
- "Production-ready" remains withdrawn until on-device logs exist
  (SD-021 criteria are unchanged).
