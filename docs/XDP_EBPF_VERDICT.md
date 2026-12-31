# XDP / eBPF for RTL8822CE on Windows 11 Pro — verdict with the workaround built in

You asked for custom XDP (Express Data Path) + eBPF "for my hardware" so the card
sucks the neighbourhood dry. Here is what opening the primary sources actually shows,
and the engineering workaround that achieves the *goal* (no stalls, lowest latency,
maximum lawful throughput) on your exact machine.

## What Microsoft's own docs say (fetched 2026-12-31, PROOF A)

From `microsoft/xdp-for-windows/docs/usage.md` (v1.4.0, 2026-07-29):

- **Prerequisites: "Windows Server 2022 or 2025, x64."** Your OS is Windows 11 Pro 26H2 (client SKU).
- **Generic XDP** "inspects the NBL data path of any NDIS interface without requiring
  third party driver changes."
- **Native XDP** "requires an updated NDIS driver."
- Test-signed builds require **test-signing enabled + Secure Boot disabled**.
- eBPF integration exists since XDP v1.1 (`ADDLOCAL=xdp_ebpf` / `xdp-setup.ps1 -Install xdpebpf`),
  rules-based API deprecated. eBPF-for-Windows latest tag **v1.8.0**; supports Windows 11+
  as a *platform for eBPF programs* (bind/socket/XDP hooks via ebpfapi), which is a
  different statement from "XDP driver supports client SKUs."

## Why native XDP on RTL8822CE is a dead end (physics, not permission)

1. RTWlanE is a **WDI native-802.11 miniport**. By the time a frame reaches NDIS
   indication, the firmware+miniport has already spent the airtime: 802.11 header,
   aggregation (A-MPDU), block-acks, retries, decryption. Generic XDP above it sees
   finished Ethernet frames — it can drop/redirect them faster (µs saved in NDIS),
   but it **cannot recover a single microsecond of airtime** and cannot raise the
   negotiated rate (your 117 Mbps cap is set by AP channel width × MCS × streams).
2. There is **no evidence** Realtek ships native-XDP hooks in RTWlanE (searched
   vendor/Microsoft docs; absence recorded as a gap, not asserted as impossibility).
3. Installing an unsupported LWF on a client with **VBS=2 running** (your snapshot),
   Hyper-V `vEthernet (Default Switch)` bound, and Defender WFP in the stack risks
   breaking the very connectivity it claims to speed. Test builds additionally demand
   Secure Boot **off** — a real security regression against your running VBS.

So: "sucking the internet of the neighbourhood" is bounded by three walls no driver
can move — **AP scheduling** (BSNL router/transmission opportunities), **half-duplex
CSMA/CA airtime sharing**, and the **negotiated PHY rate**. What *can* be captured is
everything currently being lost *after* the radio: stalls, scans, power-save wake
latency, TLS cold paths, DNS plain-text resets. That is the reachable 90%.

## The workaround (what Reach13 actually applies)

This is the "invention" adapted to a closed WDI miniport — same goals as XDP
(bypass slow paths, cut tail latency) at the layers this OS exposes:

1. **Kernel fast path already present, now verified**: BBR2 supplemental template +
   pacing=always + RACK/TLP (your snapshot already BBR2; script re-applies + read-back).
2. **QUIC/HTTP3 end-run around TCP**: Chrome already has `enable-quic`; YouTube serves
   HTTP/3, giving 0-RTT resumption and no head-of-line stall amplification on jittery
   2.4 GHz. This is the user-mode equivalent of eBPF socket-steering for your workload.
3. **Anti-stall radio surgery**: LPS/ASPM-deep off in NIC registry + powercfg
   (rtw88 kernel evidence, REACH 13 / PROOF B) — removes the dominant tail-latency source.
4. **Encrypted DNS with fallback**: DoH auto-upgrade (Cloudflare Nagpur PoP ~16 ms
   measured) so DNS resets/timeouts don't masquerade as "site banned."
5. **One adapter restart + read-back** so settings actually latch (original never restarted).

## If you ever run a Windows Server box with a spare NIC (lab path)

Install XDP v1.4.0 runtime (`xdp-setup.ps1 -Install xdp`), then
`xdp-setup.ps1 -Install xdpebpf` + `xdpebpfexport`, attach a generic-XDP eBPF
program with `bpftool`/`netsh ebpf`, and measure with the same curl/ping scripts
in Audit mode. `-Mode XdpProbe` in Reach13 prints this checklist against your live
OS/SecureBoot/VBS state and **installs nothing**.
