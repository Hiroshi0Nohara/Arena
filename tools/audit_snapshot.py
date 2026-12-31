#!/usr/bin/env python3
"""Offline mirror of the NetForge-Reach13 audit rules.

Scores a captured machine snapshot (fixtures/sample_snapshot.json shape) and
emits personalized verdicts. This file is the executable specification: the
PowerShell modules in src/ps/ must contain the same driver table, GUIDs and
profile values, and tests/test_reach13.py cross-checks that contract.
Stdlib only. Exit 0 on success; 2 on malformed input.
"""

import argparse
import json
import statistics
import sys
from pathlib import Path

# --- Contract constants (must stay in sync with src/ps/00-Header.ps1) ---
KNOWN_LATEST_DRIVER = "2024.10.231.0"  # HP sp173924, Sep 2026 (SD-004 family)
KNOWN_ALT_DRIVER_BRANCH = "2024.0.8.x"  # Lenovo/OEM branch; rtw88#436 rollback report
WIRELESS_SUBGROUP = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"
WIRELESS_SETTING = "12bbebe6-58d6-4636-95bb-3217ef867c1a"
Lecture_DC_WIRELESS = 1  # Low Power Saving (balance), not Maximum Saving (3)
AC_WIRELESS = 0  # Maximum Performance
DOH_TEMPLATES = {
    "1.1.1.1": "https://cloudflare-dns.com/dns-query",
    "1.0.0.1": "https://cloudflare-dns.com/dns-query",
    "8.8.8.8": "https://dns.google/dns-query",
    "8.8.4.4": "https://dns.google/dns-query",
}
PHY_CEILINGS_MBPS = {  # RTL8822CE 2T2R, vendor spec (PROOF A/B)
    "2.4GHz HT20": 144.4,
    "2.4GHz HT40": 300.0,  # 150/stream advertised max; 300 = 2ss HT40 SGI ceiling
    "5GHz VHT20": 173.3,
    "5GHz VHT40": 400.0,
    "5GHz VHT80": 866.7,
}
YOUTUBE_1080P_MBPS = 12.0  # generous upper bound for VP9 1080p30 + audio


def driver_is_outdated(version: str) -> bool:
    def key(v):
        parts = []
        for chunk in str(v).split("."):
            digits = "".join(c for c in chunk if c.isdigit())
            parts.append(int(digits) if digits else 0)
        return parts

    return key(version) < key(KNOWN_LATEST_DRIVER)


def battery_budget_w(design_wh: float, health_pct: float, hours: float) -> float:
    """Average watts available for a target runtime at a given battery health."""
    if hours <= 0:
        raise ValueError("hours must be positive")
    return round(design_wh * (health_pct / 100.0) / hours, 2)


def dns_median_ms(latencies: dict) -> float:
    if not isinstance(latencies, dict):
        return 0.0
    vals = [v for v in latencies.values() if isinstance(v, (int, float))]
    return float(statistics.median(vals)) if vals else 0.0


def audit(snap: dict) -> dict:
    if not isinstance(snap, dict):
        snap = {}
    findings = []

    def _d(key):
        v = snap.get(key)
        return v if isinstance(v, dict) else {}

    def add(code, severity, finding, action):
        findings.append({"code": code, "severity": severity, "finding": finding, "action": action})

    ver = _d("driver").get("version", "")
    if ver and driver_is_outdated(ver):
        add(
            "DRIVER-UPDATE",
            "medium",
            f"Installed RTL8822CE {ver} predates HP latest known {KNOWN_LATEST_DRIVER} (sp173924, Sep 2026).",
            "Audit reports it; update manually from HP after a backup. Never auto-install.",
        )

    wifi = _d("wifi")
    link = wifi.get("link_speed_mbps") or 0
    if link and isinstance(link, int):
        margin = round(link / YOUTUBE_1080P_MBPS, 1)
        add(
            "LINK-MARGIN",
            "info",
            f"Negotiated link {link} Mbps is ~{margin}x the 1080p need; buffering is stall/jitter, not raw PHY.",
            "Fix LPS/ASPM/scan stalls and DC wireless power mode; do not chase PHY rate.",
        )

    adv = _d("advanced")
    if str(adv.get("Preferred Band", "")).startswith("2."):
        add(
            "PREFERBAND-HOME-ONLY",
            "medium",
            "Preferred Band is '2.4G first' globally; correct at home, wrong stickiness in the 5GHz office.",
            "Watcher sets PreferBand by SSID/BSSID: home=2.4G first, office=5G first (valid-value guarded).",
        )

    if "2024" not in str(adv.get("Wireless Mode", "")) and "802.11a/b/g" in str(adv.get("Wireless Mode", "")):
        add(
            "WIRELESSMODE-LABEL",
            "info",
            "Wireless Mode label reads 802.11a/b/g but link negotiates 802.11n/VHT (117 Mbps > 54 Mbps g-ceiling); "
            "HP INF exposes no a/n/ac enum in ValidDisplayValues.",
            "Do not force WirelessMode. Verify HTMode=VHT and radio type instead (valid-value guarded).",
        )

    dns = _d("dns")
    if dns.get("wifi_ipv4") and not str(dns.get("doh_table", "")).strip():
        add(
            "DOH-MISSING",
            "high",
            "DNS servers are manual Cloudflare IPs but the DoH table is empty: queries leave as plain UDP/53, "
            "spoofable and blockable by the ISP path.",
            "netsh dnsclient set encryption (Cloudflare template, autoupgrade+udpfallback) and set global doh=auto.",
        )

    lat = dns.get("latency_ms") if isinstance(dns.get("latency_ms"), dict) else {}
    quad9 = lat.get("9.9.9.9")
    if isinstance(quad9, (int, float)) and quad9 > 200:
        add(
            "QUAD9-PATH",
            "medium",
            f"9.9.9.9 lookup took {quad9} ms from this BSNL Ajmer path (anycast node unreachable/slow).",
            "Exclude Quad9 from the resolver set on this line; Cloudflare/Google measured 13-16 ms.",
        )

    mtu = snap.get("mtu", {}) if isinstance(snap.get("mtu"), dict) else {}
    try:
        path_mtu = int(mtu.get("path_to_8_8_8_8") or mtu.get("wifi") or 0)
    except (TypeError, ValueError):
        path_mtu = 0
    if path_mtu:
        clamped = max(576, min(1500, path_mtu))
        add(
            "MTU-PROBE",
            "info",
            f"Empirical path MTU to 8.8.8.8 is {path_mtu} (forum claims for BSNL PPPoE say 1492 or 1460; measurement wins).",
            f"Set Wi-Fi subinterface MTU to probed {clamped}, persistent; re-probe after topology change.",
        )

    ctx = _d("context")
    _sys = _d("system")
    if ctx.get("battery_wh_design") or _sys.get("battery_wh_design"):
        try:
            wh = float(_sys.get("battery_wh_design", 53))
        except (TypeError, ValueError):
            wh = 53.0
        budget = battery_budget_w(wh, 85, 6)
        add(
            "BATTERY-6H",
            "high",
            f"53Wh design at assumed 85% health gives {budget:.2f}W average for 6h; display+SoC hw-decode must fit that envelope.",
            "Lecture profile: DC wireless=Low Power Saving(1), no display/sleep timeout, brightness step-down, "
            "VP9 hardware decode verified in browser; radio LPS/ASPM kept off to prevent stalls (cost is small vs display).",
        )

    tcp = _d("tcp")
    _tcp_global = tcp.get("global") if isinstance(tcp.get("global"), dict) else {}
    if _tcp_global.get("rsc") == "disabled" and tcp.get("congestion_provider") == "bbr2":
        add(
            "TCP-OK",
            "info",
            "TCP state already matches target (BBR2 supplemental, RSC off, pacing always).",
            "Re-apply idempotently and read-back; change nothing else.",
        )

    if _d("defender").get("net_protection") == 0:
        add(
            "DEFENDER-NETPROT",
            "low",
            "Defender Network Protection is 0 (off).",
            "Reported only. User priority ranks access/speed above safety; script never toggles it silently.",
        )

    return {
        "captured_utc": snap.get("captured_utc", ""),
        "known_latest_driver": KNOWN_LATEST_DRIVER,
        "alt_driver_branch_observed": KNOWN_ALT_DRIVER_BRANCH,
        "dns_median_ms": dns_median_ms(lat),
        "battery_6h_budget_w_at_85pct": battery_budget_w(
            float(_sys.get("battery_wh_design", 53))
            if str(_sys.get("battery_wh_design", 53)).replace(".", "", 1).isdigit()
            else 53.0,
            85,
            6,
        ),
        "phy_ceilings_mbps": PHY_CEILINGS_MBPS,
        "doh_templates": DOH_TEMPLATES,
        "findings": findings,
        "finding_count": len(findings),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score a captured snapshot with Reach13 audit rules")
    ap.add_argument("snapshot", help="Path to snapshot JSON")
    ap.add_argument("-o", "--out", default="", help="Write report JSON here (default stdout)")
    args = ap.parse_args(argv)
    p = Path(args.snapshot)
    if not p.exists():
        print(f"missing snapshot: {p}", file=sys.stderr)
        return 2
    try:
        snap = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"malformed snapshot JSON: {exc}", file=sys.stderr)
        return 2
    report = audit(snap)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out} ({report['finding_count']} findings)")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
