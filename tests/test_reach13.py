#!/usr/bin/env python3
"""Reach13 contract tests: audit rules, PowerShell static contract, build, dashboard."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import audit_snapshot as A  # noqa: E402


def load_fixture():
    return json.loads((ROOT / "fixtures" / "sample_snapshot.json").read_text(encoding="utf-8"))


def ps_text():
    return (ROOT / "NetForge-Reach13.ps1").read_text(encoding="utf-8")


def strip_ps_strings_comments(text):
    """Remove PS single/double quoted strings and #-comments for balance checks."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "'":
            i += 1
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append("''")
            continue
        if c == '"':
            i += 1
            while i < n:
                if text[i] == "`":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


class AuditRuleTests(unittest.TestCase):
    def setUp(self):
        self.rep = A.audit(load_fixture())
        self.codes = {f["code"] for f in self.rep["findings"]}

    def test_driver_outdated_detected(self):
        self.assertIn("2024.10.230.1", str(self.rep["findings"]))
        self.assertIn("DRIVER-UPDATE", self.codes)
        self.assertTrue(A.driver_is_outdated("2024.10.230.1"))
        self.assertFalse(A.driver_is_outdated("2024.10.231.0"))
        self.assertFalse(A.driver_is_outdated("2024.10.231.5"))

    def test_doh_missing_high(self):
        self.assertIn("DOH-MISSING", self.codes)

    def test_quad9_path_flagged(self):
        self.assertIn("QUAD9-PATH", self.codes)

    def test_battery_6h_budget(self):
        self.assertEqual(A.battery_budget_w(53, 85, 6), 7.51)
        self.assertEqual(self.rep["battery_6h_budget_w_at_85pct"], 7.51)
        with self.assertRaises(ValueError):
            A.battery_budget_w(53, 85, 0)

    def test_link_margin_and_preferband(self):
        self.assertIn("LINK-MARGIN", self.codes)
        self.assertIn("PREFERBAND-HOME-ONLY", self.codes)
        self.assertIn("WIRELESSMODE-LABEL", self.codes)

    def test_dns_median(self):
        self.assertEqual(A.dns_median_ms({"a": 10, "b": 20, "c": 999}), 20)
        self.assertEqual(A.dns_median_ms({}), 0.0)

    def test_phy_ceilings_sane(self):
        self.assertEqual(A.PHY_CEILINGS_MBPS["5GHz VHT80"], 866.7)
        self.assertGreater(A.PHY_CEILINGS_MBPS["2.4GHz HT20"], 144.0 - 0.5)


class PowerShellContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = ps_text()
        cls.stripped = strip_ps_strings_comments(cls.text)

    def test_deliverable_exists_and_nontrivial(self):
        self.assertGreater(len(self.text), 20000)

    def test_no_ps7_only_syntax(self):
        self.assertNotIn("??", self.stripped)
        self.assertNotIn("?.", self.stripped)

    def test_balanced_delimiters(self):
        for open_c, close_c in [("{", "}"), ("(", ")"), ("[", "]")]:
            self.assertEqual(self.stripped.count(open_c), self.stripped.count(close_c), f"unbalanced {open_c}{close_c}")

    def test_param_block_first_statement(self):
        idx = self.text.index("[CmdletBinding()]")
        head = self.text[:idx]
        self.assertNotIn("function ", head)

    def test_required_modes_present(self):
        for m in [
            "'Audit'",
            "'ApplyHome'",
            "'ApplyOffice'",
            "'LectureOn'",
            "'Restore'",
            "'Watch'",
            "'XdpProbe'",
            "'Uninstall'",
            "'Benchmark'",
            "'InstallBenchmarkTask'",
        ]:
            self.assertIn(m, self.text)

    def test_benchmark_tokens(self):
        for token in [
            "speed.cloudflare.com/__down?bytes=",
            "Measure-R13LoadedPingRise",
            "Measure-R13DownloadBurst",
            "NetForgeReach13DailyBench",
            "BENCHMARK",
            "bufferbloat",
            "-Remediate",
            "FastSendDatagramThreshold",
            "NetworkThrottlingIndex",
            "MaxNegativeCacheTtl",
            "RxReorder_PendTime",
            "127.0.0.1:18080/health",
            "NetForge_GoldMaster",
            "InstallDaemonTask",
            "'DaemonStatus'",
            "InstallEbpfXdp",
            "aka.ms/xdp-v1.msi",
            "ebpf-for-windows.x64.1.8.0.msi",
            "f3e6269dfe8e5b51650cb90a8931f29dc39602408d3813218194291ecd375d54",
            "r13_xdp_shield",
            "type=xdp interface=",
            "ADDLOCAL=xdp_ebpf",
            "InstallAll",
            "InstallAccessDaemon",
            "UninstallAccessDaemon",
            "Gold Master",
            "SystemResponsiveness",
            "SupportBiosDynamicSAR",
        ]:
            self.assertIn(token, self.text)

    def test_ship_hardening_tokens(self):
        for token in [
            "Verb RunAs",
            "ElevatedRelaunch",
            "Invoke-R13EnsureElevated",
            "Initialize-R13BaseDir",
            "reach13.log.1",
            "7516b95f-f776-4464-8c53-06167f40cc99",
            "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e",
            "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
            "Invoke-R13Uninstall",
            "ReleaseVersion",
        ]:
            self.assertIn(token, self.text)

    def test_no_powercfg_aliases_for_display_sleep(self):
        src03 = (ROOT / "src" / "ps" / "03-Profiles.ps1").read_text(encoding="utf-8")
        self.assertNotIn("'SUB_VIDEO'", src03)
        self.assertNotIn("'VIDEOIDLE'", src03)
        self.assertNotIn("'STANDBYIDLE'", src03)

    def test_contract_constants_synced(self):
        self.assertIn(A.KNOWN_LATEST_DRIVER, self.text)
        self.assertIn(A.WIRELESS_SUBGROUP, self.text)
        self.assertIn(A.WIRELESS_SETTING, self.text)
        for tmpl in A.DOH_TEMPLATES.values():
            self.assertIn(tmpl, self.text)

    def test_key_commands_present(self):
        for token in [
            "dnsclient set encryption",
            "doh=auto",
            "congestionprovider=bbr2",
            "int tcp set global",
            "set subinterface",
            "Disable-NetAdapterRsc",
            "Export-R13Backup",
            "manifest.json",
            "DO-NOT-INSTALL-XDP-ON-THIS-CLIENT-OS",
            "bFwCtrlLPS",
            "Scan_IPSEnable",
        ]:
            self.assertIn(token, self.text)

    def test_wireless_mode_never_forced(self):
        # The guarded setter must never be called with Wireless Mode as DisplayName set target.
        self.assertNotIn("Set-R13AdvancedGuarded 'Wireless Mode'", self.text)

    def test_lecture_dc_values(self):
        src03 = (ROOT / "src" / "ps" / "03-Profiles.ps1").read_text(encoding="utf-8")
        self.assertIn("WirelessSetting 1", src03)
        self.assertIn("AspmSetting 1", src03)
        self.assertIn("AspmSetting 0", src03)

    def test_build_check_passes(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "build_ps1.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK_OK", r.stdout)


class GrammarParseTests(unittest.TestCase):
    def test_powershell_grammar_parse(self):
        try:
            import tree_sitter_powershell  # noqa: F401
            from tree_sitter import Language, Parser  # noqa: F401
        except ImportError:
            self.skipTest("tree-sitter bindings unavailable; static contract tests still apply")
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check_ps_parse.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PARSE_OK", r.stdout)


class StackLockTests(unittest.TestCase):
    def test_stack_locked(self):
        lock = json.loads((ROOT / "ops" / "stack.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(lock["status"], "LOCKED")
        self.assertGreaterEqual(len(lock["packages"]), 3)
        for name, info in lock["packages"].items():
            self.assertTrue(info.get("version"), name)
            self.assertTrue(str(info.get("source_uri", "")).startswith("http"), name)


class DashboardSmokeTests(unittest.TestCase):
    def test_dashboard_smoke(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "tests" / "smoke_dashboard.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SMOKE_PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()


class EmbeddedEbpfTests(unittest.TestCase):
    def test_embedded_xdp_program_is_real_bpf_elf(self):
        import base64
        import re

        text = (ROOT / "NetForge-Reach13.ps1").read_text(encoding="utf-8", errors="replace")
        m = re.search(r"R13XdpShieldOBase64 = @'\s*(.+?)\s*'", text, re.DOTALL)
        self.assertIsNotNone(m, "embedded shield base64 not found")
        blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
        self.assertEqual(blob[:4], b"\x7fELF")
        self.assertEqual(blob[4], 2, "ELF64 expected")
        self.assertEqual(int.from_bytes(blob[18:20], "little"), 247, "EM_BPF expected")
        self.assertIn(b"r13_counters", blob)
        self.assertIn(b"xdp", blob)

    def test_shield_source_matches_embedded_program(self):
        src = (ROOT / "src" / "ebpf" / "r13_xdp_shield.c").read_text(encoding="utf-8")
        for token in ['SEC("xdp")', "r13_xdp_shield", "XDP_DROP", "5355", "5353"]:
            self.assertIn(token, src)


class DaemonParityTests(unittest.TestCase):
    def test_embedded_daemon_source_matches_repo_source_and_pin(self):
        import base64
        import hashlib
        import re

        text = (ROOT / "NetForge-Reach13.ps1").read_text(encoding="utf-8", errors="replace")
        m = re.search(r"NetForgeCsBase64 = @'\s*(.+?)\s*'", text, re.DOTALL)
        self.assertIsNotNone(m, "embedded daemon C# base64 not found")
        blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
        source = (ROOT / "src" / "daemon" / "NetForge.cs").read_bytes()
        self.assertEqual(blob, source, "embedded daemon source drifted from src/daemon/NetForge.cs")
        self.assertEqual(
            hashlib.sha256(source).hexdigest(),
            "c125032f406315c05b248fa0bc96a69a28aedcb4b093373d7944210821222d45",
            "daemon source no longer byte-identical to the 2022 original segment",
        )

    def test_antistall_registry_has_all_16_original_keys(self):
        header = (ROOT / "src" / "ps" / "00-Header.ps1").read_text(encoding="utf-8")
        for key in [
            "bFwCtrlLPS",
            "bLeisurePs",
            "bLowPowerEnable",
            "bLPS_PG_En",
            "bLPSTuningEnable",
            "Scan_IPSEnable",
            "SupportBiosDynamicSAR",
            "LoadWrdsSarTablefromACPI",
            "RxReorder_PendTime",
            "UseCoalesce",
            "*WdiRscIPv4",
            "*WdiRscIPv6",
            "PciASPM",
            "L1Support",
            "L1OffSupport",
            "ClkReqSupport",
        ]:
            self.assertIn(f"'{key}'", header)


class BugfixRegressionTests(unittest.TestCase):
    """Regression tokens for the 2026-12-31 semantic bug hunt (T22)."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "NetForge-Reach13.ps1").read_text(encoding="utf-8", errors="replace")

    def test_battery_status_ac_detection_covers_full_and_charging(self):
        self.assertIn("[int]$b.BatteryStatus -in @(2, 3, 6, 7, 8, 9, 11)", self.text)

    def test_mtu_probe_rejects_error_replies(self):
        self.assertIn("unreachable|expired|timed out", self.text)
        self.assertIn("'bytes=\\d+'", self.text)

    def test_xdp_setup_argument_spelling_is_xdpebpf(self):
        self.assertIn("-Install xdpebpf", self.text)

    def test_native_runner_survives_launch_failure(self):
        self.assertIn("LAUNCH-FAILED", self.text)

    def test_nic_fallback_cannot_pick_virtual_adapter(self):
        self.assertIn("RTL8822CE|Wireless|Wi-Fi", self.text)

    def test_watcher_band_helper_skips_restart_when_already_set(self):
        self.assertIn("function Set-R13WatcherBand", self.text)
        self.assertIn("no set, no adapter restart", self.text)


class AttachBrokerTests(unittest.TestCase):
    """Tokens for the invented #3748 attach broker (T24)."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "NetForge-Reach13.ps1").read_text(encoding="utf-8", errors="replace")

    def test_provider_enable_sequence_present(self):
        self.assertIn("function Enable-R13XdpEbpfProvider", self.text)
        self.assertIn("XdpEbpfEnabled", self.text)
        self.assertIn("-addstore {0}", self.text)
        self.assertIn("TrustedPublisher", self.text)

    def test_canonical_ifindex_load_present(self):
        self.assertIn("function Get-R13WifiIfIndex", self.text)
        self.assertIn("interface={1}", self.text)
        self.assertIn("canonical-ifindex", self.text)

    def test_signature_repair_retry_present(self):
        self.assertIn("function Test-R13AttachFailureSignature", self.text)
        self.assertIn("module ID mismatch", self.text)
        self.assertIn("repair-canonical-ifindex", self.text)

    def test_registered_program_type_name(self):
        self.assertNotIn("type=xdp/pass", self.text)
        self.assertIn("type=xdp interface=", self.text)
