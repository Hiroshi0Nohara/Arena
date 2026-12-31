#!/usr/bin/env python3
"""All-conditions dominance + audit robustness tests.

Runs the full 365-day scenario rotation: every day picks a condition
(home/office, AC/DC, congestion, WinUpdate reset, DoH down, ISP block,
driver collapse, S0 standby) and asserts Reach13 never loses a scored
factor to the stock-Windows baseline, and wins where mechanisms evidence it.
Also fuzzes the audit mirror with mutated snapshots (must never crash).
"""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import audit_snapshot as A  # noqa: E402
import benchmark as B  # noqa: E402


def load_fixture():
    return json.loads((ROOT / "fixtures" / "sample_snapshot.json").read_text(encoding="utf-8"))


class ScenarioMatrixTests(unittest.TestCase):
    def test_365_day_matrix_no_losses(self):
        m = B.run_matrix(365)
        self.assertTrue(m["all_pass"], m["violations"][:3])
        self.assertEqual(len(m["unique_scenarios"]), 10)

    def test_every_scenario_passes(self):
        for name in B.SCENARIOS:
            r = B.compare(name)
            self.assertEqual(r["losses"], 0, name)
            self.assertEqual(r["verdict"], "PASS", name)

    def test_reach_wins_where_evidenced(self):
        self.assertEqual(B.compare("home_dc_lecture")["factors"]["stall"], "win")
        self.assertEqual(B.compare("isp_dns_block")["factors"]["access"], "win")
        self.assertEqual(B.compare("office_5g_ac")["factors"]["phy"], "win")
        self.assertEqual(B.compare("home_ac_clean")["factors"]["congestion"], "win")
        self.assertEqual(B.compare("home_ac_clean")["factors"]["platform"], "win")
        self.assertEqual(B.compare("home_ac_clean")["factors"]["ebpf_xdp"], "win")
        self.assertEqual(B.compare("winupdate_reset")["factors"]["ebpf_xdp"], "tie")
        self.assertEqual(B.compare("home_ac_clean")["factors"]["detection"], "win")

    def test_honest_ties_at_physics(self):
        # PHY-capped / broken-driver days: no invented wins, but no losses either.
        self.assertEqual(B.compare("neighbor_ht40_intolerant")["factors"]["phy"], "tie")
        self.assertEqual(B.compare("driver_crash_branch")["factors"]["phy"], "tie")
        self.assertEqual(B.compare("doh_endpoint_down")["factors"]["access"], "tie")

    def test_winupdate_reset_detected_not_won(self):
        f = B.compare("winupdate_reset")["factors"]
        self.assertEqual(f["stall"], "tie")       # values reverted...
        self.assertEqual(f["detection"], "win")   # ...but daily bench catches it

    def test_snapshot_dns_win(self):
        s = B.score_snapshot(load_fixture())
        self.assertEqual(s["dns_vs_stock"], "win")
        self.assertEqual(s["dns_best_public_ms"], 13)
        self.assertEqual(s["dns_gateway_ms"], 78)
        self.assertEqual(s["quad9_ms"], 979)


class DecideProfileTests(unittest.TestCase):
    def test_band_logic(self):
        self.assertEqual(B.decide_profile(True, "2.4 GHz", "Home"), "Home")
        self.assertEqual(B.decide_profile(False, "5 GHz", "Office"), "Office")
        self.assertEqual(B.decide_profile(False, "", "Unknown"), "Home")

    def test_hint_overrides_order(self):
        # Mirror PS order: office hint sets Office, home hint then overrides back.
        self.assertEqual(B.decide_profile(True, "2.4 GHz", "MyOfficeAP", office_hint="myoffice"), "Office")
        self.assertEqual(B.decide_profile(True, "5 GHz", "HomeNet", home_hint="homenet"), "Home")
        self.assertEqual(B.decide_profile(True, "5 GHz", "BothNet", home_hint="both", office_hint="both"), "Home")


class AuditFuzzTests(unittest.TestCase):
    def test_empty_and_garbage_snapshots_do_not_crash(self):
        bad_inputs = [
            {},
            {"driver": {"version": "not-a-version"}},
            {"driver": {"version": ""}, "wifi": {"link_speed_mbps": "fast"}},
            {"dns": {"wifi_ipv4": ["1.1.1.1"], "doh_table": "", "latency_ms": {"9.9.9.9": "slow"}}},
            {"mtu": {"path_to_8_8_8_8": "banana", "wifi": None}},
            {"mtu": "not-a-dict"},
            {"system": {"battery_wh_design": "lots"}},
            {"defender": {"net_protection": "off"}},
            {"tcp": {"global": {"rsc": "disabled"}, "congestion_provider": "bbr2"}},
        ]
        for snap in bad_inputs:
            rep = A.audit(copy.deepcopy(snap))
            self.assertIn("findings", rep)
            self.assertGreaterEqual(rep["finding_count"], 0)

    def test_mutation_sweep(self):
        base = load_fixture()
        mutations = []
        for key in ["driver", "dns", "mtu", "wifi", "advanced", "tcp", "defender"]:
            m = copy.deepcopy(base)
            m[key] = None
            mutations.append(m)
            m2 = copy.deepcopy(base)
            if isinstance(m2.get(key), dict):
                m2[key] = {"unexpected": [1, 2, 3]}
                mutations.append(m2)
        for snap in mutations:
            rep = A.audit(snap)
            self.assertEqual(rep["known_latest_driver"], A.KNOWN_LATEST_DRIVER)


class DashboardBenchmarkTests(unittest.TestCase):
    def test_benchmark_endpoint_shape(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import dashboard
        report = dashboard.build_benchmark()
        self.assertTrue(report["matrix_all_pass"])
        self.assertEqual(report["violations"], 0)


if __name__ == "__main__":
    unittest.main()
