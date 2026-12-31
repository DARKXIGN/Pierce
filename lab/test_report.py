#!/usr/bin/env python3
"""Unit tests for lab/report.py (run by ctest, or: python3 lab/test_report.py)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ci_check  # noqa: E402
import report  # noqa: E402
import run_real  # noqa: E402


class Wilson(unittest.TestCase):
    def test_known_values(self):
        # 87/100 worked by hand: centre = (0.87 + z²/200) / (1 + z²/100) = 0.8563,
        # half-width = z·sqrt(0.87·0.13/100 + z²/40000) / (1 + z²/100) = 0.0661.
        lo, hi = report.wilson(87, 100)
        self.assertAlmostEqual(lo, 0.7902, places=4)
        self.assertAlmostEqual(hi, 0.9224, places=4)

    def test_edges_stay_in_range(self):
        lo, hi = report.wilson(100, 100)
        self.assertAlmostEqual(hi, 1.0)
        self.assertAlmostEqual(lo, 0.9630, places=4)
        lo, hi = report.wilson(0, 100)
        self.assertAlmostEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.0370, places=4)


class Percentile(unittest.TestCase):
    def test_nearest_rank(self):
        values = list(range(1, 101))
        self.assertEqual(report.percentile(values, 50), 50)
        self.assertEqual(report.percentile(values, 95), 95)
        self.assertEqual(report.percentile([7.0], 95), 7.0)


class EndToEnd(unittest.TestCase):
    def write(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_tables_and_splice(self):
        rows = ["natA,natB,attempt,success,time_to_connect_ms,probes_sent,path"]
        rows += [f"full,symmetric-random,{i},{int(i <= 87)},{i if i <= 87 else ''},9,direct"
                 for i in range(1, 101)]
        cells, has_time = report.load([self.write("\n".join(rows) + "\n")], "time_to_connect_ms")
        self.assertTrue(has_time)
        body = report.render(cells, has_time, "Time to connect")
        self.assertIn("| full | — | — | — | 87% [79–92] | — |", body)
        self.assertIn("| full | — | — | — | 44 / 83 | — |", body)
        self.assertIn("n = 100", body)

        readme = "a\n<!-- report:x:start -->\nold\n<!-- report:x:end -->\nb\n"
        out = report.splice(readme, "x", "new")
        self.assertEqual(out, "a\n<!-- report:x:start -->\nnew\n<!-- report:x:end -->\nb\n")

    def test_extra_row_labels(self):
        rows = ["natA,natB,attempt,success,time_to_connect_ms,probes_sent,path",
                "full+portmap,full,1,1,40,4,direct", "symmetric-random+pcp,symmetric-random,1,1,50,4,direct"]
        body = report.render(*report.load([self.write("\n".join(rows) + "\n")],
                                          "time_to_connect_ms"), "Time to connect")
        self.assertIn("| full+portmap | 100% [21–100] | — | — | — | — |", body)
        self.assertIn("| symmetric-random+pcp | — | — | — | 100% [21–100] | — |", body)
        self.assertLess(body.index("full+portmap"), body.index("symmetric-random+pcp"))

    def test_relay_table_only_when_relayed(self):
        rows = ["natA,natB,attempt,success,time_to_connect_ms,probes_sent,path"]
        rows += [f"full,full,{i},1,40,4,direct" for i in range(1, 11)]
        plain = report.render(*report.load([self.write("\n".join(rows) + "\n")],
                                           "time_to_connect_ms"), "Time to connect")
        self.assertNotIn("Relay usage", plain)
        rows += [f"symmetric-random,symmetric-random,{i},0,3100,300,relay" for i in range(1, 11)]
        body = report.render(*report.load([self.write("\n".join(rows) + "\n")],
                                          "time_to_connect_ms"), "Time to connect")
        self.assertIn("Relay usage", body)
        self.assertIn("| symmetric-random | — | — | — | 100% [72–100] | — |",
                      body.split("Relay usage")[1])

    def test_upgrade_table(self):
        rows = ["natA,natB,attempt,initial_path,upgrade_ms"]
        rows += ["symmetric-random,port-restricted,1,direct,",
                 "symmetric-random,port-restricted,2,relay,5100",
                 "symmetric-random,port-restricted,3,relay,10200",
                 "symmetric-random,port-restricted,4,relay,"]
        body = report.render_upgrade([self.write("\n".join(rows) + "\n")])
        # 3 started on the relay, 2 upgraded; median of [5100, 10200] by nearest rank is 5100.
        self.assertIn("| symmetric-random × port-restricted | 3 | 67% [21–94] | 5100 / 10200 |", body)

    def test_stage4_table(self):
        rows = ["natA,natB,run,path,ping_avg_ms,ping_loss_pct,iperf_mbps",
                "symmetric-random,port-restricted,1,direct,0.5,0,800",
                "symmetric-random,port-restricted,2,relay,0.8,2,600",
                "symmetric-random,port-restricted,3,direct,0.4,0,820"]
        body = report.render_stage4([self.write("\n".join(rows) + "\n")])
        self.assertIn("| symmetric-random × port-restricted | direct | 2 | 0.40 | 0% | 800 / 800 |", body)
        self.assertIn("| symmetric-random × port-restricted | relay | 1 | 0.80 | 2% | 600 / 600 |", body)

    def test_maplife_table(self):
        rows = ["network,run,delay_s,alive"]
        for run, last_ok in ((1, 60), (2, 90)):
            rows += [f"home,{run},{d},{int(d <= last_ok)}" for d in (30, 60, 90, 120)]
        rows += [f"hotspot,1,{d},1" for d in (30, 60)]
        body = report.render_maplife([self.write("\n".join(rows) + "\n")])
        self.assertIn("| home | 2 | 60–90 s, 90–120 s | 30 s |", body)
        self.assertIn("| hotspot | 1 | ≥ 60 s | 30 s |", body)

    def test_pivot_by_column(self):
        rows = ["natA,natB,delay_ms,attempt,success,time_to_connect_ms,probes_sent,path"]
        for d in ("200", "0", "50"):
            rows += [f"full,full,{d},{i},1,{10 + i},4,direct" for i in range(1, 11)]
        rows += [f"port-restricted,symmetric-random,0,{i},0,,150,none" for i in range(1, 11)]
        cells, has_time = report.load([self.write("\n".join(rows) + "\n")],
                                      "time_to_connect_ms", by="delay_ms")
        body = report.render(cells, has_time, "Time to connect", by="delay_ms")
        # Columns sorted numerically (0, 50, 200), not as text.
        self.assertIn("| NAT A × NAT B | delay_ms = 0 | delay_ms = 50 | delay_ms = 200 |", body)
        self.assertIn("| full × full | 100% [72–100] | 100% [72–100] | 100% [72–100] |", body)
        self.assertIn("| port-restricted × symmetric-random | 0% [0–28] | — | — |", body)


class CiCheck(unittest.TestCase):
    def write(self, rows):
        f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        f.write("natA,natB,attempt,success,time_to_connect_ms,probes_sent,path\n")
        f.write("\n".join(rows) + "\n")
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def rows(self, a, b, ok, n, fail_path="relay"):
        return [f"{a},{b},{i},{int(i <= ok)},,1,{'direct' if i <= ok else fail_path}"
                for i in range(1, n + 1)]

    def test_binom_cdf(self):
        self.assertAlmostEqual(ci_check.binom_cdf(10, 10, 0.3), 1.0)
        self.assertAlmostEqual(ci_check.binom_cdf(0, 2, 0.5), 0.25)

    def test_tolerates_noise_fails_on_regression(self):
        ref = self.write(self.rows("full", "full", 100, 100) +
                         self.rows("symmetric-random", "port-restricted", 64, 100))
        # 8/10 against 100/100 passes, 7/10 fails; 3/10 against 64/100 passes, 1/10 fails.
        self.assertEqual(ci_check.check(ref, self.write(self.rows("full", "full", 8, 10))), [])
        self.assertEqual(len(ci_check.check(ref, self.write(self.rows("full", "full", 7, 10)))), 1)
        self.assertEqual(ci_check.check(
            ref, self.write(self.rows("symmetric-random", "port-restricted", 3, 10))), [])
        self.assertEqual(len(ci_check.check(
            ref, self.write(self.rows("symmetric-random", "port-restricted", 1, 10)))), 1)

    def test_all_direct_ideal_reference(self):
        run = self.write(self.rows("full", "full", 9, 10) + self.rows("full", "restricted", 6, 10))
        ideal = {k: [100, 100, 0] for k in ci_check.load(run)}
        problems = ci_check.check("ideal", run, ref_cells=ideal)
        self.assertEqual(len(problems), 1)  # 9/10 is fine, 6/10 is not
        self.assertIn("full x restricted", problems[0])

    def test_all_direct_cli_allows_a_only_rows(self):
        run = self.write(self.rows("full+ipv6", "full", 10, 10) +
                         self.rows("symmetric-random+ipv6-A-only", "symmetric-random", 0, 10))
        with self.assertRaises(SystemExit) as e:
            sys.argv = ["ci_check.py", "--all-direct", run]
            ci_check.main()
        self.assertEqual(e.exception.code, 0)

    def test_lost_relay_fallback_fails(self):
        ref = self.write(self.rows("symmetric-random", "symmetric-random", 0, 100))
        run = self.write(self.rows("symmetric-random", "symmetric-random", 0, 10, fail_path="none"))
        self.assertEqual(len(ci_check.check(ref, run)), 1)


class RealNetwork(unittest.TestCase):
    HOME, CLOUD = "8.8.4.4:41000", "8.8.8.8:25001"

    def test_combine_follows_the_lab_rules(self):
        direct = run_real.combine(f"1,60,5,direct,{self.CLOUD}", f"1,80,7,direct,{self.HOME}")
        self.assertEqual(direct, {"success": 1, "time_to_connect_ms": 80, "probes_sent": 12,
                                  "path": "direct"})
        relay = "0,3071,160,relay,8.8.8.8:3480"
        self.assertEqual(run_real.combine(relay, relay)["path"], "relay")
        self.assertEqual(run_real.combine(relay, relay)["success"], 0)
        # Only one side got through, or the sides ended on different paths: not connected.
        for other in ("0,,150,none,", relay):
            r = run_real.combine(f"1,60,5,direct,{self.CLOUD}", other)
            self.assertEqual((r["success"], r["path"], r["time_to_connect_ms"]), (0, "none", ""))

    def test_side_path_spots_a_shared_vpn(self):
        ok_a, ok_b = f"1,60,5,direct,{self.CLOUD}", f"1,80,7,direct,{self.HOME}"
        self.assertIsNone(run_real.side_path(ok_a, ok_b, "8.8.8.8"))
        self.assertIsNone(run_real.side_path("0,,150,none,", "0,,150,none,", "8.8.8.8"))
        self.assertIsNotNone(run_real.side_path("1,9,5,direct,100.64.0.2:25001", ok_b, "8.8.8.8"))
        self.assertIsNotNone(run_real.side_path(ok_a, "1,9,5,direct,100.64.0.1:20001", "8.8.8.8"))

    def test_table_columns_come_from_the_data(self):
        cells = {("home", "public-host"): [9, 10, [], 1]}
        text = report.table(cells, report.fmt_rate)
        self.assertIn("| NAT A \\ NAT B | public-host |", text)
        self.assertIn("| home | 90% [60–98] |", text)


if __name__ == "__main__":
    unittest.main()
