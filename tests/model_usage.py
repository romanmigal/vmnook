"""Run every reference usage scenario through the release and compare both outputs."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


root = Path(__file__).resolve().parents[1]
release = Path(sys.argv[1]).resolve()
fixture = runpy.run_path(root / "tests/fixtures/legacy/test-model-usage-report.py")
legacy = fixture["report"]
reference_report = legacy.build_report


def compare(args, prices):
    expected = reference_report(args, prices)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        price_table = root / "prices.json"
        report_json = root / "report.json"
        report_text = root / "report.md"
        price_table.write_text(json.dumps(prices))
        argv = [str(release), "host", "model-usage-report", "--month", args.month, "--tz", args.tz,
                "--proxy-log", str(args.proxy_log), "--prices", str(price_table),
                "--json-out", str(report_json), "--markdown-out", str(report_text)]
        if args.provider_csv:
            argv += ["--provider-csv", str(args.provider_csv)]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", ""), proc
        actual = json.loads(report_json.read_text())
        expected["generated_at"] = actual["generated_at"]
        if actual != expected:
            raise AssertionError((expected, actual))
        assert report_text.read_text() == legacy.markdown(expected)
        return actual


class ReportTests(unittest.TestCase):
    def test_calendar_month_default_flash_price_and_invalid_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "requests.jsonl"
            out = Path(temporary) / "report.json"
            usage = dict(input_tokens=1000, output_tokens=500, total_tokens=1500)
            valid = dict(vm="demo", model="deepseek-flash", request_id="same", usage=usage)
            lines = [dict(valid, ts=f"2026-{m}-02T12:00:00Z") for m in ("01", "10", "11", "12")]
            invalid = dict(lines[0], uncertain="false", model="unknown", usage=None)
            log.write_text("\n".join(map(json.dumps, [invalid, *lines])))
            cmd = [str(release), "host", "model-usage-report", "--proxy-log", str(log),
                   "--json-out", str(out), "--month"]
            for value in ("2026-1", "2026-+1", "+026-01", "2026-13", "2026-00"):
                result = subprocess.run([*cmd, value], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn("YYYY-MM", result.stderr)
                self.assertFalse(out.exists())
            subprocess.run([*cmd, "2026-01"], check=True)
            proxy = json.loads(out.read_text())["proxy"]
            self.assertEqual(proxy["requests"], 1)
            self.assertEqual(proxy["outside_month"], 3)
            self.assertEqual(proxy["invalid_lines"], 1)
            self.assertEqual(proxy["usage_unknown"], 0)
            self.assertEqual(proxy["unknown_price"], [])
            self.assertEqual(proxy["duplicates"], 0)
            self.assertTrue(proxy["cost_known"])
            self.assertAlmostEqual(proxy["cost"], 0.00045)


legacy.build_report = compare
suite = unittest.defaultTestLoader.loadTestsFromTestCase(fixture["UsageReportTests"])
suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(ReportTests))
result = unittest.TextTestRunner().run(suite)
sys.exit(not result.wasSuccessful())
