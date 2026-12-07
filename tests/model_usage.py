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


legacy.build_report = compare
suite = unittest.defaultTestLoader.loadTestsFromTestCase(fixture["UsageReportTests"])
result = unittest.TextTestRunner().run(suite)
sys.exit(not result.wasSuccessful())
