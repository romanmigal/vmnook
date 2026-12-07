#!/usr/bin/env python3
"""Tests for scripts/model-usage-report.py using synthetic fixtures."""

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
loader = importlib.machinery.SourceFileLoader("usage_report", str(SCRIPTS / "model-usage-report.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
report = importlib.util.module_from_spec(spec)
loader.exec_module(report)

PRICES = {
    "version": "test-1",
    "currency": "USD",
    "unit": "per_1m_tokens",
    "models": {"deepseek-v4.1-flash": {"input": 0.12, "output": 0.48}},
}


def proxy_line(ts, request_id, vm, model, usage, uncertain=False):
    return json.dumps({
        "ts": ts, "request_id": request_id, "vm": vm, "model": model,
        "route": "go", "upstream_status": 200, "duration_ms": 1,
        "usage": usage, "uncertain": uncertain,
    })


class UsageReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.prices = self.root / "prices.json"
        self.prices.write_text(json.dumps(PRICES))
        self.proxy = self.root / "requests.jsonl"
        self.provider = self.root / "provider.csv"

    def write_proxy(self, lines):
        self.proxy.write_text("\n".join(lines) + "\n")

    def write_provider(self, rows):
        header = ("day,user_type,user_id,user_name,provider,model,requests,"
                  "input_tokens,output_tokens,cache_read_tokens,"
                  "cache_write_5m_tokens,cache_write_1h_tokens,cost_micro_cents,cost_usd")
        body = [header]
        for row in rows:
            body.append(",".join(str(value) for value in row))
        self.provider.write_text("\n".join(body) + "\n")

    def make_args(self, month="2026-12", tz="UTC", provider=False):
        class Args:
            pass
        args = Args()
        args.proxy_log = self.proxy
        args.provider_csv = self.provider if provider else None
        args.month = month
        args.tz = tz
        return args

    def test_groups_dedups_and_marks_unknown(self):
        self.write_proxy([
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500}),
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500}),
            proxy_line("2026-12-05T11:00:00Z", "b", "masha", "deepseek-v4.1-flash",
                       {"input_tokens": 2000, "output_tokens": 1000, "total_tokens": 3000}),
            proxy_line("2026-12-05T12:00:00Z", "c", "irina", "unknown-model",
                       {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30}),
            proxy_line("2026-12-05T13:00:00Z", "d", "masha", "deepseek-v4.1-flash",
                       None, uncertain=True),
            proxy_line("2026-11-30T23:30:00Z", "e", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}),
            "{not json",
        ])
        self.write_provider([
            ("2026-12-05", "member", "user_1", "person@example.com", "opencode-go",
             "deepseek-v4.1-flash", 3, 3000, 1500, 100, 10, 20, 0, 0.001),
            ("2026-11-30", "member", "user_1", "person@example.com", "opencode-go",
             "deepseek-v4.1-flash", 9, 9, 9, 0, 0, 0, 0, 0.9),
        ])
        data = report.build_report(self.make_args(provider=True), PRICES)
        self.assertEqual(data["proxy"]["requests"], 4)
        self.assertEqual(data["proxy"]["duplicates"], 1)
        self.assertEqual(data["proxy"]["invalid_lines"], 1)
        self.assertEqual(data["proxy"]["outside_month"], 1)
        self.assertEqual(data["proxy"]["usage_unknown"], 1)
        self.assertEqual(data["proxy"]["uncertain"], 1)
        self.assertEqual(data["proxy"]["by_vm"]["irina"]["requests"], 2)
        self.assertEqual(data["proxy"]["by_vm"]["masha"]["requests"], 2)
        self.assertEqual(data["proxy"]["by_model"]["deepseek-v4.1-flash"]["requests"], 3)
        self.assertEqual(len(data["proxy"]["by_vm_model"]), 3)
        self.assertEqual(data["proxy"]["by_vm_model"][0]["vm"], "irina")
        self.assertIn("unknown-model", data["proxy"]["unknown_price"])
        self.assertFalse(data["proxy"]["cost_known"])
        self.assertEqual(data["provider"]["requests"], 3)
        self.assertEqual(data["provider"]["cache_read_tokens"], 100)
        self.assertEqual(data["provider"]["cache_write_tokens"], 30)
        text = report.markdown(data)
        self.assertNotIn("person@example.com", text)
        self.assertNotIn("user_1", text)

    def test_month_boundary_uses_timezone(self):
        self.write_proxy([
            proxy_line("2026-05-31T22:30:00Z", "boundary", "irina",
                       "deepseek-v4.1-flash",
                       {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}),
        ])
        june = report.build_report(self.make_args(month="2026-06", tz="Europe/Moscow"), PRICES)
        may = report.build_report(self.make_args(month="2026-05", tz="Europe/Moscow"), PRICES)
        self.assertEqual(june["proxy"]["requests"], 1)
        self.assertEqual(may["proxy"]["requests"], 0)

    def test_repeated_import_does_not_double(self):
        self.write_proxy([
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150}),
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150}),
        ])
        first = report.build_report(self.make_args(), PRICES)
        second = report.build_report(self.make_args(), PRICES)
        self.assertEqual(first["proxy"], second["proxy"])
        self.assertEqual(first["proxy"]["requests"], 1)
        self.assertEqual(first["proxy"]["input_tokens"], 100)
        self.assertEqual(first["proxy"]["total_tokens"], 150)

    def test_unknown_usage_is_not_counted_as_zero(self):
        self.write_proxy([
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150}),
            proxy_line("2026-12-05T11:00:00Z", "b", "masha", "deepseek-v4.1-flash",
                       None, uncertain=True),
        ])
        data = report.build_report(self.make_args(), PRICES)
        self.assertEqual(data["proxy"]["requests"], 2)
        self.assertEqual(data["proxy"]["input_tokens"], 100)
        self.assertEqual(data["proxy"]["total_tokens"], 150)
        self.assertEqual(data["proxy"]["usage_unknown"], 1)
    def test_provider_day_uses_report_timezone(self):
        self.write_proxy([])
        self.write_provider([
            ("2026-12-01", "member", "user_1", "person@example.com", "opencode-go",
             "deepseek-v4.1-flash", 1, 10, 5, 0, 0, 0, 0, 0.0000036),
        ])
        december = report.build_report(self.make_args(month="2026-12", tz="America/New_York",
                                                      provider=True), PRICES)
        november = report.build_report(self.make_args(month="2026-11", tz="America/New_York",
                                                      provider=True), PRICES)
        self.assertEqual(december["provider"]["requests"], 0)
        self.assertEqual(november["provider"]["requests"], 1)

    def test_total_token_mismatch_uses_input_output(self):
        self.write_proxy([
            proxy_line("2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
                       {"input_tokens": 100, "output_tokens": 50, "total_tokens": 999}),
        ])
        data = report.build_report(self.make_args(), PRICES)
        self.assertEqual(data["proxy"]["total_mismatch"], 1)
        self.assertEqual(data["proxy"]["total_tokens"], 150)

    def test_non_boolean_uncertain_is_invalid(self):
        line = json.loads(proxy_line(
            "2026-12-05T10:00:00Z", "a", "irina", "deepseek-v4.1-flash",
            {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}))
        line["uncertain"] = "false"
        self.write_proxy([json.dumps(line)])
        data = report.build_report(self.make_args(), PRICES)
        self.assertEqual(data["proxy"]["requests"], 0)
        self.assertEqual(data["proxy"]["invalid_lines"], 1)


if __name__ == "__main__":
    unittest.main()
