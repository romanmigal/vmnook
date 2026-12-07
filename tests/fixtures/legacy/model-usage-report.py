#!/usr/bin/env python3
"""Build a monthly model-usage report from proxy metadata and provider export.

The proxy log is the per-VM source: one JSON line per request with a stable
``request_id``, VM, model and token usage. The provider CSV is an independent
aggregate for cross-checking; it has no per-key split when the host proxy uses
one upstream key. The report never prints prompts, bodies, keys, source
addresses or provider account identifiers.
"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def fail(message):
    raise ValueError(message)


def parse_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        fail("timestamp is missing")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        fail("timestamp is not ISO 8601")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def load_prices(path):
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        fail(f"cannot read price table {path}: {error}")
    if not isinstance(data, dict):
        fail("price table must be a JSON object")
    version = data.get("version")
    currency = data.get("currency", "USD")
    models = data.get("models")
    if not isinstance(version, str) or not version:
        fail("price table needs a version")
    if not isinstance(currency, str) or not currency:
        fail("price table needs a currency")
    if not isinstance(models, dict):
        fail("price table needs a models object")
    cleaned = {}
    for name, price in models.items():
        if not isinstance(name, str) or not name:
            fail("price table model names must be non-empty strings")
        if not isinstance(price, dict):
            fail(f"price for {name} must be an object")
        try:
            input_price = float(price["input"])
            output_price = float(price["output"])
        except (KeyError, TypeError, ValueError):
            fail(f"price for {name} needs numeric input and output")
        if input_price < 0 or output_price < 0:
            fail(f"price for {name} must not be negative")
        cleaned[name] = {"input": input_price, "output": output_price}
    return {"version": version, "currency": currency, "models": cleaned}


def empty_group():
    return {
        "requests": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cost": 0.0,
        "cost_known": True,
        "uncertain": 0,
        "usage_unknown": 0,
        "unknown_price": False,
    }


def add_to(group, *, input_tokens, output_tokens, total_tokens, cost,
           uncertain, usage_unknown, unknown_price):
    group["requests"] += 1
    if input_tokens is not None:
        group["input_tokens"] += input_tokens
    if output_tokens is not None:
        group["output_tokens"] += output_tokens
    if total_tokens is not None:
        group["total_tokens"] += total_tokens
    if cost is None:
        group["cost_known"] = False
    else:
        group["cost"] += cost
    if uncertain:
        group["uncertain"] += 1
    if usage_unknown:
        group["usage_unknown"] += 1
    if unknown_price:
        group["unknown_price"] = True


def add_groups(target, source):
    for key, value in source.items():
        group = target[key]
        group["requests"] += value["requests"]
        group["input_tokens"] += value["input_tokens"]
        group["output_tokens"] += value["output_tokens"]
        group["total_tokens"] += value["total_tokens"]
        group["cost"] += value["cost"]
        group["cost_known"] = group["cost_known"] and value["cost_known"]
        group["uncertain"] += value["uncertain"]
        group["usage_unknown"] += value["usage_unknown"]
        group["unknown_price"] = group["unknown_price"] or value["unknown_price"]


def as_int(value, name):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        fail(f"{name} must be a non-negative integer")
    return value


def load_proxy(path, month, tz, prices):
    rows = defaultdict(empty_group)
    by_vm = defaultdict(empty_group)
    by_model = defaultdict(empty_group)
    by_vm_model = defaultdict(empty_group)
    by_day = defaultdict(empty_group)
    seen = {}
    stats = {
        "lines": 0,
        "requests": 0,
        "duplicates": 0,
        "conflicts": 0,
        "invalid_lines": 0,
        "outside_month": 0,
        "unknown_price": [],
        "usage_unknown": 0,
        "uncertain": 0,
        "total_mismatch": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cost": 0.0,
        "cost_known": True,
    }
    path = Path(path)
    try:
        stream = path.open("r", encoding="utf-8")
    except OSError as error:
        fail(f"cannot read proxy log {path}: {error}")
    with stream:
        for line in stream:
            if not line.strip():
                continue
            stats["lines"] += 1
            try:
                record = json.loads(line)
            except ValueError:
                stats["invalid_lines"] += 1
                continue
            if not isinstance(record, dict):
                stats["invalid_lines"] += 1
                continue
            request_id = record.get("request_id")
            if not isinstance(request_id, str) or not request_id:
                stats["invalid_lines"] += 1
                continue
            try:
                timestamp = parse_timestamp(record.get("ts"))
            except ValueError:
                stats["invalid_lines"] += 1
                continue
            local = timestamp.astimezone(tz)
            if local.strftime("%Y-%m") != month:
                stats["outside_month"] += 1
                continue
            canonical = json.dumps(record, sort_keys=True, ensure_ascii=True)
            if request_id in seen:
                stats["duplicates"] += 1
                if seen[request_id] != canonical:
                    stats["conflicts"] += 1
                continue
            seen[request_id] = canonical

            vm = record.get("vm")
            model = record.get("model")
            if not isinstance(vm, str) or not vm or not isinstance(model, str) or not model:
                stats["invalid_lines"] += 1
                continue
            usage = record.get("usage")
            input_tokens = output_tokens = total_tokens = None
            usage_unknown = False
            if usage is None:
                usage_unknown = True
                stats["usage_unknown"] += 1
            elif isinstance(usage, dict):
                try:
                    input_tokens = as_int(usage.get("input_tokens"), "input_tokens")
                    output_tokens = as_int(usage.get("output_tokens"), "output_tokens")
                    total_tokens = as_int(usage.get("total_tokens"), "total_tokens")
                except ValueError:
                    stats["invalid_lines"] += 1
                    continue
                if input_tokens is None or output_tokens is None or total_tokens is None:
                    usage_unknown = True
                    stats["usage_unknown"] += 1
                elif total_tokens != input_tokens + output_tokens:
                    stats["total_mismatch"] += 1
                    total_tokens = input_tokens + output_tokens
            else:
                stats["invalid_lines"] += 1
                continue

            price = prices["models"].get(model)
            cost = None
            unknown_price = price is None
            if price is not None and input_tokens is not None and output_tokens is not None:
                cost = (input_tokens / 1_000_000 * price["input"]
                        + output_tokens / 1_000_000 * price["output"])
            elif price is None:
                stats["unknown_price"].append(model)

            raw_uncertain = record.get("uncertain", False)
            if not isinstance(raw_uncertain, bool):
                stats["invalid_lines"] += 1
                continue
            uncertain = raw_uncertain
            if uncertain:
                stats["uncertain"] += 1
            if cost is None:
                stats["cost_known"] = False
            else:
                stats["cost"] += cost
            if input_tokens is not None:
                stats["input_tokens"] += input_tokens
            if output_tokens is not None:
                stats["output_tokens"] += output_tokens
            if total_tokens is not None:
                stats["total_tokens"] += total_tokens

            day = local.date().isoformat()
            for group in (rows[(vm, model, day)], by_vm[vm], by_model[model],
                          by_vm_model[(vm, model)], by_day[day]):
                add_to(group, input_tokens=input_tokens, output_tokens=output_tokens,
                       total_tokens=total_tokens, cost=cost, uncertain=uncertain,
                       usage_unknown=usage_unknown, unknown_price=unknown_price)
            stats["requests"] += 1

    stats["unknown_price"] = sorted(set(stats["unknown_price"]))
    return rows, by_vm, by_model, by_vm_model, by_day, stats


def load_provider(path, month, tz):
    by_model = defaultdict(empty_group)
    stats = {
        "rows": 0,
        "requests": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "cost": 0.0,
        "outside_month": 0,
    }
    try:
        stream = Path(path).open("r", encoding="utf-8-sig", newline="")
    except OSError as error:
        fail(f"cannot read provider CSV {path}: {error}")
    with stream:
        reader = csv.DictReader(stream)
        required = {"day", "model", "requests", "input_tokens", "output_tokens",
                    "cache_read_tokens", "cache_write_5m_tokens",
                    "cache_write_1h_tokens", "cost_usd"}
        if not required.issubset(set(reader.fieldnames or [])):
            fail("provider CSV is missing required columns")
        for row in reader:
            day = (row.get("day") or "").strip()
            try:
                day_local = datetime.strptime(day, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc).astimezone(tz).strftime("%Y-%m")
            except ValueError:
                fail("provider CSV has an invalid day")
            if day_local != month:
                stats["outside_month"] += 1
                continue
            model = (row.get("model") or "").strip()
            if not model:
                stats["rows"] += 1
                continue
            try:
                requests = int(row.get("requests") or 0)
                input_tokens = int(row.get("input_tokens") or 0)
                output_tokens = int(row.get("output_tokens") or 0)
                cache_read = int(row.get("cache_read_tokens") or 0)
                cache_write = (int(row.get("cache_write_5m_tokens") or 0)
                               + int(row.get("cache_write_1h_tokens") or 0))
                cost = float(row.get("cost_usd") or 0)
            except ValueError:
                fail("provider CSV has a non-numeric value")
            group = by_model[model]
            group["requests"] += requests
            group["input_tokens"] += input_tokens
            group["output_tokens"] += output_tokens
            group["total_tokens"] += input_tokens + output_tokens
            group["cost"] += cost
            group["cache_read_tokens"] = group.get("cache_read_tokens", 0) + cache_read
            group["cache_write_tokens"] = group.get("cache_write_tokens", 0) + cache_write
            stats["rows"] += 1
            stats["requests"] += requests
            stats["input_tokens"] += input_tokens
            stats["output_tokens"] += output_tokens
            stats["total_tokens"] += input_tokens + output_tokens
            stats["cache_read_tokens"] += cache_read
            stats["cache_write_tokens"] += cache_write
            stats["cost"] += cost
    return by_model, stats


def serialise_groups(groups):
    return {str(key): value for key, value in sorted(groups.items())}


def build_report(args, prices):
    tz = ZoneInfo(args.tz)
    rows, by_vm, by_model, by_vm_model, by_day, proxy_stats = load_proxy(
        args.proxy_log, args.month, tz, prices)
    report = {
        "month": args.month,
        "timezone": args.tz,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "prices": {"version": prices["version"], "currency": prices["currency"],
                   "unit": "per_1m_tokens"},
        "proxy": {
            **proxy_stats,
            "by_vm": serialise_groups(by_vm),
            "by_model": serialise_groups(by_model),
            "by_vm_model": [
                {"vm": vm, "model": model, **group}
                for (vm, model), group in sorted(by_vm_model.items())
            ],
            "by_day": serialise_groups(by_day),
        },
        "provider": None,
        "reconciliation": None,
        "notes": [],
    }
    if args.provider_csv:
        provider_by_model, provider_stats = load_provider(args.provider_csv, args.month, tz)
        report["provider"] = {
            **provider_stats,
            "by_model": serialise_groups(provider_by_model),
        }
        report["reconciliation"] = {
            "comparable": False,
            "requests_delta": provider_stats["requests"] - proxy_stats["requests"],
            "total_tokens_delta": provider_stats["total_tokens"] - proxy_stats["total_tokens"],
            "cost_delta": provider_stats["cost"] - proxy_stats["cost"],
        }
        report["notes"].append(
            "Provider CSV is an independent aggregate for all traffic. It has no "
            "per-key split for the shared host key, so it reconciles the total, "
            "not per-VM rows; the delta is expected.")
    if proxy_stats["unknown_price"]:
        report["notes"].append(
            "Models without a price are reported with tokens and unknown cost: "
            + ", ".join(proxy_stats["unknown_price"]))
    if proxy_stats["usage_unknown"]:
        report["notes"].append(
            "Some proxy records have no usage; they are counted as requests, not as zero tokens.")
    report["notes"].append(
        "Proxy cost uses the versioned price table and input/output tokens only; "
        "provider CSV cost includes cache, peak and long-context pricing. The two "
        "cost columns are not like-for-like. Neither is cash; the Go subscription "
        "is a fixed monthly price and allowance is reported separately.")
    report["notes"].append(
        "The report contains no prompts, bodies, keys, source addresses or account identifiers.")
    return report


def fmt_cost(group):
    if group["cost_known"]:
        return f"{group['cost']:.6f}"
    if group["cost"]:
        return f"{group['cost']:.6f} + unknown"
    return "unknown"


def markdown(report):
    lines = [
        f"# Model usage — {report['month']}",
        "",
        f"Timezone: `{report['timezone']}`. Generated: `{report['generated_at']}`.",
        f"Price table: `{report['prices']['version']}` "
        f"({report['prices']['currency']}, per 1M tokens).",
        "",
        "## Totals",
        "",
        "| Requests | Input | Output | Total | Cost (table) | Uncertain | No usage |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {report['proxy']['requests']} | {report['proxy']['input_tokens']} | "
        f"{report['proxy']['output_tokens']} | {report['proxy']['total_tokens']} | "
        f"{fmt_cost(report['proxy'])} | {report['proxy']['uncertain']} | "
        f"{report['proxy']['usage_unknown']} |",
        "",
        "## Per VM",
        "",
        "| VM | Requests | Input | Output | Total | Cost (table) | Uncertain | No usage |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for vm, group in report["proxy"]["by_vm"].items():
        lines.append(
            f"| {vm} | {group['requests']} | {group['input_tokens']} | "
            f"{group['output_tokens']} | {group['total_tokens']} | {fmt_cost(group)} | "
            f"{group['uncertain']} | {group['usage_unknown']} |")
    lines += [
        "",
        "## Per VM × model",
        "",
        "| VM | Model | Requests | Input | Output | Total | Cost (table) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for item in report["proxy"]["by_vm_model"]:
        lines.append(
            f"| {item['vm']} | {item['model']} | {item['requests']} | "
            f"{item['input_tokens']} | {item['output_tokens']} | "
            f"{item['total_tokens']} | {fmt_cost(item)} |")
    lines += [
        "",
        "## Per model",
        "",
        "| Model | Requests | Input | Output | Total | Cost (table) | Unknown price |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for model, group in report["proxy"]["by_model"].items():
        lines.append(
            f"| {model} | {group['requests']} | {group['input_tokens']} | "
            f"{group['output_tokens']} | {group['total_tokens']} | {fmt_cost(group)} | "
            f"{'yes' if group['unknown_price'] else 'no'} |")
    if report["provider"] is not None:
        provider = report["provider"]
        lines += [
            "",
            "## Provider aggregate (independent)",
            "",
            "| Model | Requests | Input | Output | Total | Cache read | Cache write | Cost (CSV) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for model, group in provider["by_model"].items():
            lines.append(
                f"| {model} | {group['requests']} | {group['input_tokens']} | "
                f"{group['output_tokens']} | {group['total_tokens']} | "
                f"{group.get('cache_read_tokens', 0)} | {group.get('cache_write_tokens', 0)} | "
                f"{group['cost']:.6f} |")
        lines += [
            "",
            f"Provider total: **{provider['requests']} requests**, "
            f"**{provider['total_tokens']} tokens**, **{provider['cost']:.6f} USD** CSV cost.",
        ]
        reconciliation = report["reconciliation"]
        lines += [
            "",
            "### Reconciliation",
            "",
            "| Metric | Proxy | Provider | Delta |",
            "|---|---:|---:|---:|",
            f"| Requests | {report['proxy']['requests']} | {provider['requests']} | "
            f"{reconciliation['requests_delta']:+d} |",
            f"| Total tokens | {report['proxy']['total_tokens']} | {provider['total_tokens']} | "
            f"{reconciliation['total_tokens_delta']:+d} |",
            f"| Cost (table vs CSV) | {report['proxy']['cost']:.6f} | {provider['cost']:.6f} | "
            f"{reconciliation['cost_delta']:+.6f} |",
            "",
            "Provider scope is all traffic; deltas are expected. Compare as an "
            "independent aggregate, not as a per-VM split.",
        ]
    lines += [
        "",
        "## Data quality",
        "",
        f"- Proxy lines: {report['proxy']['lines']}; duplicates: "
        f"{report['proxy']['duplicates']}; conflicts: {report['proxy']['conflicts']}; "
        f"invalid: {report['proxy']['invalid_lines']}; outside month: "
        f"{report['proxy']['outside_month']}.",
        f"- Unknown price: {', '.join(report['proxy']['unknown_price']) or 'none'}.",
        f"- Total-token mismatches: {report['proxy']['total_mismatch']} (input+output used).",
        "",
        "## Notes",
        "",
    ]
    lines += [f"- {note}" for note in report["notes"]]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-log", type=Path,
                        default=Path("/var/log/vmnook-model-proxy/requests.jsonl"))
    parser.add_argument("--provider-csv", type=Path)
    parser.add_argument("--month", required=True, help="YYYY-MM in the report timezone")
    parser.add_argument("--tz", default="UTC", help="IANA timezone, default UTC")
    parser.add_argument("--prices", type=Path,
                        default=Path(__file__).resolve().with_name("model-prices.json"))
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args(argv)
    try:
        datetime.strptime(args.month, "%Y-%m")
    except ValueError:
        print("model-usage-report: --month must be a valid YYYY-MM", file=sys.stderr)
        return 2
    try:
        prices = load_prices(args.prices)
        report = build_report(args, prices)
        text = markdown(report)
    except (ValueError, OSError, ZoneInfoNotFoundError) as error:
        print(f"model-usage-report: {error}", file=sys.stderr)
        return 2
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                 encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(text, encoding="utf-8")
    if not args.json_out and not args.markdown_out:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
