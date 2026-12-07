# Host model proxy

The proxy keeps the upstream credential on the host. A member or test guest uses its own token over HTTPS from its configured source IP. The proxy checks both, adds the upstream credential and streams the response. TLS terminates on the host, so the proxy can read the request and response while forwarding.

## Configuration

Copy the [example config](../scripts/vmnook-model-proxy.json.example) and replace its synthetic settings. The installer expects a regular file owned by the installing user, mode `0600`. The usual path is `/etc/vmnook-model-proxy.json`.

| Field | What to set |
| --- | --- |
| `listen` | Literal IP and port, as a string or a `host`/`port` object. Guest access uses TCP/18443. A non-loopback listener requires TLS. |
| `tls` | Absolute paths `cert` and `key`. The key must be mode `0600`. Include each guest gateway IP used by clients in the certificate's subject alternative names. Keep the files outside temporary directories because the service has a private temporary directory. |
| `vms` | One entry per VM with `source_ip` and `token_sha256`. Optional VM `headers` override route headers. Install only that VM's token in its Harness profile. |
| `routes` | Guest `path`, provider `upstream` URL, `auth` (`bearer` or `x-api-key`), and optional `method` (`POST` by default, or `GET`). Set a nonempty `headers` object with the upstream credential, and list allowed incoming headers in `forward`. |
| `log` | Metadata file directly inside `/var/log/vmnook-model-proxy` for the installed unit. |
| `timeouts` | Optional `connect` and `total` timeouts in seconds. |

A nonmatching token gets HTTP 401. A valid token from the wrong address gets 403. Use a unique random token for each VM and a lowercase SHA-256 digest of the exact token bytes. Configure only approved upstream routes.

## Install, status, stop

Install VMNook on the host using the [quick setup guide](quick-setup-guide.md#1-install). Use the example configuration from the checkout as a starting point.

```bash
sudo install -m 0600 scripts/vmnook-model-proxy.json.example /etc/vmnook-model-proxy.json
sudoedit /etc/vmnook-model-proxy.json
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy.json --check
sudo vmnook host install-model-proxy --dry-run
sudo vmnook host install-model-proxy
systemctl status vmnook-model-proxy.service --no-pager
sudo journalctl -u vmnook-model-proxy.service -n 50 --no-pager
```

The installer validates the TLS files, enables the proxy and configures a host firewall guard for guest traffic on TCP/18443. For OpenCode Go, include `x-opencode-session` in the route's `forward` list if the guest supplies it. The proxy drops incoming credentials, cookies and the `Host` header before forwarding.

Use the [runbook](runbook.md#host-model-proxy) to add the per-VM egress rule, trust the CA, change the Harness profile and verify the cutover. To switch back to direct access after revocation, issue a fresh provider key and set the direct profile and egress while the VM is stopped. Stop the proxy service only after switching or stopping its clients.

```bash
sudo systemctl stop vmnook-model-proxy.service
```

## Monthly budget

The optional `budget` block sets a shared `monthly_usd` limit, `warn_at` fraction, `timezone`, absolute `state` and `event_log` paths, token ceilings (`max_input_tokens` and `max_output_tokens`), and `prices` by model with `input` and `output` in USD per million tokens. Use the operator-approved price table for the configured provider and preserve the existing ledger when reinstalling.

Before each call, the proxy reserves an upper bound based on the request size and the output cap. Unknown prices, oversized requests and insufficient balance are refused before contacting the provider. A response with usage settles the reservation. Missing usage, failed calls, or reservations left active at restart leave funds held. Put the state and event log files in the service log directory. Spent, reserved and held amounts count against the cap. A corrupt ledger prevents startup. The warning is a ledger event, and the next month starts a new period in the configured time zone.

## Model policy

The optional `models` block limits each guest to specified model IDs.

```json
{
  "models": {
    "default": "deepseek-v4.1-flash",
    "allow": { "deepseek-v4.1-flash": ["*"] }
  }
}
```

Use `["*"]` for every configured VM, a list of VM names for a subset, and `[]` to deny a model. An absent model ID is denied. `default` documents the intended model. Set the actual default in the Harness profile. A denied request returns `403 model_not_allowed` before budget reservation and provider access. Restart the proxy after editing policy and inspect it with `sudo vmnook model policy --vm demo`.

## Monthly report

Use the reporting command for proxy-derived usage by VM, model and day. Optionally pass provider export data with `--provider-csv PATH`. That export is a separate account total. It may include other routes, traffic or pricing.

```bash
sudo vmnook host model-usage-report \
  --proxy-log /var/log/vmnook-model-proxy/requests.jsonl \
  --month 2026-01 --tz UTC --json-out report.json --markdown-out report.md
```

The report deduplicates request IDs and flags missing usage, unknown prices, uncertain outcomes and invalid lines. It estimates cost from the versioned price table.

## Metadata schema

The proxy writes JSONL with UTC `ts`, `request_id`, `vm`, `route`, `model`, `upstream_status`, `duration_ms`, `usage` and `uncertain`. Policy decisions add `policy`. Failures add an `error` code. If an outcome is uncertain, the provider may have processed the call. The proxy does not retry it. The log contains no request or response bodies, headers or credentials.

```bash
sudo tail -n 5 /var/log/vmnook-model-proxy/requests.jsonl
```

Host access and administrative events are in the [audit log](audit.md).
