# Host model proxy

## Overview

The model proxy is an HTTPS service on the VMNook host between Harness inside each VM and the model provider. A VM sends model requests to the proxy with its own token; the proxy checks the request and forwards it to the configured upstream, such as OpenCode Go or DeepSeek.

It keeps the provider API key used for proxy requests on the host instead of requiring every guest to hold one, gives the host one place to enforce a model allowlist and an optional monthly budget, limits concurrent requests and records usage. On a host with DLP, the same managed route runs DLP checks on outbound Chat Completions requests; responses and SSE streams are not filtered.

Without the proxy, Harness in each VM uses a provider API key stored in the guest and connects directly to an approved provider address. With the proxy, guests use per-VM proxy tokens for model requests and all model traffic passes through one host service. Attaching an existing VM saves its prior direct profile and credentials on its disk for a later detach:

![Direct provider access without the model proxy](images/model-direct-access.svg)

![Model requests through the host model proxy](images/model-proxy-access.svg)

This document covers enabling and disabling the proxy, protecting provider credentials, connecting VMs, switching providers, monthly budgets, request limits and usage reports. Read it when you want the host to hold the active upstream credential, share one upstream key across VMs, or control model access and spending from the host.

All `vmnook` commands in this guide run on the VMNook host, not inside a VM or Harness.

For a dedicated host that must check every model request, see [Host DLP](model-dlp.md). It requires the managed proxy, limits requests to 1 MiB and prevents direct VM internet access. The ordinary setup below permits different network choices until DLP is activated.

The proxy admits four requests at a time, with two slots per guest IP. This lets two VMs each stream a response and issue another request. A slot covers body reads, upstream work and the full response stream.

Up to eight more requests can wait for a slot for up to 15 seconds. If the queue is full or the wait expires, the proxy returns HTTP 503 with `Retry-After: 1`. Once admitted, a request has a separate 15-second deadline to send its body, capped at 32 MiB. The upstream timeout governs the response stream.

## Protect provider credentials

Use HTTPS for provider URLs. HTTP is accepted only for a literal loopback IP such as `http://127.0.0.1:8000` or `http://[::1]:8000`. An HTTP URL with `localhost`, a LAN address or a remote hostname fails validation. Remove URL fragments and embedded credentials. Put provider authentication in the route's private headers. Requests with multiple copies of the configured authentication header are rejected.

Keep the configuration and TLS private key as root-owned, single-link regular files with mode `0600`. Use a regular root-owned certificate without group or other write permission. Replace symlinks with installed files. For a custom configuration, check it before restarting the service.

```bash
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy.json --check
```

## Manual proxy installation

To install the proxy service from your own configuration, set `log`, `budget.state` and `budget.event_log` to files directly inside `/var/log/vmnook-model-proxy/`. The systemd unit grants write access only there. Check the service configuration before installing:

```bash
sudo vmnook host install-model-proxy --config /etc/vmnook-model-proxy.json --dry-run
```

Running `vmnook host model-proxy --config` directly accepts other absolute paths.

## Enable automatic setup

The first activation defaults to **OpenCode Go** and prompts for its API key with hidden input.

```bash
sudo vmnook model proxy enable
```

To start with the official DeepSeek API, select it on first activation and enter a DeepSeek API key.

```bash
sudo vmnook model proxy enable --provider deepseek
```

VMNook creates the TLS certificate and enables the service at boot. Running `enable` again reuses the saved provider and key.

The managed route allows only the configured default model unless an explicit host model policy permits other models.

New `member` and `test` VMs created while the proxy is running connect automatically when you assign a network slot. This example uses slot 2. Check that the slot is free before assigning it.

```bash
vmnook create model-demo
sudo vmnook slot status
sudo vmnook slot assign 2 model-demo
```

If the guest template or Harness profile is incompatible with the proxy, slot assignment stops before reserving the slot. Fix the profile or detach the VM before assigning a slot for direct access.

## Requests with a monthly budget

Without a budget, an authenticated GET route such as `/v1/models` can coexist with a model allowlist. The allowlist applies to POST requests. A GET route returns the upstream response, which may list models the VM cannot use.

When `budget` is configured, all configured routes must accept JSON POST requests and end in `/chat/completions` or `/messages`. The config check rejects other routes. Use an upstream that implements the corresponding protocol. Chat Completions requires exactly one of `max_tokens` and `max_completion_tokens`. Messages requires `max_tokens`. Use the field supported by your upstream.

The cap must be a positive integer at most `budget.max_output_tokens`. Omit `n`, `best_of`, and `num_return_sequences` or set them to the integer `1`. The proxy returns HTTP 400 before forwarding a request that does not meet these rules. Update clients that relied on an upstream default to send a cap on each request. Streaming requests follow the same rules.

If the provider reports usage above the reservation, the proxy records the actual cost and continues settling other requests. New requests that exceed the remaining budget receive HTTP 402. The ledger advances only to a later calendar month in the configured time zone. Moving the host clock back leaves the current ledger in effect.

## Estimate monthly usage

Build a monthly token and cost report from the proxy logs:

```bash
sudo vmnook host model-usage-report --month 2026-01
```

Use four digits for the year and two for the month. The bundled table estimates `deepseek-flash` at the [DeepSeek off-peak rates](https://api-docs.deepseek.com/quick_start/pricing/) for uncached input and output. It does not account for cache discounts or peak hours. Use `--prices FILE` for custom rates and the provider's records for actual charges.

## Stop or disable the proxy

Stop the proxy and disable its start at boot.

```bash
sudo vmnook model proxy disable
```

All attached VMs lose access to the proxy while it is off. Their registrations are kept. To restore access, run:

```bash
sudo vmnook model proxy enable
```

Only hosts without a DLP requirement can use the detach command below to restore direct access.

## Change the upstream provider

To switch to the official DeepSeek API, run this command and enter a DeepSeek API key. The proxy sends the model ID `deepseek-flash`.

```bash
sudo vmnook model proxy provider deepseek
```

To switch back to OpenCode Go, choose `opencode-go` and enter its API key. The proxy sends `deepseek-v4.1-flash`.

```bash
sudo vmnook model proxy provider opencode-go
```

VMNook applies the change to attached VMs. If the proxy is running, it restarts, so let active requests finish first.

If the host has an explicit model allowlist, the new default model must already allow the VMs that could use the previous default. VMNook refuses the switch if the policy would cut off those VMs.

## Add a VM to an existing proxy

Enable the host proxy, then attach an existing `member` or `test` VM. VMNook saves the guest's prior direct profile and credentials on its disk and records its direct model egress rules. The VM gets a proxy token and a rule to reach the proxy through its gateway.

```bash
sudo vmnook model proxy attach prompt-demo
```

Detach one VM from the proxy and restore its previous direct settings. Edits to unrelated entries in the Harness profile are preserved. A VM created with the proxy and no prior direct settings needs a [separate provider setup](quick-setup-guide.md#32-configure-the-provider-in-the-vm) before it can make model requests directly.

```bash
sudo vmnook model proxy detach prompt-demo
```

For a stopped VM, the command applies the change immediately. For a running or suspended VM, the change is scheduled. A resume keeps the current route. Finish any work, shut the VM down normally, and start it from disk to apply the change. To see a scheduled change, check the VM status:

```bash
sudo vmnook status prompt-demo
```

`Model proxy attached` means the managed proxy is selected for the VM. An `attach` or `detach` status with `on next boot from disk` shows a scheduled change. An attachment stays scheduled while the proxy is disabled. To configure direct access instead, cancel the scheduled attachment before using `model set`:

```bash
sudo vmnook model proxy detach prompt-demo
```

For direct connections and scheduled changes, see [Check how a VM reaches its model](runbook.md#check-how-a-vm-reaches-its-model). Send a test prompt in Harness to verify model access.
