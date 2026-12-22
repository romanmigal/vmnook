# Filter model requests on the host

## Overview

Host DLP (data loss prevention) is a host-wide mode that checks outbound Chat Completions requests before they reach the provider. It is not a per-VM setting: enabling it covers every VM on the host, including member, test, service and administrative VMs, and limits the host to one managed Chat Completions route through DeepSeek or OpenCode Go. **Activation affects every VM on that host.** It stops the old proxy, interrupts open streams and rules out direct provider access and VM internet grants. Stopping the service leaves these restrictions in force.

Use DLP on a host that must apply one content policy to all model traffic: block recognized credentials, document numbers, payment cards and dictionary matches, and optionally mask email addresses and Russian phone numbers in supported plain-text fields. Checks run before the request can use the provider key or reserve any configured budget, so a blocked request consumes no budget. This is a pattern filter for a limited text protocol and cannot guarantee that all personal data is removed.

DLP is intentionally all-or-nothing per host. Even a VM with no shared folders or file uploads can receive pasted text in a prompt, so a VM without DLP on the same host would create an unchecked path for model requests and internet traffic and break the host-wide audit guarantee. Put workloads that must send arbitrary prompts without filtering on a separate host without DLP. To limit exposure on a protected host, use a test or service VM without shared folders and without terminal or Files grants, and keep DLP enabled.

Without DLP, direct provider access and proxy-attached VMs can coexist on one host:

![Direct and proxied VMs without host DLP](images/model-dlp-off.svg)

With DLP enabled, every VM on the host sends model requests through the managed model proxy, which applies the policy before forwarding:

![All VMs through the managed model proxy with DLP](images/model-dlp-on.svg)

This document covers what reaches the provider under each profile, pilot setup, activation and verification, update, revocation and recovery, and request handling and audit. Use a dedicated test host for the first rollout. For proxy setup without DLP, see [Host model proxy](model-proxy.md).

## Request and response path

DLP filters only outbound Chat Completions requests. Without DLP, a direct VM sends requests to the provider and receives the response and SSE stream directly, without the host proxy. A proxy-attached VM sends both directions through the host model proxy, which does not scan the content.

With DLP enabled, every VM must use the managed proxy. The request passes through the proxy, where it is checked and forwarded, masked or blocked. The response and SSE stream return through the same proxy connection unchanged and are not scanned. Tool calls in a response reach the VM unchanged. The guest executes the tool locally; when it sends the tool result in a later request, that new request is checked before reaching the provider.

Each guest uses a per-VM proxy token for model requests. Attaching a VM that previously connected directly saves its prior direct profile and credentials on the guest disk for a later detach; the proxy token is the credential used for model requests while the VM is attached.

## What reaches the provider

For each supported request, DLP either blocks the whole request or forwards it unchanged or with replacements. A blocked request returns HTTP 422 with `dlp_blocked` and does not consume budget. Blocking rules take precedence over masking: if any blocking rule matches, no part of the request is masked or forwarded.

| Rule           | What it detects                                                                                                                         | Result                                                             |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `credential`   | Private keys, known API key/token formats, Bearer tokens, URLs with embedded credentials, and secret assignments such as `password=...` | Always blocked                                                     |
| `passport_ru`  | Russian passport series and number patterns                                                                                             | Always blocked                                                     |
| `inn_ru`       | Labeled 10- or 12-digit INN numbers and unlabeled numbers with a valid INN checksum                                                     | Always blocked                                                     |
| `snils_ru`     | Labeled SNILS or its formatted number, and unlabeled numbers with a valid SNILS checksum                                                | Always blocked                                                     |
| `payment_card` | 13–19 digit payment card numbers with optional spaces or hyphens                                                                        | Always blocked                                                     |
| `dictionary`   | Substrings from the policy's `deny_terms` list, case-insensitive                                                                        | Always blocked                                                     |
| `email`        | Email addresses                                                                                                                         | Masked as `[EMAIL]` when enabled by the profile; otherwise blocked |
| `phone_ru`     | Russian phone numbers (`+7`, `7` or `8`, optional separators)                                                                           | Masked as `[PHONE]` when enabled by the profile; otherwise blocked |

Only `email` and `phone_ru` can be masked. A profile enables masking with two lists:

- `mask` enables one or both maskable rules.
- `mask_in` enables one or more plain-text sources: `user_text` (content of `user` messages), `assistant_text` (content of `assistant` messages, including earlier model replies in history) and `tool_text` (content of `tool` messages with tool results returned to the model).

A match is masked only when both its rule is listed in `mask` and its source is listed in `mask_in`. In every other location, including `system` or `developer` messages, tool arguments, tool schemas, structured JSON text and metadata, email and phone matches are blocked rather than masked. Multi-part text content (a `content` array with more than one text part) is checked as one combined string first; email or phone matches in that combined text are blocked rather than masked, even when the rule and source are enabled.

Text with invisible formatting controls or ambiguous characters is also blocked (`ambiguous_text`), as are requests with more than 256 maskable matches (`too_many_matches`) or overlapping matches (`overlap`). Requests with ambiguous JSON, unsupported fields, compressed bodies, images, files or other unsupported content parts are rejected rather than forwarded.

The original text stays in the VM. Local files, session history, tool execution, the model's response and the SSE stream are unchanged. No map of original values is kept. Replacements cannot be reversed. A permitted tool may have run before the next request is blocked. Check local retention and permissions separately.

This is a pattern filter for a limited text protocol. It cannot establish that all personal information has been removed. Names, indirect identifiers, paraphrases, encodings, fragmented data and instruction attacks can escape detection. It does not evaluate whether a tool action is authorized. Keep access narrowly scoped. Unsupported formats can cause refusals, as can ordinary text resembling an identifier.

## Policy file format

The policy is a JSON object stored on the host with mode `0600` and a size limit of 256 KiB. Unknown fields, duplicate keys and ambiguous JSON are rejected. See the [sample policy](../scripts/vmnook-dlp.json.example) for a complete example.

| Field | Required | Meaning |
| --- | --- | --- |
| `schema` | yes | Must be `1`. |
| `revision` | yes | Positive integer. Increase it whenever the policy bytes change. |
| `provider` | yes | `deepseek` or `opencode-go`. Must match the managed proxy route. |
| `unassigned` | yes | Must be `deny`: a VM without a binding cannot use the model. |
| `profiles` | yes | Non-empty object mapping profile names to profile settings. Profile names use the VM name format: 1–20 lowercase ASCII letters, digits or hyphens, starting with a letter. |
| `bindings` | yes | Object mapping VM names to `{profile, assignment_generation}` entries. |
| `deny_terms` | no | Custom blocklist of literal, case-insensitive substrings. A match blocks the whole request in every profile; terms are not masked and are not regular expressions. At most 256 non-empty entries of at most 128 bytes each. |

Each profile object has two required string arrays:

- `mask` lists contact patterns that may be replaced: `email` and `phone_ru`.
- `mask_in` lists plain-text message sources where masking is allowed:
  - `user_text` — content of `user` messages;
  - `assistant_text` — content of `assistant` messages, including earlier model replies in history;
  - `tool_text` — content of `tool` messages with tool results returned to the model.

Masking requires both the pattern in `mask` and the source in `mask_in`; otherwise the match is blocked. Contacts in other places, such as `system` or `developer` messages, tool arguments, tool schemas, structured JSON text or metadata, are always blocked rather than masked.

### Bindings

Each entry in `bindings` binds one VM name to a profile and that VM's current slot assignment. A VM without a binding is covered by `unassigned: deny` and cannot use the model. On a DLP host the direct provider route is unavailable, so a binding is the only way to grant a VM model access.

A binding object has two fields:

- `profile` — a key from `profiles`. It selects which masking rules and plain-text sources apply to this VM.
- `assignment_generation` — the 32 lowercase hexadecimal characters reported by `vmnook status NAME --json`. It ties the binding to the VM's current network slot assignment and proxy token.

Assigning or changing a network slot rotates the token and `assignment_generation`. The policy check rejects a stale binding for an existing VM, and the proxy rejects requests whose generation does not match. The VM stays without model access until an operator binds the new generation and confirms the intended profile. Changing a binding changes the policy bytes, so increase `revision` and apply the candidate again.

Binding keys use the VM name format; `root` is not allowed. In this example, `demo` uses the masking profile `support`, while `build` uses the profile `ops` without masking:

```json
{
  "profiles": {
    "ops": { "mask": [], "mask_in": [] },
    "support": {
      "mask": ["email", "phone_ru"],
      "mask_in": ["user_text", "assistant_text", "tool_text"]
    }
  },
  "bindings": {
    "demo": {
      "profile": "support",
      "assignment_generation": "0123456789abcdef0123456789abcdef"
    },
    "build": {
      "profile": "ops",
      "assignment_generation": "fedcba9876543210fedcba9876543210"
    }
  }
}
```

## Prepare a pilot

1. Set up the [managed proxy](model-proxy.md#enable-automatic-setup) using one provider. Use the standard TLS listener, the managed VM directory and a single `go` route. Static registrations and extra routes are incompatible. Set `provider` in the policy to `deepseek` for direct API billing or `opencode-go` for OpenCode Go.
2. Finish any pending network, proxy and slot changes. Revoke internet grants and remove unnecessary external egress. Stop the VMs normally and retire active snapshots. Attach existing member and test VMs with `sudo vmnook model proxy attach NAME`. Revoke obsolete direct credentials at the provider. Start with clean VM disks where practical.
3. For each VM that should have model access, use `sudo vmnook status NAME --json` to read `assignment_generation`. An assigned VM has a host-generated 32-character lowercase hexadecimal value. A detached VM cannot be bound. Never copy a key or token into the policy.
4. Save a private working copy of the [sample policy](../scripts/vmnook-dlp.json.example). The sample has no bindings and denies all model requests. Customize the dictionary and bind only the intended VMs. The dictionary contains literal, case-insensitive substrings. Anyone who can read the policy can also read that dictionary.

The following example assumes a managed test VM named `demo` with an assigned slot. Run it from a checkout on the host. Review the working copy before activation.

```bash
generation=$(sudo vmnook status demo --json | jq -er '.assignment_generation | strings | select(test("^[0-9a-f]{32}$"))') &&
jq --arg generation "$generation" \
  '.bindings.demo = {profile:"support", assignment_generation:$generation}' \
  scripts/vmnook-dlp.json.example |
  sudo install -o root -g root -m 0600 /dev/stdin /etc/vmnook-dlp-candidate.json

sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json --check
```

The check validates the candidate, the proxy configuration and the VM inventory. It neither restarts the proxy nor applies the rules. A stale binding for an existing VM fails the check. Remove obsolete entries or supply the current generation. Check the effective assignment after installation.

## Activate and verify

```bash
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy-managed/config.json --require-dlp --check
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
sudo systemctl is-active vmnook-model-proxy.service
```

The service requires `--require-dlp`. The policy is installed in `/etc/vmnook-model-proxy-managed/dlp.json` and the separate requirement marker is `/etc/vmnook-dlp.required`. A missing or unreadable policy prevents a protected proxy from serving. A changed policy file stops new forwarding in the current process. The VM status shows the installed revision and profile match, separate from service health, model authorization and budget.

Check a synthetic clean request first. Then try the sample dictionary entry `fixture-reserved` in a new conversation and expect HTTP 422. The positive control uses the selected provider unless running the [isolated test](testing.md#model-request-filter). Avoid real personal information and secrets even in tests.

## Update, revoke and recover

- Change a separate candidate file and increase its positive integer `revision`. Run the check and activation commands again. Applying a policy stops the proxy and starts it again, interrupting all active model streams on the host, even when the policy bytes are identical. To roll back rules, copy reviewed earlier rules into a candidate with a higher revision. An interrupted installation may leave the service stopped. Retry with a valid policy. See [Update the DLP policy](runbook.md#update-the-dlp-policy).
- Remove a binding and reinstall to revoke its access. Slot changes rotate the assignment and token. Renew the binding explicitly after reassignment. A live managed restore discards direct routes and grants, clears the slot and token and requires a fresh assignment. Legacy direct-network backups cannot be restored live under this policy. See [Revoke DLP access](runbook.md#revoke-dlp-access).
- New service VMs use the managed route on a protected host and have no member file shares. A pre-existing service VM with empty egress and no internet grant remains isolated until explicitly attached. Use a profile without masking for unattended monitoring. Handle a refusal as a failed operation with no automated follow-up action.
- To stop model traffic, use `sudo vmnook model proxy disable`. Use `sudo vmnook model proxy enable` to start the same protected proxy. Direct access, detaching, changing provider via `model proxy provider`, and granting internet stay disabled. There is no automatic transition to a less restrictive mode. See [Revoke DLP access](runbook.md#revoke-dlp-access).
- After an upgrade, check the installed service command, revision and VM status before opening access. Use a DLP-capable version for recovery. Keep the candidate and the host requirement in protected host configuration backups. See [Recover a protected host](runbook.md#recover-a-protected-host).

## Request handling and audit

The proxy authenticates the VM by its source IP and token, checks the current slot assignment and provider model, decodes JSON with duplicate-key checks and scans the entire supported request, including prior messages, tool descriptions, arguments and results. Blocking takes precedence. Only email and Russian telephone patterns can be masked, only in explicitly enabled plain text fields. Ambiguous multipart matches are rejected. The proxy checks the result again, records a decision, rechecks the assignment and uses the resulting bytes for budget accounting and sending. Guest headers are omitted. The host supplies the provider credential and JSON content type.

For [OpenCode Go routing](https://opencode.ai/docs/console/go/#where-can-i-use-it), the host sets `x-opencode-session` to an opaque ID derived from the VM name, the current slot assignment and the incoming session ID. It stays stable across proxy restarts and changes when the assignment changes. A missing, empty or repeated header selects the same fallback ID for that assignment. The proxy never forwards the original value or logs either ID. It identifies itself as `VMNook/<version>` unless the host configured a user agent. DeepSeek needs no session header.

The limits are 1 MiB before and after transformation, 32 JSON levels per parsed document, 256 substitutions and one second for local scan admission and processing. The policy is limited to 256 KiB and 256 dictionary entries of up to 128 UTF-8 bytes each. The ordinary proxy admission limits still apply.

| Result | Operator or caller action |
| --- | --- |
| 200 and `X-VMNook-DLP: allow` or `mask` | On a mask, `X-VMNook-Masked` lists categories and counts. Clients can hide these headers. |
| 400, 413 or 415 | Use supported, unambiguous JSON with plain text and reduce request size. |
| 403 | Check the current VM binding and model authorization. Harness may label this as a key error. |
| 422 and `dlp_blocked` | Remove sensitive data from the reported field. If the match is in `reasoning_content` of an `assistant` message, start a new chat and resend your question. |
| 402 | Check the independent model budget. |
| 503 and `dlp_unavailable` | Check policy, storage, log permissions and service health. No unfiltered fallback is available. |

For a match inside `messages`, the 422 response and the decision log include `message_number`, starting at 1 and counting all roles, including system and tool messages. This number can differ from the visible chat turn. The `source` field identifies `name`, `tool_call_id` and `reasoning_content` separately. Harness displays the source, message number and request ID in the error text. A match outside `messages`, such as a tool schema, has no message number. The scan stops at the first refusal, so later messages may still contain sensitive data.

Use the returned `X-Request-Id` to correlate the private `dlp-decisions.jsonl` file with `requests.jsonl` in `/var/log/vmnook-model-proxy/`. The decision file records VM, provider, revision, request ID, timing, outcome and safe categories. It contains no prompts, matched strings, keys or reversible replacements. A successful DLP decision can still be followed by a budget refusal or provider error. A local block consumes no budget. The monthly report separates local DLP blocks from request counts.

Keep the log private and monitor disk usage. If the decision file is removed, replaced or made unsafe, forwarding stops. Restart the protected proxy after deliberate log rotation. Use an approved retention policy for both metadata logs.
