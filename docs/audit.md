# VMNook audit

Audit records describe host actions and access decisions. They omit secrets, request payloads and shared-file contents. Harness session history and the [model proxy usage report](vmnook-cli.md#services-and-reports) use separate logs.

[Host DLP](model-dlp.md#request-handling-and-audit) writes `model.dlp_decision` records to the private file `/var/log/vmnook-model-proxy/dlp-decisions.jsonl`. Match their request IDs to the proxy log. The `audit log` command reads the system journal separately.

## Read the audit

```bash
sudo vmnook audit log --vm demo --since 24h
sudo journalctl -t vmnook --grep=lifecycle.capacity_changed --since '24 hours ago'
```

The CLI reads the host journal's `vmnook` tag and structured audit lines from `harness-gateway@<vm>.service`. It filters by VM and recognizes supported legacy Gateway outcomes. Firecracker and guest console output are outside this trust boundary.

## 3. Event catalog

| Event | When it is recorded |
| --- | --- |
| `auth.signed_in`, `auth.signed_out`, `auth.refused` | Gateway login, logout or refusal. |
| `auth.invalid_session`, `access.denied`, `gateway.restricted_stream` | Expired or invalid session, refused request or restricted stream. |
| `lifecycle.start`, `lifecycle.stop`, `lifecycle.idle_changed` | Boot or resume, stop or suspend, snapshot retirement, or idle policy change. |
| `lifecycle.capacity_changed` | Operator changes the host's running VM limit. Records the previous and new limits. |
| `lifecycle.provision`, `lifecycle.enroll`, `lifecycle.destroy` | Provision, enroll or invalidate enrollment, or delete a VM. |
| `lifecycle.guest_password_changed` | Operator sets the Linux password for local serial login. |
| `model.proxy_changed` | Operator attaches or detaches a VM from the managed model proxy, or schedules the change. |
| `lifecycle.request_acknowledged`, `lifecycle.probe_unknown` | Operator acknowledges uncertain delivery, or consecutive activity probes report unknown. |
| `lifecycle.restore` | Restore a backup disk in place or to scratch. |
| `backup.generation_changed` | Create, copy, pin or unpin a backup generation. The stop hook uses actor `system` and mode `stop-post`. |
| `policy.state_changed`, `policy.egress_changed`, `policy.user_store_changed` | Policy version change, model egress approval, internet grant or revocation, or Gateway account change. |
| `network.slot_changed`, `ssh.key_changed`, `key.changed` | Slot assignment, release or reconciliation, owner SSH key change, or model key installation or replacement. |
| `template.capture`, `versions.recorded` | Capture a template or record the versions in use. |

A record is one JSON object with `schema`, UTC `timestamp`, `event`, `actor`, `environment`, `source`, `outcome`, `reason` and `detail`. The actor is a principal, `operator` or `system`. The environment is the VM or `host`. The source is the peer address when available. Details identify actions, modes and generation IDs. For Gateway start refusals caused by capacity, `limit` is the configured maximum and `holders` is the number of occupied runtime slots. Invalid-session events are rate-limited per source and principal. Full software updates and controller-key replacement have no dedicated event.

### Host administration events

Run `sudo vmnook audit log --vm host --since 24h` and look for `admin.*` events. Browser terminals record `admin.shell-open` and `admin.shell-close` with the operator (`web:OPERATOR`), target alias and session ID. VMNook does not record keystrokes, commands, passwords or terminal output in these events. Interactive commands have no individual receipt.

The CLI records proposals, approvals, cancellations, dispatch failures and completions. Records include the actor (`cli:SUDO_USER`), target, operation ID and final exit code when available. The journal omits scripts and captured output. The host keeps private CLI receipts in `/var/lib/vmnook/admin/jobs.sqlite` and prunes entries older than 24 hours on the next access.

## 5. Retention and storage

Enable persistent journald and size it for the 90-day retention target. Journal size limits can rotate records earlier. The CLI queries the local journal, even when forwarding is configured.

The optional rsyslog installer forwards new Gateway audit lines, lifecycle service messages and the host `vmnook` tag to a private collector over TCP/514. Configure source allowlisting and retention on the collector. With rsyslog installed, run the installer using your collector address.

```bash
sudo vmnook host install-harness-audit-rsyslog logs.example.net
```

The installer skips existing journal entries on first setup. Forwarding is plaintext and asynchronous. Its disk-assisted queue is capped at 256 MiB and drops new messages when full. Check collector delivery and queue health separately from command success.
