# VMNook architecture

VMNook runs one Firecracker microVM per workspace on an ARM64 or x86_64 Linux host with KVM and systemd. Each VM has its own Linux user, writable disk and Harness sessions. Members open Harness in a browser. The operator manages VMs from the host with [the VMNook CLI](vmnook-cli.md), or from the optional [admin interface](#host-administration-optional). The portal opens an interactive root terminal on the selected host. The `vmadm` CLI previews a single editable command.

![VMNook host, guest, storage, model traffic, alert delivery and optional administration](images/architecture.svg)

The diagram shows the available network paths across configurations. With [host DLP](#protected-model-requests) enabled, the managed proxy is the only permitted model route. The dashed direct route and VM internet grants are disabled on that host.

## Host and storage

| Location | What lives there |
| --- | --- |
| `/srv/ssd/vms/<name>/` | Guest disk `rootfs.ext4`, Firecracker config, VM and network settings, and `.lifecycle/` with the registry and suspend snapshots. |
| `/srv/ssd/template/` | Guest images, kernels, manifests and checksums. |
| `/srv/ssd/storage/` | Private member folders and the shared `exchange` folder. |
| `/srv/ssd/backups/` | Committed generations of stopped VM disks, configuration and systemd units. |
| `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle/` | Enrollment, idle and runtime limits, controller SSH keys and policy state. |
| `/etc/harness-gateway/` | Per-VM HTTPS configuration, TLS files and the Gateway account store. |
| `/etc/vmnook-model-proxy-managed/` | Managed route, provider credential, TLS material and, on protected hosts, `dlp.json`. |
| `/etc/vmnook-dlp.required` | Host requirement marker. It stays in place if the proxy stops. |
| `/var/log/vmnook-model-proxy/` | Usage records and, when protected, separate DLP decisions linked by request ID. |
| `/etc/vmnook/admin/` | Optional host admin role and alias, grant, pinned peer certificates, host private key and the installed client checksum. Root-only. |
| `/var/lib/vmnook/admin/` | Short-lived admin operation receipts in `jobs.sqlite` for checking results without repeating commands. |

These paths are used by the shipped tooling. The host checks that the data volume is mounted before starting managed entry services. Firecracker runs as root in a systemd sandbox with CPU, task, device and filesystem limits. Its memory limit requires the host's cgroup memory controller. For host setup and the Firecracker build required on GICv2 hardware, see the [installation guide](runbook.md#installation) and [GICv2 build notes](firecracker-gicv2-build.md).

## Guest image

The installer builds an Ubuntu template for the host architecture with DeepSeek Harness, Node.js, SSH and an NFS client. The factory copies the image into a private ext4 disk and creates a guest identity with no sudo. The kernel is a separate file referenced by the Firecracker config. Updating the template affects future VMs. Existing VMs have their own disks. See the [build](runbook.md#guest-image-build) and [update procedures](runbook.md#update-guest-software-kernel-and-firecracker).

### Template capture

Capture reads a stopped source disk and assembles a fresh filesystem from an allowlist of system and application paths. The clone gets a new identity and can inherit a sanitized Harness provider/model profile. User files, session history and credentials are excluded. The image, kernel, manifest, version record and checksums are published together after validation. Capture assumes the source was managed by a trusted administrator and used by an unprivileged guest account. See the [capture procedure](runbook.md#capture-a-template-from-a-stopped-vm).

## Network and shared files

A network slot assigns the VM a TAP interface, MAC and static IPv4 subnet. A stopped or suspended VM keeps its assigned slot. The network unit blocks IPv6 and allows new outbound IPv4 connections only to approved TCP destinations. It permits replies to host-initiated connections. Slot assignment adds NFS for members and a route to the host gateway for guests attached to the managed model proxy. Test and service VMs have no member file shares. On a protected host, these are the only permitted guest egress rules. A pre-existing offline service VM with no routes stays isolated until explicitly attached. Apply the current rules explicitly to legacy VMs when migrating them.

### Shared folder

The optional shared storage serves the same host directories over SMB to LAN clients and NFSv4 to member VMs. Each SMB account and each guest IP can reach only the member's private directory and `exchange`. The guest mounts them at `/mnt/storage` and `/mnt/exchange`. `~/storage` points to the private mount. The server maps file writes to its storage account, so the SMB share and NFS export rules enforce private access. Any member can change or remove files in `exchange`. Back up shared storage separately from the VM disks. See the [permission matrix](permissions.md#3-matrix).

## Browser access and lifecycle

A Gateway serves one VM on its own LAN HTTPS origin. A host-side account has a single password and a list of VM grants. Several accounts can share a workspace and its guest identity. The administrative workspace requires one dedicated operator. Gateway sessions are checked against the current per-VM grant and password, and the [restricted Harness profile](lan-gateway.md#restricted-profile) limits browser RPCs and observation streams. Harness listens on guest loopback. The controller reaches it through a pinned SSH host key and a forced guest command. The controller key can run only the managed helper.

Single-VM portal logins use the selected Gateway's pinned TLS connection. For multiple VMs, the portal authenticates the user and creates an eight-hour session under `/run/vmnook-portal/`. Its private record contains a fingerprint for each grant. The browser holds a random portal secret. Selecting a workspace issues a cookie signed for its VM and origin. Each Gateway checks the shared record and the live account on every authorization. Revoking one grant leaves the others intact. A new grant has a fresh ID so old cookies cannot become valid again. Signing out of that portal session invalidates all the workspace cookies it issued.

Enrollment creates a separate Ed25519 key for [`vmnook sh`](vmnook-cli.md#run-a-guest-command) in the VM's root-only `.lifecycle/ssh-shell` file on the host. The guest accepts this key for the tracked user shell with no PTY or forwarding. The operator can also authorize owner keys for interactive SSH. Both kinds of shell take the same lock against stop and suspend.

Opening the Gateway page or submitting a chat command can wake a VM. The Gateway shows progress while the guest starts and returns a retry page if the start fails. The controller admits work and checks for idleness before saving state. It rechecks admission before suspending so a request arriving during the check can cancel the stop or wait for wake. A failed connection after handoff can leave the request outcome uncertain. The operator checks the session before clearing that state.

The controller reserves runtime capacity from the beginning of a start or restore until Firecracker exits. The default limit is two active VMs. Use [`vmnook capacity`](runbook.md#set-the-running-vm-limit) to set it from 1 to 64. At capacity, a new start is refused. Priority is used by the operator's forced suspend command. A suspend snapshot saves memory and device state against the existing disk. Resume checks compatibility before starting work. A policy report can reuse the Firecracker hash across manifests after reopening and checking the executable for each one. The cache ends with the report. A backup restores the disk and configuration for a cold boot.

## Host administration (optional)

Host administration combines an unprivileged `adm` guest with a trusted operator interface. The host assigns the role separately from the VM name. See [setup](quick-setup-guide.md#5-optional-admin-access) and the [runbook](runbook.md#administer-hosts-from-the-adm-vm).

![The adm VM suggests a command. The operator selects worker-1 in the controller portal and starts the demo VM on that paired node.](images/host-administration.svg)

- **Independent topology.** Each controller has an `adm` VM. The shared portal at `/admin` embeds Harness in a separate origin. The `/vmadm` skill reads host aliases from `~/.dsh/vmnook-hosts.json` and returns copyable Bash. Only the operator can open the host terminal and enter commands.
- **Shared topology.** One controller has the `adm` VM. Additional nodes trust only the operator and sudo identity chosen at pairing. The peers pin certificates exchanged manually and checked by SHA-256 over an independent channel. The controller forwards terminal traffic over mutual TLS 1.3 on TCP `18444` to the selected node. Unavailable targets fail without fallback.
- **Browser terminal.** A same-origin WebSocket on the portal connects xterm.js to an interactive PTY on the target. The portal validates the operator against the pinned Gateway session on connection and periodically thereafter. The host rechecks grants and terminates revoked sessions. Guest scripts have no terminal input channel. The browser terminal has no job database or model callback.
- **CLI.** The host resolves one target before contacting Harness. A single model response contains a hint or a command for that target. The operator's host rejects mixed responses, mismatched hosts and invalid commands. Only an explicit Enter on a terminal approves the final edited line. The one-time approval binds the operator, session, target, command, grant and VM inventory for 180 seconds. A transient systemd unit rechecks the grant and inventory before running the approved command as root. The CLI displays up to 32 KiB of output locally. The job survives loss of the client and can be checked by operation ID.

Model traffic follows the VM's host. For example, the controller proxy handles Harness requests from `adm`. Starting `demo` on a paired node does not move its model requests to the controller. Each host has its own model policy and DLP bindings. The terminal session uses a separate channel.

## Model traffic and monitoring

Without host DLP, `member` and `test` VMs can use an approved direct provider route or the [host model proxy](model-proxy.md#enable-automatic-setup). In this mode, `service` VMs can reach a model provider only through an approved direct route.

In managed mode, each VM authenticates to the proxy over TLS with its own token. The host holds the active provider key and can enforce a model allowlist and an optional monthly budget. [Attaching an existing VM](model-proxy.md#add-a-vm-to-an-existing-proxy) preserves its previous direct profile and credentials on the guest disk for a later detach. The proxy sees request and response content in memory.

### Protected model requests

[Data loss prevention (DLP)](model-dlp.md) is an opt-in requirement for the entire host. It covers member, test and service VMs, including the administrative workspace. One managed Chat Completions route uses either DeepSeek or OpenCode Go. A profile controls which contact fields can be masked. It cannot grant an independent provider or a direct route.

![The host checks the VM and request, blocks prohibited content, and audits allowed or masked requests before contacting the provider.](images/model-requests.svg)

1. **Identify the VM.** Harness sends the conversation and tool context to the host gateway over TLS on TCP `18443`. The proxy checks the source IP, bearer token, current assignment generation, profile binding and allowed model. A shared workspace has one VM identity at this boundary.
2. **Check the request.** The host scans supported JSON, including history, tool arguments and results. A prohibited match blocks the whole call. A profile may allow irreversible replacement of email addresses and Russian phone numbers in specific plain-text fields. The proxy checks the result again. Ambiguous or unsupported input fails closed.
3. **Record and forward.** The proxy records the decision in `dlp-decisions.jsonl`, rechecks the policy and assignment, and reserves any configured budget against the checked request. Only then can it send that request with host-supplied headers. A block consumes no provider budget. The decision log contains metadata without prompt text or original values. A later budget refusal or provider error is visible in `requests.jsonl` under the same request ID.

Missing or changed policy, failed decision logging or a stopped proxy prevents forwarding. Reassigning a network slot rotates the VM token and assignment generation. Restoring a managed disk on a protected host clears the assignment. The new generation needs an explicit binding. Resuming a snapshot uses the current host policy. Original guest files, Harness history, tool execution, snapshots and provider responses are outside the outbound filter.

### Capacity limits

The host limits [active VMs](runbook.md#set-the-running-vm-limit), proxy requests and DLP scans independently.

| Resource | Current behavior |
| --- | --- |
| Active VMs | Two by default. A start at capacity is refused. |
| [Proxy requests](../src/proxy/server.rs) | Four active per proxy, up to two per VM. Eight more may wait for admission for up to 15 seconds. A full queue or timeout returns HTTP 503. |
| [DLP scans](../src/proxy/dlp.rs) | Two concurrent scans. The one-second deadline covers waiting for a scan slot and processing the request. |

See also the [proposal for local inference](local-inference-proposal.md).

### Monitoring and recovery

Gateway and lifecycle audit records go to the host journal. A post-stop hook can queue disk backups. On a separate timer, the alert service checks for VM failures, repeated `unknown` activity probe results and stale or missing backups. It sends alerts by webhook. In the Synology example, Web Station receives the JSON payload and appends it to `alerts.jsonl` outside the web document root. See the [Synology Web Station receiver](runbook.md#synology-web-station-receiver).

Configure [backups](runbook.md#back-up-and-restore-vm-disks), [alerts](runbook.md#owner-alerts) and [audit retention](audit.md#5-retention-and-storage) on each deployment.
