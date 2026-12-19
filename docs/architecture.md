# VMNook architecture

VMNook runs one Firecracker microVM per workspace on an ARM64 or x86_64 Linux host with KVM and systemd. Each VM has its own Linux user, writable disk and Harness sessions. Members open Harness in a browser. The operator manages VMs from the host with [the VMNook CLI](vmnook-cli.md), or from the optional [admin interface](#host-administration-optional). The portal opens an interactive root terminal on the selected host. The `vmadm` CLI previews a single editable command.

![VMNook architecture, optional host administration and alert delivery to Synology Web Station](images/architecture.svg)

## Host and storage

| Location | What lives there |
| --- | --- |
| `/srv/ssd/vms/<name>/` | Guest disk `rootfs.ext4`, Firecracker config, VM and network settings, and `.lifecycle/` with the registry and suspend snapshots. |
| `/srv/ssd/template/` | Guest images, kernels, manifests and checksums. |
| `/srv/ssd/storage/` | Private member folders and the shared `exchange` folder. |
| `/srv/ssd/backups/` | Committed generations of stopped VM disks, configuration and systemd units. |
| `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle/` | Enrollment, idle and runtime limits, controller SSH keys and policy state. |
| `/etc/harness-gateway/` | Per-VM HTTPS configuration, TLS files and the Gateway account store. |
| `/etc/vmnook/admin/` | Optional host admin role and alias, grant, pinned peer certificates, host private key and the installed client checksum. Root-only. |
| `/var/lib/vmnook/admin/` | Short-lived admin operation receipts in `jobs.sqlite` for checking results without repeating commands. |

These paths are used by the shipped tooling. The host checks that the data volume is mounted before starting managed entry services. Firecracker runs as root in a systemd sandbox with CPU, task, device and filesystem limits. Its memory limit requires the host's cgroup memory controller. For host setup and the Firecracker build required on GICv2 hardware, see the [installation guide](runbook.md#installation) and [GICv2 build notes](firecracker-gicv2-build.md).

## Guest image

The installer builds an Ubuntu template for the host architecture with DeepSeek Harness, Node.js, SSH and an NFS client. The factory copies the image into a private ext4 disk and creates a guest identity with no sudo. The kernel is a separate file referenced by the Firecracker config. Updating the template affects future VMs. Existing VMs have their own disks. See the [build](runbook.md#guest-image-build) and [update procedures](runbook.md#update-guest-software-kernel-and-firecracker).

### Template capture

Capture reads a stopped source disk and assembles a fresh filesystem from an allowlist of system and application paths. The clone gets a new identity and can inherit a sanitized Harness provider/model profile. User files, session history and credentials are excluded. The image, kernel, manifest, version record and checksums are published together after validation. Capture assumes the source was managed by a trusted administrator and used by an unprivileged guest account. See the [capture procedure](runbook.md#capture-a-template-from-a-stopped-vm).

## Network and shared files

A network slot assigns the VM a TAP interface, MAC and static IPv4 subnet. A stopped or suspended VM keeps its assigned slot. The network unit blocks IPv6 and allows new outbound IPv4 connections only to approved TCP destinations. It permits replies to host-initiated connections. New member VMs get an NFS rule. New test and service VMs start with an empty egress list. Apply the current rules explicitly to legacy VMs when migrating them.

### Shared folder

The optional shared storage serves the same host directories over SMB to LAN clients and NFSv4 to member VMs. Each SMB account and each guest IP can reach only the member's private directory and `exchange`. The guest mounts them at `/mnt/storage` and `/mnt/exchange`. `~/storage` points to the private mount. The server maps file writes to its storage account, so the SMB share and NFS export rules enforce private access. Any member can change or remove files in `exchange`. Back up shared storage separately from the VM disks. See the [permission matrix](permissions.md#3-matrix).

## Browser access and lifecycle

A Gateway serves one VM on its own LAN HTTPS origin. Each host-side account is bound to one VM. Several accounts can share a workspace and its guest identity. The administrative workspace requires one dedicated operator. Gateway sessions are checked against that binding, and the [restricted Harness profile](lan-gateway.md#restricted-profile) limits browser RPCs and observation streams. Harness listens on guest loopback. The controller reaches it through a pinned SSH host key and a forced guest command. The controller key can run only the managed helper.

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

## Model traffic and monitoring

A VM can use an approved direct provider route or the optional host model proxy. The proxy checks the guest token and source IP, calls the provider with a host-held credential and streams the response. It can enforce a model allowlist and monthly budget. TLS protects transport to the proxy, which can read request and response content in memory. The proxy records usage metadata for reports. See [model proxy setup](model-proxy.md#enable-automatic-setup).

Gateway and lifecycle audit records go to the host journal. A post-stop hook can queue disk backups. On a separate timer, the alert service checks for VM failures, repeated `unknown` activity probe results and stale or missing backups. It sends alerts by webhook. In the Synology example, Web Station receives the JSON payload and appends it to `alerts.jsonl` outside the web document root. See the [Synology Web Station receiver](runbook.md#synology-web-station-receiver).

Configure [backups](runbook.md#back-up-and-restore-vm-disks), [alerts](runbook.md#owner-alerts) and [audit retention](audit.md#5-retention-and-storage) on each deployment.
