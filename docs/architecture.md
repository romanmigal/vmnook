# VMNook architecture

VMNook runs one Firecracker microVM per workspace on an ARM64 or x86_64 Linux host with KVM and systemd. Each VM has its own Linux user, writable disk and Harness sessions. Members open Harness in a browser. The operator manages VMs from the host with [the VMNook CLI](vmnook-cli.md), and can optionally confirm host commands proposed from an `adm` guest.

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

A Gateway serves one VM on its own LAN HTTPS origin. A host-side account is bound to one VM. Gateway sessions are checked against that binding, and the [restricted Harness profile](lan-gateway.md#restricted-profile) limits browser RPCs and observation streams. Harness listens on guest loopback. The controller reaches it through a pinned SSH host key and a forced guest command. The controller key can run only the managed helper.

Enrollment creates a separate Ed25519 key for [`vmnook sh`](vmnook-cli.md#run-a-guest-command) in the VM's root-only `.lifecycle/ssh-shell` file on the host. The guest accepts this key for the tracked user shell with no PTY or forwarding. The operator can also authorize owner keys for interactive SSH. Both kinds of shell take the same lock against stop and suspend.

Opening the Gateway page or submitting a chat command can wake a VM. The Gateway shows progress while the guest starts and returns a retry page if the start fails. The controller admits work and checks for idleness before saving state. It rechecks admission before suspending so a request arriving during the check can cancel the stop or wait for wake. A failed connection after handoff can leave the request outcome uncertain. The operator checks the session before clearing that state.

The controller reserves runtime capacity from the beginning of a start or restore until Firecracker exits. The default limit is two active VMs. Use [`vmnook capacity`](runbook.md#set-the-running-vm-limit) to set it from 1 to 64. At capacity, a new start is refused. Priority is used by the operator's forced suspend command. A suspend snapshot saves memory and device state against the existing disk and checks compatibility on resume. A backup restores the disk and configuration for a cold boot.

## Host administration (optional)

Host administration adds an `adm` guest that proposes Linux commands and an operator who reviews and confirms each script on the target host. The role is assigned on the host; a VM named `adm` has no rights by itself. See [setup](quick-setup-guide.md#5-optional-admin-access) and the [runbook](runbook.md#administer-hosts-from-the-adm-vm).

- **Independent topology.** Each host has role `controller` and its own `adm` VM. Harness in the guest uses the `/vmadm` skill to write a script proposal to a same-user Unix socket and wait for an answer. The host polls the guest through the managed guest shell. The local operator confirms in the separate `/admin` panel on the shared portal or with `vmadm` under sudo, and Bash runs as root on that host. No host-to-host connection is required.
- **Shared topology.** One controller host holds the single `adm` VM. Additional hosts have role `node` with only the host executor and `vmadm` client. Controller and node exchange self-signed public certificates manually, verify SHA-256 fingerprints over an independent channel and pin them for mutual TLS 1.3 on TCP port `18444`. The controller carries proposals and answers between Harness and a node. After approval the command runs on that node; the node allows only the controller Gateway operator and controller `sudo` user recorded when pairing. An unavailable or unpaired node is refused without fallback to another host.
- **Confirmation and result path.** The guest tool never executes host commands. A pending plan is bound to the host alias, operator identity, login session, exact script, current grant and a fingerprint of VM and slot inventory, and expires after 180 seconds. Approval runs the Bash script as root in `/` with a clean environment in a transient systemd unit, `vmnook-admin-<id>`, separate from the Gateway portal. The target host rechecks the grant, expiry and inventory before starting it. Output is captured up to 32 KiB and shown to the operator; only the exit code and an excerpt the operator chooses go back to Harness. An approved worker survives a portal or transport restart, and its receipt is checked by operation ID. Host SSH keys, the control socket and approval authority remain on the host; guest **Allow once** does not approve a host script.

## Model traffic and monitoring

A VM can use an approved direct provider route or the optional host model proxy. The proxy checks the guest token and source IP, calls the provider with a host-held credential and streams the response. It can enforce a model allowlist and monthly budget. TLS protects transport to the proxy, which can read request and response content in memory. The proxy records usage metadata for reports. See [model proxy setup](model-proxy.md#enable-automatic-setup).

Gateway and lifecycle audit records go to the host journal. A post-stop hook can queue disk backups. On a separate timer, the alert service checks for VM failures, repeated `unknown` activity probe results and stale or missing backups. It sends alerts by webhook. In the Synology example, Web Station receives the JSON payload and appends it to `alerts.jsonl` outside the web document root. See the [Synology Web Station receiver](runbook.md#synology-web-station-receiver).

Configure [backups](runbook.md#back-up-and-restore-vm-disks), [alerts](runbook.md#owner-alerts) and [audit retention](audit.md#5-retention-and-storage) on each deployment.
