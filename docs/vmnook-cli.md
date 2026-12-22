# VMNook CLI reference

Run `vmnook` on the VMNook host, locally or over SSH. Help works as a regular user. Installed copies of `create` and `uninstall` invoke sudo when needed. Run other host commands with sudo. See the [installation steps](quick-setup-guide.md#1-install).

The examples use a workspace named `demo`. Choose an unused name, a free network slot and an unused HTTPS port for your host. Replace example file paths and generation IDs with your own.

For a new browser workspace, [create the VM](#create-and-enroll), [assign a slot](#network-slots), configure a [model route](#model-setup) and [set up the Gateway](#gateway-setup).

**Contents**

- [Command index](#command-index)
- [Inspect VMs](#inspect-vms)
- [Create and enroll](#create-and-enroll)
- [Network slots](#network-slots)
- [Internet access](#internet-access)
- [Start, stop and suspend](#start-stop-and-suspend)
- [Policy and recovery](#policy-and-recovery)
- [Gateway setup](#gateway-setup)
- [Access](#access)
  - [Run a guest command](#run-a-guest-command)
  - [Ask the configured model](#ask-the-configured-model)
  - [Owner SSH access](#owner-ssh-access)
  - [Local console](#local-console)
- [Administer hosts](#administer-hosts)
  - [Terminal client vmadm](#terminal-client-vmadm)
- [Model setup](#model-setup)
- [Backups](#backups)
- [Templates and removal](#templates-and-removal)
  - [Uninstall](#uninstall)
- [Host utilities](#host-utilities)
  - [Services and reports](#services-and-reports)
  - [Backups](#backups-1)
  - [Provisioning and templates](#provisioning-and-templates)
  - [Storage and network](#storage-and-network)
  - [Installation and checks](#installation-and-checks)
- [Guest entry points](#guest-entry-points)
- [Exit codes](#exit-codes)

## Command index

- [`access check`](#access)
- [`access grant`](#access)
- [`access list`](#access)
- [`access reset-password`](#access)
- [`access revoke`](#access)
- [`admin disable`](#administer-hosts)
- [`admin pair`](#administer-hosts)
- [`admin plan-create`](#administer-hosts)
- [`admin result`](#administer-hosts)
- [`admin setup`](#administer-hosts)
- [`admin status`](#administer-hosts)
- [`admin unpair`](#administer-hosts)
- [`acknowledge`](#start-stop-and-suspend)
- [`ask`](#ask-the-configured-model)
- [`audit log`](#inspect-vms)
- [`backup copy`](#backups)
- [`backup create`](#backups)
- [`backup list`](#backups)
- [`backup pin`](#backups)
- [`backup restore`](#backups)
- [`backup status`](#backups)
- [`backup unpin`](#backups)
- [`cold-boot`](#start-stop-and-suspend)
- [`capacity`](#start-stop-and-suspend)
- [`console`](#local-console)
- [`create`](#create-and-enroll)
- [`destroy`](#templates-and-removal)
- [`enroll`](#create-and-enroll)
- [`force-suspend`](#start-stop-and-suspend)
- [`gateway setup`](#gateway-setup)
- [`guest check-harness-activity`](#guest-entry-points)
- [`guest dsh-run`](#guest-entry-points)
- [`guest fcnet-setup`](#guest-entry-points)
- [`guest guest-default-route`](#guest-entry-points)
- [`guest harness-lifecycle-access`](#guest-entry-points)
- [`guest record-harness-pid`](#guest-entry-points)
- [`guest start-harness-web`](#guest-entry-points)
- [`guest-password set`](#local-console)
- [`health`](#inspect-vms)
- [`health --nfs`](#inspect-vms)
- [`help`](#inspect-vms)
- [`host backup-to-synology`](#backups-1)
- [`host build-guest-template`](#provisioning-and-templates)
- [`host check-gateway-enrollment`](#installation-and-checks)
- [`host check-guest-template`](#provisioning-and-templates)
- [`host check-vm-permissions`](#installation-and-checks)
- [`host create-personal-vm`](#provisioning-and-templates)
- [`host export-storage-nfs`](#storage-and-network)
- [`host harness-gateway`](#services-and-reports)
- [`host harness-portal`](#services-and-reports)
- [`host install-backup-to-synology`](#backups-1)
- [`host install-harness-audit-rsyslog`](#installation-and-checks)
- [`host install-harness-web`](#provisioning-and-templates)
- [`host install-managed-harness`](#provisioning-and-templates)
- [`host install-model-proxy`](#installation-and-checks)
- [`host install-vm-disk-backup`](#backups-1)
- [`host install-vmnook-alerts`](#installation-and-checks)
- [`host install-vmnook-entry`](#installation-and-checks)
- [`host install-vmnook-isolation`](#storage-and-network)
- [`host internet-worker`](#services-and-reports)
- [`host model-proxy`](#services-and-reports)
- [`host model-proxy-firewall`](#installation-and-checks)
- [`host model-usage-report`](#services-and-reports)
- [`host prune-harness-sessions`](#provisioning-and-templates)
- [`host refresh-installed-storage`](#storage-and-network)
- [`host setup-ssd`](#storage-and-network)
- [`host smb-share`](#storage-and-network)
- [`host vm-disk-backup`](#backups-1)
- [`host vm-lifecycle`](#services-and-reports)
- [`host vmnook-alert-sink`](#services-and-reports)
- [`host vmnook-alerts`](#services-and-reports)
- [`host vmnook-console`](#services-and-reports)
- [`host vmnook-template`](#provisioning-and-templates)
- [`idle get`](#start-stop-and-suspend)
- [`idle set`](#start-stop-and-suspend)
- [`internet grant`](#internet-access)
- [`internet revoke`](#internet-access)
- [`internet status`](#internet-access)
- [`label clear`](#create-and-enroll)
- [`label set`](#create-and-enroll)
- [`list`](#inspect-vms)
- [`model policy`](#model-setup)
- [`model proxy`](#model-setup)
- [`model set`](#model-setup)
- [`policy bump`](#policy-and-recovery)
- [`policy check`](#policy-and-recovery)
- [`policy init`](#policy-and-recovery)
- [`policy recover`](#policy-and-recovery)
- [`policy prune-snapshots`](#policy-and-recovery)
- [`policy status`](#policy-and-recovery)
- [`run`](#run-a-guest-command)
- [`sh`](#run-a-guest-command)
- [`slot assign`](#network-slots)
- [`slot reconcile`](#network-slots)
- [`slot release`](#network-slots)
- [`slot status`](#network-slots)
- [`ssh authorize`](#owner-ssh-access)
- [`ssh revoke`](#owner-ssh-access)
- [`start`](#start-stop-and-suspend)
- [`status`](#inspect-vms)
- [`stop`](#start-stop-and-suspend)
- [`suspend`](#start-stop-and-suspend)
- [`template capture`](#templates-and-removal)
- [`uninstall`](#uninstall)
- [`versions`](#inspect-vms)
- [`vmadm`](#terminal-client-vmadm)

## Inspect VMs

| Command | What it does |
| --- | --- |
| `help` | Lists command groups. Use `COMMAND [SUBCOMMAND] --help` for arguments and options. |
| `list [--json]` | Lists technical names, display labels, class, enrollment, power and slot. The JSON `label` is null when unset. |
| `status NAME [--json]` | Shows one VM's disk, lifecycle, request and snapshot state, network, Gateway URL, model, last probe, idle policy and remaining idle time. |
| `health [--json]` | Reads the last recorded guest probes and their age without waking VMs. |
| `health --nfs [--json]` | Checks the host data mount, NFS service, port and export policy. Unexpected clients, parent exports, or incorrect storage identity or options fail the check. |
| `versions NAME [--json] [--preflight [--verify-backup]] [--record]` | Reads versions on an offline VM. `--preflight` checks lifecycle state and the latest committed local backup with a valid manifest. `--verify-backup` also reads and hashes the backup chunks. `--record` saves the observed versions to the VM's lifecycle directory. |
| `audit log --vm NAME --since DURATION` | Shows the VM's Gateway and operator events from the local host journal. |

```sh
vmnook help
vmnook backup restore --help
sudo vmnook list
sudo vmnook status demo --json
sudo vmnook health
sudo vmnook health --nfs
sudo vmnook versions demo --preflight --verify-backup --record
sudo vmnook audit log --vm demo --since 24h
```

Kernel versions come from the verified bundle of the kernel in the VM's Firecracker configuration. Custom kernels without matching bundle checksums are reported as `unknown`. Firecracker is probed from the same binary path the native lifecycle launcher uses. A custom or legacy launch unit can report `unknown`.

Preflight reports `detected` after checking the manifest, metadata hashes and expected chunk sizes. It reports `verified` after checking chunk hashes with `--verify-backup`. Readiness requires a verified generation, a stopped VM and no active snapshot. A blocked or unverified preflight returns exit code 1, including with `--json`. A verified generation can still require a scratch restore to check boot compatibility.

## Create and enroll

| Command | What it does |
| --- | --- |
| `create [NAME] [--template PATH] [--class CLASS] [--guest-password] [--label TEXT]` | Creates and enrolls a powered-off VM without a slot. Prompts for a missing name and uses the installed template by default. Class defaults to `member`. Choose `test` or `service` for a workspace without shared storage. |
| `label set NAME TEXT` | Set the display name for the portal, Harness badge, browser tab and VM list. |
| `label clear NAME` | Use the technical name again. |
| `enroll NAME [--invalidate]` | Enrolls a stopped VM without an active snapshot. Use `--invalidate` before offline changes to managed SSH or the guest helper, then enroll again. |

Use a gzip-compressed template disk with its companion `vmlinux` and `template.json`. VM names start with a lowercase letter and have at most 20 lowercase letters, digits or hyphens. The names `root` and `ubuntu` are reserved for creation. If creation leaves a disk after enrollment fails, correct the reported problem and retry with `enroll`.

```sh
vmnook create demo
```

A label can contain 1–64 Unicode characters, including spaces. Blank labels, control characters, bidirectional overrides and invisible formatting controls are rejected. Keep using the technical name in commands. Changing a label works on a running or suspended VM. Reload an open page to see the change.

```sh
sudo vmnook create hiring --label "Recruiting"
sudo vmnook label set hiring "Hiring team"
sudo vmnook label clear hiring
```

For offline maintenance on an existing, stopped VM:

```sh
sudo vmnook enroll demo --invalidate
# Make the offline changes, then renew enrollment.
sudo vmnook enroll demo
```

## Network slots

| Command | What it does |
| --- | --- |
| `slot status [SLOT] [--all] [--json]` | Lists assigned and blocked slots and summarizes free ranges. Use `--all` to show all 64 slots, numbered 0–63, or give one slot number. |
| `slot assign SLOT NAME` | Assigns a free slot to a stopped, enrolled VM. |
| `slot release NAME` | Frees the slot of a stopped VM without an active snapshot. The disk stays in place. |
| `slot reconcile SLOT` | Retries the saved `assign` or `release` operation for a blocked slot. Fix the cause reported by `slot status SLOT` first. If there is no pending operation, the command returns an error and leaves the slot unchanged. |

```sh
sudo vmnook slot status
sudo vmnook slot assign 0 demo
# When demo is stopped and no longer needs the slot:
sudo vmnook slot release demo
```

If `slot release demo` fails and leaves slot 0 `blocked`, run `sudo vmnook slot status 0` to see the cause. After fixing it, run `sudo vmnook slot reconcile 0` to retry the release. On success, slot 0 becomes `free`.

## Internet access

A host administrator can grant public IPv4 access to a managed member, test or service VM. Every grant replaces the previous grant for that VM. The baseline applies before the first grant and after revocation.

```bash
sudo vmnook internet grant demo --all
sudo vmnook internet grant demo --only pypi.org --only files.pythonhosted.org
sudo vmnook internet grant demo --except example.org --except www.example.org
sudo vmnook internet status demo --json
sudo vmnook internet revoke demo
```

| Mode | Effect |
| --- | --- |
| `--all` | Allow public IPv4 through the VM uplink, including DNS, HTTPS, SSH and UDP. |
| `--only` | Allow HTTP on port 80 and HTTPS on port 443 to the exact names listed. The host proxy serves HTTP/1.1, checks the authority on each request and requires it to match TLS SNI for HTTPS. Sites need a public IPv4 address. The guest's system CA store trusts a CA specific to the VM. Clients need HTTP/1.1 and support for this CA. Direct IP requests are blocked. |
| `--except` | Allow public IPv4 except for all IPv4 answers for the listed names, on every port and protocol. A shared IP is blocked for all its services. The host refreshes the complete set through its DNS resolver before the TTL expires. If the set expires, extra access closes until DNS recovers. CDNs may return other addresses to other networks. [RFC 7871](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.2.1) |

Repeat `--only` or `--except` once per DNS name. Case and a final dot are ignored. List each subdomain separately, including additional names a site needs. Requests sent by an allowed web service are governed by that service. Host services, LAN destinations, other VMs and IPv6 remain isolated. Existing NFS and host model-proxy rules continue to apply. Revocation restores approved direct `model-provider` and `other` rules.

For an unprepared VM, stop it, set the grant and cold-boot once. VMNook installs guest DNS configuration and the HTTPS CA from the host while the disk is offline. With a prepared VM, live changes take effect before the command succeeds. A stopped VM uses its grant on the next boot. Changing a suspended VM's grant invalidates the old snapshot, so start it with `cold-boot`. Repeating an unchanged grant keeps its policy epoch.

`internet revoke` prints `Internet access disabled.` when it restores the baseline and `Internet access already disabled.` if the baseline was already in effect. This also applies to a stopped VM. Use `internet status` for runtime details.

After revocation, the guest keeps its resolver configuration and CA so a later grant can take effect live. The VM's DNS relay and web proxy are closed under baseline policy.

`status` shows the mode, names, current application state and the reason when access is inactive or blocked. On an incomplete write or application, retry the same command after resolving the reported failure. VM hosts with an existing installation need the `nftables` package to use this feature.

## Start, stop and suspend

| Command | What it does |
| --- | --- |
| `capacity [COUNT]` | Shows or sets the host's maximum number of running VMs. The default is 2. Choose a value from 1 to 64. |
| `start NAME` | Boots or resumes an enrolled VM with a network slot. |
| `stop NAME [--abandon-snapshot]` | Flushes the guest disk and mounted shares before powering off an idle VM. For a suspended VM, `--abandon-snapshot` asks for confirmation and retires its snapshot. |
| `suspend NAME` | Saves an idle running VM's state and frees runtime capacity. The VM keeps its network slot. |
| `cold-boot NAME` | Boots from disk. For a suspended VM, moves the active snapshot to obsolete storage and discards its use for resume. |
| `force-suspend --below-priority N` | Suspends the lowest-priority eligible running VM with priority strictly below `N`. Skips queued work and can interrupt active work. |
| `idle get NAME` | Shows the configured action and idle timeout, or `disabled`. Works while the VM is asleep. |
| `idle set NAME --after DURATION` | Sets automatic suspend after confirmed idleness. Use seconds (`180` or `180s`), minutes (`3m`) or hours (`1h`). Requires the lifecycle watcher. |
| `acknowledge NAME` | Clears an uncertain request after interactive confirmation. The operator checks the Harness session first and resends manually if the turn is missing. |

New VMs default to a 15-second probe interval and a one-minute idle timeout. The countdown starts when the watcher first confirms idleness. At zero the watcher checks again before suspending or powering off the VM.

`status` shows a dash for `Time left` when no countdown is available, including when enrollment is incomplete or stale, or the watcher service is inactive. The JSON fields are `idle_mode`, `idle_seconds` and `idle_remaining_seconds`. Unavailable values are `null`.

Stop and suspend require an idle guest. Queued work, an active tracked shell or an unresolved request can block them. Use `status` to inspect the state. If a request reads `uncertain`, see [interrupted turns](runbook.md#interrupted-turns-and-connection-breaks).

Capacity changes apply immediately to start requests, including starts from the Gateway. A lower limit keeps running VMs in their slots and defers further starts until capacity is available.

```sh
sudo vmnook capacity
sudo vmnook capacity 5
sudo vmnook start demo
sudo vmnook idle set demo --after 1m
sudo vmnook suspend demo
sudo vmnook start demo     # Resume.
sudo vmnook stop demo      # Run when idle.
sudo vmnook cold-boot demo
```

Separate recovery and operator actions:

```sh
sudo vmnook stop demo --abandon-snapshot      # Retire a suspended VM's snapshot.
sudo vmnook force-suspend --below-priority 20 # Can interrupt active work.
sudo vmnook acknowledge demo                  # After checking an uncertain turn.
```

## Policy and recovery

| Command | What it does |
| --- | --- |
| `policy status NAME` | Shows policy epoch, recorded and current digests, and snapshot generations. |
| `policy check NAME` | Exits `3` on policy drift or an unusable active snapshot. |
| `policy init NAME` | Initializes missing policy for an inactive, stopped or suspended VM. |
| `policy bump NAME` | Records current host policy for an inactive, stopped or suspended VM. Older snapshots can become obsolete. |
| `policy recover NAME` | Repairs an interrupted transition, preserves recorded snapshots as obsolete and leaves the VM stopped. |
| `policy prune-snapshots NAME [--dry-run]` | Reports allocated snapshot bytes and prunes eligible inactive generations. `--dry-run` only previews the plan. |

A normal stop or suspend prunes verified inactive generations once Firecracker is confirmed stopped. The lifecycle watcher retries cleanup on stopped or suspended VMs configured for automatic sleep or shutdown. Start and resume skip cleanup. If the active snapshot fails restore checks, all older generations stay on disk.

The preview labels older registered snapshots with a supported, verifiable manifest as `verified legacy`. It also explains why VMNook keeps a generation. Protected files include the active snapshot, untracked or unverifiable saves, recovery archives under `obsolete/` and files whose identity cannot be confirmed after interrupted pruning.

An `incomplete` snapshot has an interrupted save or missing files. An `obsolete` snapshot no longer matches policy or its recorded files. Start refuses both. Use the command's hint and the [policy procedure](runbook.md#policy-version-and-key-rotation) for drift or invalid state.

```sh
sudo vmnook policy status demo
sudo vmnook policy check demo
sudo vmnook policy init demo    # Missing policy on an inactive VM.
sudo vmnook policy bump demo    # After an approved change on an inactive VM.
```

After an [interrupted suspend](runbook.md#recover-an-interrupted-suspend), recent changes may be lost. Recover to stopped, then boot from disk:

```sh
sudo vmnook policy recover demo && sudo vmnook cold-boot demo
```

## Gateway setup

`gateway setup NAME (--user USER | --existing-user USER) (--port PORT | --origin HTTPS_URL) [--listen IP] [--certificate PATH --key PATH]` configures and enables browser access. The VM must be stopped, enrolled, assigned a slot and have no active snapshot.

Use `--user` to create a login. To assign a second VM to the same person, use `--existing-user` with their host login. This requires an existing account and keeps the password. Repeating the same setup is safe. The dedicated `adm` account cannot be shared with another VM.

For a new Gateway, setup grants the initial account web terminal access and manual tool approvals. Set the [host defaults](lan-gateway.md#web-terminal-access) to configure these permissions independently.

Use `--port` to select the port on the host's LAN address. An explicit `--origin` must include HTTPS and a port, including `:443` for standard HTTPS. Setup prints the browser URL without the default port. Use `--listen` for a DNS origin or when the host has multiple candidate addresses. A preissued certificate and key must reside under `/etc/harness-gateway/` and cover the origin.

```sh
sudo vmnook gateway setup demo --user demo-user --port 8443
sudo vmnook status demo
```

Set the new account's password at the prompt. Trust the generated certificate on the client if using a self-signed certificate. Open the reported Gateway URL and sign in. The VM starts on demand.

## Access

| Command | What it does |
| --- | --- |
| `access list [--vm NAME]` | Lists Gateway accounts, their assigned VMs and origins. |
| `access grant USER --vm NAME` | Grants access to a stopped VM with a configured Gateway and matching policy. Prompts for a password only for a new account. |
| `access reset-password USER` | Changes the password and invalidates all sessions for this account on the host. |
| `access revoke USER [--vm NAME]` | Removes one VM grant, or all grants if you omit `--vm`. The last removal deletes the account. Live HTTP and WebSocket sessions lose access at the next authorization check. |
| `access check` | Checks Gateway config, TLS certificate names and validity dates, host defaults, accounts, session key and enrollment. Exits `3` on a failed check. |

After revoking an account on a running VM, stop the VM and run `policy bump` to record the new policy. Use `policy init` if policy is missing.

```sh
sudo vmnook access list --vm demo
sudo vmnook access grant demo-helper --vm demo
sudo vmnook access reset-password demo-helper
sudo vmnook access revoke demo-helper
sudo vmnook access check
```

### Run a guest command

`run NAME COMMAND` is shorthand for `sh --start --suspend NAME COMMAND`. It starts or resumes the VM if needed, runs the command once and requests suspension even if the VM was already running.

```sh
sudo vmnook run demo 'df -h | head'
```

`sh [--start] [--suspend | --stop] NAME COMMAND` runs one Bash command as the VM's Linux user. Use single quotes to let the guest expand variables, pipes and redirects.

```sh
sudo vmnook sh demo 'df -h | head'
sudo vmnook sh --start demo 'echo "$HOME"'
sudo vmnook sh --start --suspend demo 'uname -m'
sudo vmnook sh --stop demo 'df -h /'
printf 'one\ntwo\n' | sudo vmnook sh demo 'wc -l'
```

By default the VM must be running. `--start` starts a stopped VM or resumes a suspended one and waits for readiness. It leaves a running VM in place.

Choose at most one action after the command exits. `--suspend` saves the VM's state and `--stop` powers it off. Both apply even if the VM was already running or the command returned a nonzero status. The usual idle and queue checks apply. If the action fails, VMNook reports the error on stderr and returns the command's nonzero status, or the action's error code if the command succeeded.

The command uses standard input, output and error without a TTY. It returns the guest command's exit status. VMNook protects the VM from stop and suspend while SSH connects and the guest takes its shell lock. If the shell does not start, VMNook skips the requested power action. It also skips the action on exit status 255 because SSH uses the same status for connection failures and a guest command that exits with 255.

Immediately after resume, the shell may wait up to 35 seconds for the previous suspend lock to clear. This wait happens before Bash runs the command.

`create` and `enroll` provision a separate shell key on the host. For a VM enrolled before this feature, stop it without an active snapshot, run `sudo vmnook enroll demo` once, then start it again. No owner key is required.

### Ask the configured model

`ask [--start] [--suspend | --stop] NAME PROMPT` runs one DeepSeek Harness task as the VM user. It uses the [configured model](#model-setup) and the same shell access and power controls as [`sh`](#run-a-guest-command). The VM must be running by default and stays running.

```sh
sudo vmnook ask demo 'What is 2 + 2?'
sudo vmnook ask --start --suspend demo 'Explain the difference between $HOME and $PWD.'
sudo vmnook ask --start --stop demo 'Summarize the README in my home directory.'
```

Pass the prompt as one quoted argument. VMNook sends it to `dsh headless` over stdin. The guest shell never expands the prompt. Harness can use tools with the VM user's permissions. Only the final answer goes to stdout. VMNook hides reasoning and intermediate messages and keeps errors on stderr. A missing, empty or non-string final answer is an error. The same power rules as `sh` apply after a failed task.

### Owner SSH access

`ssh authorize NAME --key PATH.pub` adds one Ed25519 public key for the VM's Linux user. `ssh revoke NAME --key PATH.pub` removes it. Both commands require a stopped VM without an active snapshot and renew enrollment. Log out of the shell before stopping the VM for a key change.

```sh
sudo vmnook ssh authorize demo --key ./workspace-admin.pub
sudo vmnook start demo
sudo vmnook status demo    # Use the guest IP with the matching private key.
# After logging out of the guest and stopping it:
sudo vmnook ssh revoke demo --key ./workspace-admin.pub
```

### Local console

`console NAME` opens the serial console of a running VM to one local client. Detach with Ctrl-]. Log in with the Linux password set at creation with `--guest-password` or set later with `guest-password set NAME`. SSH password login is disabled.

`guest-password set NAME` prompts for a new Linux login password on a stopped, enrolled VM with no active snapshot.

```sh
vmnook create console-demo --guest-password
# Assign a free slot and start console-demo before attaching.
sudo vmnook console console-demo
```

To set the password on an existing VM that is already stopped:

```sh
sudo vmnook guest-password set demo
```

## Administer hosts

`vmnook admin` configures the optional host administration feature. It requires root or `sudo` on the host. The role is stored in `/etc/vmnook/admin/config.json` on the host and is separate from VM names; naming a VM `adm` does not grant rights.

| Command | What it does |
| --- | --- |
| `admin setup` | Interactive setup. Choice `1` creates or adopts an `adm` controller on this host, with its VM, model route, Gateway and `/vmadm` skill. Choice `2` installs only the host executor and `vmadm` client on a node and pairs it with a controller. Rerunning setup refreshes the installed client and, on a controller, the guest skill and command reference. |
| `admin status` | Shows the local role, host alias, operator and paired hosts. |
| `admin pair` | Exchanges public identities with another host and adds it as a peer. Prints the local public identity and SHA-256 fingerprint, asks for the peer identity, shows the peer fingerprint and asks for confirmation. Host aliases must be unique regardless of case. A node can have one controller. Unpair it first to replace the controller. |
| `admin unpair NAME` | Revokes local trust, requests reciprocal revocation, rotates the local grant and stops the peer listener when no peers remain. |
| `admin disable` | Confirms, then revokes local administrative access: clears peers, rotates the grant, stops the peer listener and moves a managed `vmadm` to `/etc/vmnook/admin/`. The `adm` VM, its disk and data are retained. |
| `admin plan-create NAME --host ALIAS [--class CLASS] [--user LOGIN \| --existing-user LOGIN]` | Prints a creation script for this host. Requires its own configured alias. No remote execution or resource reservation. |
| `admin result [--host NAME] ID` | Checks one existing CLI operation without repeating it. Prints its state, exit code and retained output. Exits with the stored command code, or `3` when no result code exists. Without `--host`, checks the local host. It reads operations created by the same CLI identity and current grant. Browser terminals have no receipts. After a disconnect, reopen the terminal and check the host state. |

When pairing, each host generates a self-signed P-256 certificate under `/etc/vmnook/admin/`. Paired hosts trust only the certificate copied from the other side, verify the SHA-256 fingerprint over an independent channel and use mutual TLS 1.3 on TCP port `18444`. Allow that port only between the paired hosts. `vmnook-admin-peers.service` runs only while the host has at least one peer.

```sh
sudo vmnook admin setup
sudo vmnook admin status
sudo vmnook admin pair
sudo vmnook admin unpair worker-1
sudo vmnook admin result --host worker-1 0123456789abcdef0123456789abcdef
sudo vmnook admin disable
```

### Plan a new workspace

In [the portal host terminal](lan-gateway.md#host-administration-panel) on `worker-1`, run the following command as root.

```bash
vmnook admin plan-create demo --host worker-1
```

The planner checks the local alias and inventory. If the VM exists it reports its status and exits without proposing changes. For a new name it finds a free network slot and checks the Gateway configuration, pending setups, portal port and actual listening sockets. It reuses the portal address or, on a fresh node, the paired address. The default class is `member` with shared storage. Choose `--class test` for an isolated workspace. The Gateway login defaults to the VM name. Use `--existing-user LOGIN` to plan another workspace for the same person without a password prompt.

Copy the printed subshell or run its `create`, `slot assign` and `gateway setup` lines individually in that order. The plan reserves nothing. If a step fails, inspect the current state before continuing. Enter passwords at the prompts. The interactive session has no per-command receipt.

### Terminal client vmadm

`vmadm [--host HOST] 'task'` asks DeepSeek in `adm` for one editable Bash command. The wrapper uses `sudo` when needed.

```sh
vmadm 'List VMs on worker-1'
vmadm --host worker-1 'Show failed systemd units'
vmadm 'Set the guest Linux login password for demo on worker-1'
vmadm --host worker-1 'Set up the Gateway for demo with user demo-user and port 8443'
```

For the first example, the CLI shows the target and pre-fills the command.

```text
root@worker-1 /   Enter to run, Ctrl+C to cancel
vmadm> sudo vmnook list
```

Edit the line if needed. Press Enter once to run the final text as root in `/`. Ctrl+C or clearing the line and pressing Enter cancels. Input typed during generation is discarded. The host checks the original grant and VM inventory even if you edit the command. The preview expires after 180 seconds.

The controller's registered `adm` VM can go from `running` to `suspended` while you review a command. That transition alone keeps the preview valid. A disk replacement, slot change or any other VM power transition requires a new preview.

- **Target host.** Name one configured alias in your request or pin it with `--host NAME`. A single available host is used automatically. A paired node can run commands only on itself. The CLI ignores aliases inside paths, URLs and email addresses.
- **Missing details.** If the host is ambiguous, unknown or conflicts with `--host`, the CLI prints a hint before contacting DeepSeek. If the task needs more detail, the model can return a hint instead of a command. Rerun `vmadm` with the missing detail. There is no follow-up prompt and nothing runs.
- **Program confirmations.** After Enter, the command can ask you to type the VM name or answer a yes/no prompt in the same terminal, including on a paired host. Check the target and the displayed disk path. Type the answer only after the prompt appears. Ctrl+C cancels the pending confirmation. Each prompt expires after three minutes and accepts one visible line of up to 256 bytes. For a full interactive program, use the [portal host terminal](lan-gateway.md#host-administration-panel).
- **Hidden input.** After Enter, VMNook can ask for a password or API key in the same terminal, including on a paired host. For a new Gateway account, type the password at `Gateway password:` and enter it again at `Repeat password:`. Neither entry is shown. If the account already exists, setup skips these prompts. Each prompt accepts a fresh answer and expires after three minutes. Ctrl+C cancels the pending input. Keep passwords and keys out of the request and command.
- **Output.** The CLI shows up to 32 KiB of output and exits with the command's status. If a prompt follows a longer log, the CLI marks the truncation and shows recent complete lines with the prompt. Cancel if the context is unclear. If the prompt itself is too long to display safely, check the operation status and use the portal host terminal. Successful runs omit the operation ID. If the command fails or you interrupt it after launch, the CLI prints `sudo vmnook admin result --host NAME ID` with the target and ID filled in. If the terminal disconnects first, find the ID in the [target host's audit log](audit.md). Check the outcome before retrying. Edits, passwords, exit status and output stay outside the model conversation.
- **No terminal.** When either stdin or stdout is redirected, the CLI only prints a suggested command or a hint. It cannot run commands.
- **Custom prompts.** Use the portal host terminal for programs with their own interactive prompts. After three minutes without a recognized prompt, `vmadm` prints a reminder and keeps waiting. Check the operation before retrying.
- **Limits and errors.** Requests and commands are limited to 16 KiB each. Use a single printable command line without tabs. Each hidden answer accepts up to 1024 bytes of printable text. A hint returns `2`, cancellation returns `130`, and an invalid model reply or transport error fails without automatic retries. Jobs have a one-hour time limit.

## Model setup

| Command | What it does |
| --- | --- |
| `model set NAME --provider PROVIDER [--model MODEL] [--allow-ip IPV4 ...] [--replace-key]` | Sets the Harness web profile for direct provider access. Requires a stopped, enrolled VM without an active snapshot. |
| `model policy [--vm NAME] [--json]` | Shows the default and allowlist from the host proxy configuration. |
| `model proxy enable [--provider PROVIDER]` | Starts the managed proxy and enables it at boot. The first run prompts for an upstream API key. |
| `model proxy protect --policy FILE [--check]` | Checks or applies a [host DLP policy](model-dlp.md). First activation requires stopped guests. |
| `model proxy disable` | Stops the proxy and disables startup at boot. Host DLP restrictions remain in force. |
| `model proxy provider PROVIDER` | Sets the managed default to `opencode-go` or `deepseek`. Prompts for the selected provider's key. |
| `model proxy attach NAME` | Connects an existing VM to the proxy and saves its direct settings. |
| `model proxy detach NAME` | Disconnects a VM from the managed proxy and restores its previous direct settings. |

On a DLP host, direct configuration, detaching, provider switches and internet grants are refused. Elsewhere, attach and detach apply immediately to stopped VMs and are scheduled for the next boot from disk for running or suspended VMs. See the [proxy instructions](model-proxy.md).

`model set` supports `deepseek` (default model `deepseek-flash`) and `opencode-go` (default model `deepseek-v4.1-flash`). If a host model allowlist is configured, the CLI checks OpenCode Go selections against it. Use one `--allow-ip` per approved provider IPv4 address to set hostname pins and HTTPS egress. Omit it when the route is already configured. The command prompts for a missing key. Use `--replace-key` to rotate it, then revoke the old credential at the provider. See [model proxy setup](model-proxy.md#enable-automatic-setup) for deployments that use host-held upstream credentials.

For direct OpenCode Go access, use a restricted key with permission to request models. VMNook stores the key in the guest at `~/.config/dsh/opencode-go-api-key` with mode `0600`.

```sh
# Set PROVIDER_IP to the approved IPv4 address for api.deepseek.com.
sudo vmnook model set demo --provider deepseek --allow-ip "${PROVIDER_IP:?set the approved provider IPv4 address}"
sudo vmnook model set demo --provider deepseek --replace-key
sudo vmnook model policy --vm demo
```

## Backups

| Command | What it does |
| --- | --- |
| `backup create NAME [--name LABEL] [--pin]` | Backs up a stopped VM to the local store. Optionally names the generation and protects it from pruning. |
| `backup list NAME [--from STORE]` | Lists committed generations with IDs, UTC times, labels and pins. |
| `backup pin NAME GENERATION [--store STORE]` | Protects a generation from automatic pruning in the selected store. |
| `backup unpin NAME GENERATION [--store STORE]` | Makes it eligible for pruning again. |
| `backup copy NAME --to MOUNT` | Copies new committed generations to an active mount on a separate filesystem. |
| `backup status NAME [--from STORE] [--max-age-hours N]` | Shows the latest valid generation and its age. Exits `3` if overdue, empty or unavailable. |
| `backup restore NAME GENERATION --from STORE --to PATH [--scratch]` | Restores a generation by ID. With `--scratch`, restores disk and metadata without installing live units. |
| `backup restore NAME --name LABEL --from STORE --to PATH [--scratch]` | Restores by exact label. Use the ID if several generations share the label. |

The default local store is `/srv/ssd/backups`. Local pruning keeps pinned generations and the seven newest unpinned generations. Each store has its own pins. Freshness limits default to 26 hours locally and 192 hours on external stores. Override them with `--max-age-hours`. A successful stop can return before the backup is published. Check `backup status` for age or use `backup create` when you need a fresh copy.

```sh
sudo vmnook backup create demo --name before-update --pin
sudo vmnook backup list demo
sudo vmnook backup pin demo 20260101T120000Z-000001
sudo vmnook backup unpin demo 20260101T120000Z-000001
sudo vmnook backup copy demo --to /mnt/backup
sudo vmnook backup status demo --from /mnt/backup --max-age-hours 48
```

The restore destination must be absent and end in the VM name. Use `--scratch` to stage a copy for inspection. Live restore requires `/srv/ssd/vms/NAME`, an inactive source VM and no conflicting units or network assignment. Follow the [restore procedure](runbook.md#restore).

```sh
sudo vmnook backup restore demo 20260101T120000Z-000001 \
  --from /srv/ssd/backups --to /srv/restore/demo --scratch
# Live restore after preparing the destination:
sudo vmnook backup restore demo --name before-update \
  --from /mnt/backup --to /srv/ssd/vms/demo
```

## Templates and removal

`template capture SOURCE --name TEMPLATE` builds a reusable template from an enrolled, stopped VM without an active snapshot. It needs at least 13 GiB of free space and publishes to `/srv/ssd/template/TEMPLATE/`. A template name starts with a lowercase letter and has at most 32 lowercase letters, digits or hyphens.

```sh
sudo vmnook template capture demo --name workspace-base
sudo vmnook create demo-next --template /srv/ssd/template/workspace-base/template.ext4.gz
```

`destroy NAME` **permanently deletes the VM disk and its local state**, removes its units and host policy, and revokes Gateway access. Backups and shared storage are retained. A new VM using the same name gets a fresh policy epoch. Stop the VM, retire any active snapshot and release any slot first. The command displays the disk path and asks you to type the VM name. This confirmation also works inside `vmadm`.

```sh
sudo vmnook stop demo && sudo vmnook slot release demo && sudo vmnook destroy demo
```

Pressing Enter at `vmadm>` starts the chain. If the VM is suspended, `stop` refuses before slot release and prints the separate command to discard the saved memory state. [Check the VM before proceeding](runbook.md#remove-a-vm).

At `Type the VM name to confirm:`, enter `demo` only if you intend to delete that disk. An empty or mismatched name cancels removal with exit code 3. **Earlier steps remain in effect.** If the VM is already stopped with no active snapshot or assigned slot, only `sudo vmnook destroy demo` is needed.

### Uninstall

`uninstall` runs the release installer's removal path and is available only for installations made by that installer. After confirmation it suspends running guests, waits for queued backups and disables configured host administration without waking `adm`. It removes the entry units, timers, CLI links and any data mount unit it owns. It keeps guest disks (including `adm`), backups, shared storage, `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle` and `/etc/harness-gateway`. To remove one VM instead, use `destroy NAME`.

```sh
sudo vmnook uninstall
```

## Host utilities

`vmnook host` exposes the services, timers and installation tools behind the public commands. The branch does not appear in `vmnook help`; use `vmnook host COMMAND --help` for arguments. Run these commands on the host; most need sudo. Systemd starts the long-running services normally, so call them directly only for diagnostics and recovery.

### Services and reports

| Command | What it does |
| --- | --- |
| `host vm-lifecycle network\|launch\|tick\|rpc\|start\|cold-boot\|acknowledge\|status\|watch\|health\|policy\|force-suspend` | Lifecycle controller behind `vm-lifecycle.service` and the per-VM units. `network`, `launch`, `tick` and `rpc` are unit-side operations; `watch` runs the periodic watcher (`--interval`, default 5 seconds); `policy` takes the same actions as `vmnook policy`; `start`, `cold-boot`, `acknowledge`, `status` and `force-suspend` mirror the public commands; `health` prints the controller's health summary. |
| `host harness-portal [--config-dir DIR] [--port PORT]` | Shared HTTPS sign-in and admin terminal (`vmnook-gateway-portal.service`). Defaults to `/etc/harness-gateway` and TCP 8440. |
| `host harness-gateway NAME --config PATH` | Per-VM HTTPS and WebSocket Gateway (`harness-gateway@NAME.service`). `--lifecycle` overrides `/etc/vm-lifecycle.json`. |
| `host vmnook-console serve --vm NAME --socket PATH PROGRAM...` | Serial console relay started by the VM unit. `attach --socket PATH` connects one local client and backs `vmnook console`. |
| `host internet-worker NAME --config PATH` | Internal service for one VM’s internet access. The network controller starts it through systemd. |
| `host model-proxy --config PATH [--require-dlp] [--check]` | Host model proxy service. `--require-dlp` requires a valid adjacent `dlp.json`. `--check` validates the configuration and exits. |
| `host model-usage-report --month YYYY-MM` | Builds the monthly token and cost report from proxy logs. `--proxy-log`, `--provider-csv`, `--tz`, `--prices`, `--json-out` and `--markdown-out` override the defaults. |
| `host vmnook-alerts check\|status` | Evaluates failed VMs, probe streaks and stale backups. `check` delivers the configured webhook; `status` prints the current state. |
| `host vmnook-alert-sink` | Local webhook receiver on `127.0.0.1:18080`; appends JSON alerts to `/var/log/vmnook-alerts.jsonl`. |

### Backups

| Command | What it does |
| --- | --- |
| `host vm-disk-backup snapshot VM DEST [--stop-post] [--interval-hours N]` | Backup engine used by the post-stop hook and the public `vmnook backup` commands. `snapshot --stop-post` is the throttled post-stop hook. `restore` and `copy` select the store with `--store` and take the VM, generation and destination positionally. |
| `host backup-to-synology VMS... [--store] [--dest] [--keep] [--origin] [--dry-run]` | Copies new generations to a mounted store and prunes old unpinned copies. The weekly timer runs it with `--origin timer`; `--dry-run` prints the plan. |
| `host install-vm-disk-backup VMS... [--store] [--interval-hours 24]` | Installs the post-stop backup hook for the named VMs. |
| `host install-backup-to-synology [--units-dir] [--dry-run]` | Installs the weekly NAS copy units for any compatible NAS mounted at `/mnt/synology-backup`. Set `BACKUP_VMS` in `/etc/default/backup-to-synology`. See [NAS setup](runbook.md#copy-backups-to-a-nas). |

To force an external copy outside the weekly timer, run the job directly:

```sh
sudo systemctl start backup-to-synology.service
journalctl -u backup-to-synology.service -n 20 --no-pager
```

### Provisioning and templates

| Command | What it does |
| --- | --- |
| `host create-personal-vm NAME SLOT TEMPLATE [--class CLASS]` | Standalone provisioning entry point with an explicit slot. `vmnook create` is the supported path for new workspaces. |
| `host vmnook-template capture SOURCE --name NAME [--template-root]` | Template capture behind `vmnook template capture`; writes to `/srv/ssd/template` by default. |
| `host install-harness-web ROOT USER` | Installs the guest Harness web helper and enables `harness-web@USER.service` in an offline, mounted guest root. |
| `host install-managed-harness ROOT USER PUBLIC_KEY [OWNER_KEYS]` | Installs managed SSH keys, the lifecycle access shell and the per-user unit drop-in in an offline guest root. |
| `host build-guest-template OUTPUT [--work-dir DIR]` | Builds the guest bundle in a new output directory. Uses `/build` for temporary files by default. See the [runbook](runbook.md#guest-image-build) for a manual build. |
| `host check-guest-template DIR [--no-profile] [--chroot]` | Validates the contents and permissions of a built guest bundle. |
| `host prune-harness-sessions --root DIR [--keep N] [--age-days N] [--dry-run] [--restore MANIFEST]` | Archives old Harness sessions from an offline guest disk and writes a manifest for `--restore`. |

### Storage and network

| Command | What it does |
| --- | --- |
| `host export-storage-nfs [--refresh [MEMBERS...]]` | Rewrites the managed member and exchange NFS exports. With `--refresh`, explicit names take precedence over the `MEMBERS` environment variable. Refresh requires at least one member and verifies the active exports. |
| `host refresh-installed-storage` | Rebuilds the NFS exports for every installed member VM from the current slot table and verifies them. |
| `host smb-share` | Configures the Samba member and exchange shares. `MEMBERS`, `LAN_NET`, `MOUNT`, `SMB_CONF` and `SMB_DROPIN_DIR` override the defaults. |
| `host setup-ssd` | Partitions an empty data device and creates the ext4 mount unit. `DEV`, `MOUNT` and `LABEL` override the defaults; a foreign filesystem or partition table is refused. |
| `host install-vmnook-isolation [--vm NAME] [--dry-run] [--remove]` | Installs or removes the systemd isolation drop-in for a VM unit. |

### Installation and checks

| Command | What it does |
| --- | --- |
| `host install-vmnook-entry [--dry-run] [--upgrade] [--rollback] [--adopt-test NAME]` | Installs the host entry units and configuration. `--upgrade` runs the staged controller cutover and `--rollback` restores the previous one. |
| `host install-model-proxy [--config] [--units-dir] [--dry-run] [--remove]` | Installs or removes the host model proxy service. |
| `host install-model-proxy --auto` | Prompts for the OpenCode Go API key and starts a proxy that configures new member and test VMs at slot assignment. [Automatic setup](model-proxy.md#enable-automatic-setup) |
| `host model-proxy-firewall add\|remove --port PORT --family 4\|6` | Adds or removes the INPUT rule for the proxy port. `install-model-proxy` uses it; the command is hidden from help. |
| `host install-harness-audit-rsyslog NAS` | Forwards Gateway, lifecycle and CLI audit records to a Synology Log Center at `NAS:514/tcp`. |
| `host install-vmnook-alerts [--units-dir] [--dry-run]` | Installs the owner alert service and timer. |
| `host check-vm-permissions VM` | Checks ownership, type and permissions of a VM's private files. `--root` overrides `/srv/ssd/vms`. |
| `host check-gateway-enrollment` | Checks the Gateway config and user store against lifecycle enrollment. `--config-dir` and `--lifecycle` override the defaults. |

## Guest entry points

`vmnook guest` provides the helpers that run inside a VM. The managed login shell and guest units invoke them; they are not normally run by hand. The branch does not appear in `vmnook help`; use `vmnook guest COMMAND --help` for arguments.

| Command | What it does |
| --- | --- |
| `guest harness-lifecycle-access [SHELL_ARGS...]` | Managed login shell. It runs an interactive user shell and handles the allowed controller and web operations over forced SSH commands. |
| `guest check-harness-activity --port PORT --cookie-jar FILE --pid PID [--budget 15] [--json]` | Checks whether Harness has queued or active work. The lifecycle controller uses it before stop or suspend. |
| `guest start-harness-web` | Starts the user's Harness web process for `harness-web@USER.service`. |
| `guest record-harness-pid UNIT` | Records the service main PID for `UNIT`; run by `ExecStartPost` in the guest web unit. |
| `guest dsh-run [ARGS...]` | Runs the DeepSeek Harness CLI in the guest and keeps the existing `dsh-run` command. |
| `guest fcnet-setup` | Configures the guest interface from the assigned Firecracker MAC at boot (`fcnet.service`). |
| `guest guest-default-route` | Installs the default route through the slot gateway (`guest-default-route.service`). |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed. A read-only report can still display unhealthy state. |
| `1` | Operational error or partial failure. |
| `2` | Invalid command syntax. |
| `3` | Preconditions or a command-specific check failed. |
