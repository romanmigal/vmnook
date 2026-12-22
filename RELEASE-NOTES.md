# VMNook release notes

## v0.2.17 · 2026-12-22

- [Give one person several workspaces](docs/lan-gateway.md#give-one-person-two-workspaces) on the same host with one Gateway login and password. Sign in on port `8440` to choose a workspace. Each opens in its own tab. A single workspace opens directly.
- Use `gateway setup NAME --existing-user LOGIN --port PORT` for a new Gateway or `access grant LOGIN --vm NAME` for an existing one. `access revoke LOGIN --vm NAME` removes only that assignment. Omitting `--vm` revokes all access for that login on the host. Keep a dedicated operator account for `adm`.
- Give a VM a display name with `create NAME --label TEXT` or `label set NAME TEXT`. The name appears in `list`, the portal and Harness. `label clear NAME` restores the technical name. Changing a label requires no restart.
- Existing accounts need no migration. Upgrade the CLI, portal and all Gateways on a host before assigning multiple VMs to a login. Update paired hosts together and [refresh the admin components](docs/runbook.md#update-admin-components). Sign in again after the services restart.

## v0.2.16 · 2026-12-22

- The managed model proxy can now [filter outbound requests](docs/model-dlp.md) on the host. Assign a profile to each VM to block sensitive data or mask email addresses and Russian phone numbers in selected text fields. The filter also checks conversation history and tool results. It does not scan provider responses.
- A blocked request returns HTTP 422 with a rule, source field, request ID and, when applicable, the message number. Use the ID to find the decision in the audit log. Local blocks consume no model budget. Usage reports count blocks and masked requests separately.
- With DLP enabled, the proxy gives OpenCode Go a stable session ID scoped to the VM assignment. It survives proxy restarts and changes when the VM is reassigned. The original guest session header stays on the host.
- Upgrading leaves existing policies in place. [First activation](docs/model-dlp.md#prepare-a-pilot) requires stopped VMs, a managed proxy and no internet grants. Unassigned VMs lose model access. There is no automatic way to disable protection. Pattern matching can miss sensitive data or block harmless text.

## v0.2.15 · 2026-12-19

- The direct Gateway sign-in page shows the VM name above the form and in the browser tab. The shared portal adds home screen icons. See [certificate setup for Android and iPhone](docs/quick-setup-guide.md#android-and-iphone). Some mobile browsers still use their own shortcut icon.
- Gateway startup checks certificate dates and names. Run `sudo vmnook access check` and review [Gateway file permissions](docs/lan-gateway.md#protect-the-sign-in-endpoint) and [model proxy settings](docs/model-proxy.md#protect-provider-credentials) before upgrading.
- VM creation checks for leftover Gateway access before reusing a name. Backup verification and restore check the same metadata. Recovery handles interrupted VM removal and admin setup.
- Model usage reports now count valid records even when an earlier malformed record used the same ID. The legacy upgrade checks available disk space and mount state before migrating guest disks.
- The experimental resume paths and the legacy `host bench-vm-ssd`, `host setup-pi-ssh` and `host wipe-old-vms` commands have been removed.

## v0.2.14 · 2026-12-18

- The shared Gateway portal adds an interactive **root terminal** for the `adm` operator. Choose the host before connecting. Commands run as root when you press Enter, without a second approval. The Harness terminal still runs inside the guest.
- Ask `/vmadm` for commands to review and copy. `vmnook admin plan-create` finds a free slot and Gateway port and prints the creation steps. The workspace shows the VM name and offers **Wake up** after the VM sleeps.
- The `vmadm` CLI returns one editable command or a hint. Review the line and press Enter to run it. Respond to command confirmations and hidden password prompts in the same terminal. The `--password` option is removed. Command output stays in the terminal.
- A suspended VM keeps its snapshot when `stop` or `destroy` refuses. The message explains how to discard saved memory separately. `internet revoke` distinguishes a new revocation from an already disabled grant.
- Upgrade the controller and all paired nodes together. Review who has root access, sign in again after the Gateway restarts and [refresh the admin components](docs/runbook.md#update-admin-components).

## v0.2.13 · 2026-12-18

- Fix `policy mismatch` when reusing the name of a deleted VM. This includes `sudo vmnook admin setup` after removing a previous `adm` with a different class.
- `destroy` now removes the VM's host policy. Creating a fresh VM can also retire a valid policy left by an older release after checking for existing registration and Gateway access. Existing disks still require policy review if their settings have changed.
- If an earlier setup already created a disk and failed during enrollment, follow the [recovery steps](docs/runbook.md#remove-a-vm) before retrying setup.

## v0.2.12 · 2026-12-18

- Add an optional DeepSeek administration VM with `sh ./vmnook-install.sh --with-admin` or run `sudo vmnook admin setup` on an upgraded host. Administration stays off until you configure it.
- Use `vmadm` in a terminal or sign in to `adm` through the shared Gateway portal. Review, edit and approve each host script before it runs as root. Share only the output you choose. Without a terminal, `vmadm` only previews the proposal.
- Run a separate `adm` on each host or pair hosts with one controller. Paired hosts must use matching versions and CLI commands. Verify both certificate fingerprints before granting access.
- Check a previously submitted operation by ID after reconnecting. The host audit log now works with older versions of systemd that reject timestamps with a UTC offset.
- Rerun the release installer to upgrade. Sign in again after the Gateway restarts. If you already manage an `adm` VM, review its account, group and shared storage before granting it an operator. Existing sessions and local skill edits are preserved during adoption.

[Setup guide](docs/quick-setup-guide.md#5-optional-admin-access) · [Command reference](docs/vmnook-cli.md#administer-hosts) · [Operations and recovery](docs/runbook.md#administer-hosts-from-the-adm-vm)

## v0.2.11 · 2026-12-16

- Run one Bash command as the VM user with `sudo vmnook sh demo 'df -h | head'`. Use `sudo vmnook run demo 'df -h | head'` to start or resume the VM first and suspend it afterwards if idle.
- Ask the configured Harness model a question with `sudo vmnook ask --start --suspend demo 'What is 2 + 2?'`. Only the final answer goes to stdout. Missing or empty answers produce an error.
- Both `sh` and `ask` require a running VM by default. Add `--start` to wake it and choose either `--suspend` or `--stop` for the action after the command. VMNook skips that action on SSH connection failure or exit code 255.
- Upgrades from v0.2.9 also include parallel snapshot restores, safer slot recovery and a model proxy queue for up to eight waiting requests.
- Rerun the release installer and sign in again after the Gateway restarts. New VMs get a dedicated shell key. To enable the commands on an older VM, save your work, stop it normally and run `sudo vmnook enroll NAME` with no active snapshot. Existing VMs can keep running without the new commands.

[CLI examples](https://github.com/romanmigal/vmnook/blob/v0.2.11/docs/vmnook-cli.md#run-a-guest-command) · [Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.11/docs/quick-setup-guide.md)

## v0.2.10 · 2026-12-15

- Multiple VMs can restore their snapshots in parallel. Network setup stays serialized, and the host reserves a slot for each VM before starting its restore.
- Concurrent updates to the slot table no longer cause spurious permission errors on launch. If a controller exits during startup, the host checks the Firecracker service before freeing capacity.
- The model proxy can queue eight requests for up to 15 seconds while four requests are active.
- Rerun the release installer and sign in again after the Gateway restarts. Existing VM disks and guest helpers can stay in place.

[Installation and upgrade guide](docs/quick-setup-guide.md)

## v0.2.9 · 2026-12-15

- Choose **Wake up** in an open Harness tab to resume a sleeping VM. The button appears in the sidebar. If the sidebar is collapsed or the terminal is full screen, look at the top of the window. Your draft stays in place, and the terminal reconnects without sending any input.
- Rerun the release installer on the host and sign in again after the Gateway restarts. The button is built into the Gateway. Existing VMs need no guest update for this feature.

[Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.9/docs/quick-setup-guide.md)

## v0.2.8 · 2026-12-15

- Run `sudo vmnook idle get NAME` to see the configured idle action and timeout, even while the VM sleeps.
- `vmnook status NAME` shows the idle policy and time left. The countdown is hidden when enrollment is incomplete or stale, the watcher is inactive or the guest has no confirmed idle timer. JSON output includes `idle_mode`, `idle_seconds` and `idle_remaining_seconds`.
- New enrollments use a 15-second probe interval and suspend after one minute of confirmed idleness. The watcher checks again before suspending. Existing VMs keep their timeout and probe interval.
- Rerun the release installer to upgrade the host. Sign in again after the Gateway restarts. Existing VM disks stay unchanged. Guests with helpers older than v0.2.6 need a helper update to sleep with a web terminal at the Bash prompt.

[Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.8/docs/quick-setup-guide.md)

## v0.2.7 · 2026-12-15

- Pending VM starts take priority over automatic backups. Manual backups still run to completion. The Gateway waits briefly for a resume on page refresh.
- The lifecycle watcher reclaims verified inactive snapshots for idle-managed VMs. It preserves active, untracked and unverifiable snapshots and yields to pending starts.
- The Gateway accepts file attachments in chat. An HTTP connection failure no longer interrupts an established observation stream on the same VM. Incomplete HTTP headers have a bounded read time during shutdown.
- The opt-in short resume trial supports two overlapping tabs and private revalidation of verified UI files. Opening a terminal no longer evicts the startup files. Automatic sleep still uses disk snapshots.
- Rerun the release installer to upgrade from v0.2.6 or v0.2.7-rc.1. Existing guest disks and helpers can stay in place. Sign in again after the Gateway restarts.

[Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.7/docs/quick-setup-guide.md)

## v0.2.7-rc.1 · 2026-12-14

- The Gateway waits briefly for resume on the next page refresh. A pending start takes priority over an automatic backup. Manual backups still run to completion.
- An opt-in trial for the dedicated `latency` VM can serve verified interface files and prepare the first session list and WebSocket connections during a short pause. Guest readiness checks still apply. The Gateway falls back to the normal connection path if preparation fails.
- Automatic sleep still uses disk snapshots. Existing VM disks and guest helpers can stay in place when upgrading from v0.2.6. Restarting a Gateway requires a new browser sign-in.

## v0.2.6 · 2026-12-13

- A web terminal waiting at the default Bash prompt now lets the VM sleep. Running commands, background jobs and pending input keep it awake. If the guest cannot verify the prompt, it stays awake and reports an unknown probe result.
- Typing or pasting resets the idle timer. Input registered during the final filesystem flush cancels automatic sleep. Once shutdown is committed, reconnect and check the terminal before retyping.
- Update both the host and the guest helper. Installing the host release builds a new template but leaves existing VM disks unchanged.

[Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.6/docs/quick-setup-guide.md)

## v0.2.5 · 2026-12-13

- New guest templates share one copy of Zod across DeepSeek Harness plugins to speed up cold starts. The installer builds a new template on the host. Existing VM disks keep their installed software.
- The Gateway refreshes its guest cookie and HTTP connections when the VM process or network assignment changes. It closes stale observation streams and rejects duplicate replies to a pending tool approval on the same stream.
- Use `sudo vmnook capacity` to see the running VM limit or `sudo vmnook capacity 5` to change it. The range is 1 to 64. Lowering the limit leaves running VMs in place.
- Unresolved requests survive a guest crash and restart. A cold boot blocked by the running VM limit preserves the suspended VM's snapshot.
- Backup jobs verify new external copies and skip pruning after a validation failure. Alerts now flag invalid backups.
- The model proxy records actual costs when a request exceeds its reservation and keeps the current monthly ledger if the host clock moves back.

[Installation and upgrade guide](https://github.com/romanmigal/vmnook/blob/v0.2.5/docs/quick-setup-guide.md)

## v0.2.4 · 2026-12-11

- Added a shared HTTPS sign-in page for the Gateways on each host. Open port `8440`, enter the VM name and your Gateway credentials, and continue to that VM's workspace. The installer enables the portal automatically. [Configure the shared sign-in page](docs/lan-gateway.md#shared-sign-in-on-one-host)
- New Gateways grant the first account access to the web terminal, Files, and manual tool approvals by default. Hosts can disable terminal and approval access independently for future Gateways.
- Fixed binary file and Office previews in Files. Office rendering has a dedicated timeout and response limit. New guest templates include the LibreOffice WASM engine and Liberation fonts.

[Published v0.2.4 release](https://github.com/romanmigal/vmnook/releases/tag/v0.2.4)

## v0.2.2 · 2026-12-09

- Improved VM shutdown and snapshot recovery checks. Completed inactive snapshots created under the retention policy can be pruned while active and recovery snapshots are kept. Use `vmnook policy prune-snapshots NAME --dry-run` to preview disk usage and eligibility.
- Improved update preflight and backup verification, added stricter NFS health checks, and made interrupted Harness session archives and restores retryable.
- Bounded concurrent model proxy requests and upload sizes. When a monthly budget is configured, clients must send an explicit output-token limit for each request.
- The release installer refreshes active managed services during upgrades, preserving their startup settings. Reconcile any per-instance Gateway `ExecStart` override before upgrading. Existing guests can keep running when Firecracker stays the same.
- Added `vmnook --version` for the host CLI and corrected the Gateway message when the configured running-VM limit is reached.

CI verified the static VMNook binary, factory protocol, and native guest template builds on ARM64 and x86_64.

Post-release hardware checks for v0.2.2 passed on both architectures with Firecracker v1.18.0.

- **Raspberry Pi 4 (ARM64), Debian 13, Linux 6.18.64.** The v0.2.2 binaries passed two suspend/resume cycles and snapshot-retention checks in an isolated KVM guest.
- **Intel Core i5-8600T (x86_64), Debian 12, Linux 6.1.0-58-amd64.** After release, the installer built the native Ubuntu template. A VM created from it booted successfully, and the migrated workspace opened in the browser with its Harness session history.

The full [release acceptance matrix](docs/testing.md#release-installation-acceptance) still has pending clean-host and VPS scenarios.

[Published v0.2.2 release](https://github.com/romanmigal/vmnook/releases/tag/v0.2.2)

## v0.2.1 · 2026-12-08

- Added workspace deletion to the restricted Harness browser profile. Deletion removes the workspace from the list and keeps its folder and session logs.
- Added opt-in browser terminal access and file previews for one Gateway account per VM. Revoking the account also removes its terminal grant.
- Fixed Harness image uploads, attachment viewing and model question handling. The account with the terminal grant can also respond to tool approvals.
- Added `/force-suspend confirm` in Harness to suspend the VM assigned to the signed-in account. Suspension can interrupt active work and affects everyone using the VM.
- Updated the architecture diagram to show alert delivery to Synology Web Station, the internet proxy and DeepSeek Harness inside the guest.

CI verified the static VMNook binary, factory protocol and native guest template on ARM64 and x86_64. Full installation and browser acceptance on clean KVM hosts remain pending.

[Published v0.2.1 release](https://github.com/romanmigal/vmnook/releases/tag/v0.2.1)

## v0.2.0 · 2026-12-08

- Added per-VM public IPv4 grants. `--all` opens public IPv4, `--only` allows HTTP and HTTPS to exact DNS names, and `--except` blocks the IPv4 addresses for the listed names. LAN and guest isolation still apply.
- A legacy guest needs a cold boot after its first grant to prepare DNS and HTTPS trust. Later changes apply live. Changing a grant invalidates the active snapshot of a suspended VM.
- Added automatic model proxy setup for managed guests. Release bundles include example model proxy and alert configurations.
- Tested the internet controls on Raspberry Pi 4 with ARM64 Firecracker guests, including live revocation, DNS changes and failures, snapshot compatibility and network-slot reuse. Snapshot creation in that test used Firecracker directly because Harness could not confirm guest idleness. Full VPS acceptance was pending at release.

[Published v0.2.0 release](https://github.com/romanmigal/vmnook/releases/tag/v0.2.0)

## v0.1.0 · 2026-12-07

- First public release. The installer builds an Ubuntu guest template with DeepSeek Harness on the VMNook host. Uninstall preserves VM disks and recovery settings.
- Shipped ARM64 and x86_64 bundles. Tested installation, VM creation, data retention after reinstall, browser workspaces, model responses and snapshot resume with session history on Raspberry Pi 4. The Firecracker GICv2 regression passed. End-to-end VPS acceptance was pending at release.

[Published v0.1.0 release](https://github.com/romanmigal/vmnook/releases/tag/v0.1.0)
