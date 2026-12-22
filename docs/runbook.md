# VMNook runbook

Use this runbook to operate, update and recover an installed host. Examples use a VM named `demo`. Run commands on the VMNook host unless a step says otherwise. See the [CLI reference](vmnook-cli.md) for all arguments.

## Contents

| Section | When to use |
| --- | --- |
| [Installation](#installation) | You are setting up a new VMNook host or bringing an existing installation under the current controller. |
| &nbsp;&nbsp;↳ [VMNook CLI and movable slots](#vmnook-cli-and-movable-slots) | An existing VM still has a network slot assigned by the previous controller, or a slot change is stuck in `blocked`. |
| &nbsp;&nbsp;↳ [Remove a VM](#remove-a-vm) | A workspace has been decommissioned and you want to free its slot and permanently remove its local disk. |
| &nbsp;&nbsp;↳ [Reconcile the boot entry](#reconcile-the-boot-entry) | The watcher or a configured Gateway no longer starts at boot, or Firecracker starts a guest automatically. |
| &nbsp;&nbsp;↳ [Upgrade the installed controller](#upgrade-the-installed-controller) | You administer an existing VMNook host and need to upgrade the controller manually, with a rollback path. |
| [Start, shut down, inspect](#start-shut-down-inspect) | You need to check which VMs are active, start or resume a workspace, or shut one down for maintenance. |
| &nbsp;&nbsp;↳ [Set the running VM limit](#set-the-running-vm-limit) | You want to allow more or fewer VMs to run on one host. |
| &nbsp;&nbsp;↳ [Set the idle suspend timeout](#set-the-idle-suspend-timeout) | A VM stays running too long or suspends too soon after work finishes. |
| &nbsp;&nbsp;↳ [Force a VM to suspend](#force-a-vm-to-suspend) | The host has reached its limit on running VMs and you need to free capacity even if that interrupts active work. |
| &nbsp;&nbsp;↳ [Check whether Harness is busy](#check-whether-harness-is-busy) | A VM refuses to stop or suspend, and you need to tell whether Harness still has work or the activity probe is failing. |
| &nbsp;&nbsp;↳ [Interrupted turns and connection breaks](#interrupted-turns-and-connection-breaks) | The browser or Gateway lost its connection around submission, and you need to work out whether the turn ran before retrying. |
| [Open the Harness UI](#open-the-harness-ui) | You want to open a workspace from a browser on the LAN and need its Gateway URL or first-time Gateway setup. |
| &nbsp;&nbsp;↳ [Grant, reset or revoke browser access](#grant-reset-or-revoke-browser-access) | A member needs a Gateway account, has lost their password, or should no longer have access to the workspace. |
| &nbsp;&nbsp;↳ [Disable the web terminal or tool approvals](#disable-the-web-terminal-or-tool-approvals) | Change the defaults for new Gateways or disable access on an existing Gateway. |
| &nbsp;&nbsp;↳ [Owner SSH access](#owner-ssh-access) | You need a temporary SSH login to the guest. |
| &nbsp;&nbsp;↳ [Serial console access](#serial-console-access) | You need to log in to the guest from the host when SSH is unavailable. |
| &nbsp;&nbsp;↳ [Policy version and key rotation](#policy-version-and-key-rotation) | The VM reports policy drift or an obsolete snapshot after a host policy change, or you need to replace a direct provider key. |
| &nbsp;&nbsp;↳ [Recover an interrupted suspend](#recover-an-interrupted-suspend) | A crash left the VM stuck in a lifecycle transition or with an incomplete snapshot, and you need to boot from disk. |
| [Back up and restore VM disks](#back-up-and-restore-vm-disks) | You need a fresh VM disk backup before maintenance, or you want to copy it off the host and verify its freshness. |
| &nbsp;&nbsp;↳ [Copy backups to a NAS](#copy-backups-to-a-nas) | You want to store VM disk backups on a NAS and optionally copy them on a weekly schedule. |
| &nbsp;&nbsp;↳ [Restore](#restore) | You need to verify a backup in a scratch directory or recover a live workspace from a known good generation. |
| &nbsp;&nbsp;↳ [Owner alerts](#owner-alerts) | You want the owner to receive a webhook when a VM fails, activity probes repeatedly return `unknown`, or backups go stale. |
| [Shared folder](#shared-folder) | You need to make shared storage available to VMs and LAN clients or check why access failed. |
| &nbsp;&nbsp;↳ [Set up shared storage and LAN access](#set-up-shared-storage-and-lan-access) | You want to make the private and exchange shares available to VMs and computers on the LAN. |
| &nbsp;&nbsp;↳ [Troubleshoot shared folder access](#troubleshoot-shared-folder-access) | A guest cannot see its shared storage, or a LAN client cannot open the private or exchange share. |
| [Host model proxy](#host-model-proxy) | You want a workspace to send model requests through a host-managed proxy and keep the upstream credential on the host. |
| [Host DLP](#host-dlp) | You need to update a DLP policy, revoke model access or recover a protected host. |
| &nbsp;&nbsp;↳ [Update the DLP policy](#update-the-dlp-policy) | You need to change masking profiles, dictionary entries or VM bindings. |
| &nbsp;&nbsp;↳ [Revoke DLP access](#revoke-dlp-access) | One VM or the whole host should stop using the model. |
| &nbsp;&nbsp;↳ [Recover a protected host](#recover-a-protected-host) | The protected proxy does not start or forward requests, or a restored VM has no model access. |
| [Check how a VM reaches its model](#check-how-a-vm-reaches-its-model) | You need to tell whether a VM uses the host proxy, connects directly to a provider, or has no model route configured. |
| [Administer hosts from the adm VM](#administer-hosts-from-the-adm-vm) | You want to set up, connect, update, revoke or troubleshoot optional host administration. |
| &nbsp;&nbsp;↳ [Adopt an existing adm](#adopt-an-existing-adm) | An `adm` VM already exists, for example from an older prototype or another installation. |
| &nbsp;&nbsp;↳ [Connect another host](#connect-another-host) | You want one `adm` VM to manage a second server, or want to keep servers independent. |
| &nbsp;&nbsp;↳ [Add or disconnect a host](#add-or-disconnect-a-host) | You need to pair another node, replace a controller, or revoke a host connection. |
| &nbsp;&nbsp;↳ [Revoke administrative access](#revoke-administrative-access) | An operator should lose host approval or administration should be disabled. |
| &nbsp;&nbsp;↳ [Update admin components](#update-admin-components) | A new release is installed and the client, skill or command reference should match it. |
| &nbsp;&nbsp;↳ [Troubleshoot administration](#troubleshoot-administration) | `adm`, the model proxy, a paired host or an unknown operation result needs checking. |
| [Find an audit event](#find-an-audit-event) | You need to trace a recent Gateway or operator action for a specific VM in the host journal. |
| [Guest image build](#guest-image-build) | You need to build and verify a guest template bundle separately from the release installer. |
| &nbsp;&nbsp;↳ [Capture a template from a stopped VM](#capture-a-template-from-a-stopped-vm) | A VM already has the software and model profile you want to reuse in new workspaces. |
| [Update guest software, kernel and Firecracker](#update-guest-software-kernel-and-firecracker) | You need to update Node.js, Harness, the guest kernel or Firecracker on an existing workspace and keep a way to roll back. |
| [Limit Firecracker on the host](#limit-firecracker-on-the-host) | An older VM needs systemd resource limits and isolation, or you need to verify that its memory cap is enforced. |
| [Archive old Harness sessions offline](#archive-old-harness-sessions-offline) | Old Harness sessions are taking up space and you want to archive them while keeping a way to restore them. |

## Installation

> **When to use**
>
> You are setting up a new VMNook host or bringing an existing installation under the current controller.

Follow the [quick setup guide](quick-setup-guide.md) to prepare the host, install VMNook and verify the first workspace.

The installer accepts only HTTPS downloads and HTTPS redirects and ignores local curl configuration files. It checks the archive against the size and SHA-256 digest in the release manifest. Both files come from the same release. Use only a trusted release and installer. Keep local `--bundle-dir` assets under the same controls.

### VMNook CLI and movable slots

> **When to use**
>
> An existing VM still has a network slot assigned by the previous controller, or a slot change is stuck in `blocked`.

For a new host, use the [release installer](quick-setup-guide.md#1-install). When migrating an existing host from the previous controller, follow the [staged upgrade](#upgrade-the-installed-controller). Preserve host config and units, pause the watcher and Gateway, and finish any guest work before taking the VM offline.

To enroll an existing VM with a legacy network assignment, record its slot and class, then enroll it and convert the old assignment while browser access is paused. Resolve any active snapshot before enrollment. This example keeps slot 0:

```bash
sudo vmnook status demo
sudo vmnook enroll demo
sudo vmnook slot release demo
sudo vmnook slot assign 0 demo
sudo vmnook status demo
```

For an unassigned VM, skip release and choose a free slot. If a change leaves a slot blocked, fix the cause shown by `slot status` before retrying:

```bash
sudo vmnook slot status 0
sudo vmnook slot reconcile 0
```

### Remove a VM

> **When to use**
>
> A workspace has been decommissioned and you want to free its slot and permanently remove its local disk.

`destroy` permanently removes the guest disk, units, host policy and Gateway access. Backups and shared folders are kept. Verify any backup you need before removal. For an assigned VM, while it is idle:

```bash
sudo vmnook stop demo &&
sudo vmnook slot release demo &&
sudo vmnook destroy demo
```

If `stop` refuses, the chain leaves the slot and disk in place. Check `sudo vmnook status demo`.

- **Suspended** — To keep unsaved work, resume the VM and save it first. To discard the saved memory state, run `sudo vmnook stop demo --abandon-snapshot` separately and confirm. Then retry removal.
- **Request in flight** — Wait for it to finish and check the status again.
- **Uncertain request** — Check the Harness session for the result before running `sudo vmnook acknowledge demo`.

Skip slot release if the VM is unassigned. The CLI shows the disk path and asks for the VM name.

In `vmadm`, review the line and press Enter. Wait for the command's own prompt, verify the disk path and type the name in the same terminal. An empty or incorrect name cancels removal. If you see `Destroy cancelled`, check `sudo vmnook status demo` on the target. Stopping the VM and releasing the slot are separate changes and remain in effect. If the VM is stopped, has no active snapshot and has no slot, resume with only `sudo vmnook destroy demo` when you intend to delete the disk.

A new VM can reuse a deleted VM's name with a different class. Before creating a disk, VMNook checks for a lifecycle registration, Gateway accounts, configuration and unfinished setup for that name, even if the old policy is gone. If a previous removal was interrupted, verify that you still intend to remove the old VM and rerun `sudo vmnook destroy demo` with its exact name. This can finish removing a registration even when the disk and service files are already gone. For remaining Gateway access, review `sudo vmnook access list` and the matching files under `/etc/harness-gateway/`. A valid orphaned policy can be retired only after the account store and lifecycle registration have been checked. The new VM gets a fresh policy epoch.

If a previous attempt already created a disk and stopped at `policy mismatch`, the upgrade keeps that disk. Check `sudo vmnook status demo`, `sudo vmnook policy status demo` and `sudo vmnook access list --vm demo`. Verify the class, outbound rules and grants. Only for a stopped VM with the intended settings and no snapshots, run `sudo vmnook policy bump demo` followed by `sudo vmnook enroll demo`. For an interrupted administrator setup, substitute `adm` for `demo` and then rerun `sudo vmnook admin setup`.

### Reconcile the boot entry

> **When to use**
>
> The watcher or a configured Gateway no longer starts at boot, or Firecracker starts a guest automatically.

Run `install-vmnook-entry` with `/srv/ssd` mounted and at least one VM enrolled.

The command enables and starts the watcher (`vm-lifecycle.service`) and each configured Gateway. It disables autostart for the Firecracker guest and network units without stopping guests that are already running. Use `--dry-run` to preview the systemd actions, then run without it to apply them.

```bash
sudo vmnook host install-vmnook-entry --dry-run
sudo vmnook host install-vmnook-entry
findmnt --mountpoint /srv/ssd
systemctl is-active vm-lifecycle.service
sudo vmnook list
```

After a reboot, check that the watcher and configured Gateways are active and that the VMs are stopped. For example, the Gateway for `demo` is available after boot and starts the VM on the first authenticated visit.

### Upgrade the installed controller

On a host set up by the release installer, rerun the installer with the new release. It refreshes the active managed watcher, configured Gateways, and model proxy when they still run the old executable. A refresh keeps each service's startup setting and leaves inactive or masked services alone. On a first installation the watcher starts and is enabled at boot.

If a Gateway instance uses an `ExecStart` override to run a staged binary, reconcile that override before upgrading. On an existing release installation, the installer checks for overrides before replacing the installed binary and checks again before changing the shared systemd unit or restarting services.

Let active model requests and Gateway work finish before upgrading from an older release. Updated services give existing HTTP requests up to 60 seconds to drain. Gateway WebSocket clients may have to reconnect. If a replacement service fails to start, check its systemd journal, fix the error, and rerun the same installer. The installer remembers the service it needs to bring back up. Existing Firecracker guests continue running when the Firecracker executable stays the same.

The Gateway allows 10 seconds to read HTTP/1 request headers during normal operation and shutdown. This limit does not cover the request body or guest processing. If shutdown takes at least one second, the Gateway logs elapsed milliseconds and connection counts at the signal and at exit. These counts include connections that have not yet sent a complete request.

> **When to use**
>
> You administer an existing VMNook host and need to upgrade the controller manually, with a rollback path.

Schedule a maintenance window and place the verified ELF for the host architecture at `/root/vmnook-stage`. A suspended guest must first resume and shut down under its current controller. Wait for any backup or slot transaction to finish and run the read-only preflight.

Check free space on the SSD before upgrading. The rollback journal keeps both the old and migrated disks. Allow twice the allocated size of all guest disks plus the largest disk for temporary replacement, space for the new binaries and a 64 MiB reserve. Use `du -h /srv/ssd/vms/*/rootfs.ext4` to see allocated sizes and `df -h /srv/ssd` for free space. Preflight estimates these requirements again under lock before preparing the journal. If a failed migration reports a retained preparation directory, check for a mounted guest filesystem there before handling the directory.

```bash
sudo /root/vmnook-stage host install-vmnook-entry --upgrade --dry-run
sudo /root/vmnook-stage host install-vmnook-entry --upgrade
sudo vmnook list --json
sudo vmnook slot status --all --json
systemctl is-active vm-lifecycle.service
```

For a supported classless test VM, pass `--adopt-test NAME` to both upgrade commands. This retains the slot, assigns the test class with an empty egress allowlist, and migrates known historical units. The VM stays outside lifecycle enrollment. The rollback journal records the original files.

Inspect the configured Gateway and optional services before reopening access. If cutover is interrupted, rerun it from the same staged ELF. To restore the old controller and stopped guest disks, stop the test guests and run the rollback from the staged path.

```bash
sudo /root/vmnook-stage host install-vmnook-entry --upgrade --rollback
```

Keep the staged ELF and the private rollback journal at `/srv/ssd/.vmnook-upgrade` through acceptance. Rollback restores the guest disk contents from before cutover, discarding subsequent guest writes. Archive the rollback material securely before staging another upgrade.

## Start, shut down, inspect

> **When to use**
>
> You need to check which VMs are active, start or resume a workspace, or shut one down for maintenance.

```bash
sudo vmnook list
sudo vmnook status demo
sudo vmnook start demo
sudo vmnook stop demo
```

`start` resumes a valid snapshot when present. To intentionally boot from disk, run `sudo vmnook cold-boot demo`. This retires any active snapshot. Use `stop` for normal shutdown so the guest can flush its disk and shares while idle.

If normal stop is unavailable and the VM must be shut down, inspect its unit first. As a last resort, `sudo systemctl stop firecracker-demo.service` stops the process outside the guest's idle and flush checks. Unsaved work may be lost. Inspect lifecycle state afterward and use [recovery](#recover-an-interrupted-suspend) if the transition was interrupted.

Preview disk usage and snapshot retention with `sudo vmnook policy prune-snapshots demo --dry-run`. The report lists allocated bytes per generation and explains each decision. The preview reads live state without taking the lifecycle lock. Repeat it after an in-progress transition finishes.

VMNook waits for Firecracker to stop before pruning completed, inactive generations registered to the VM. For a suspended VM the active snapshot must pass the same checks as a restore, including current policy, backing files and configured memory size. If any check fails, VMNook preserves the older generations too.

Older generations saved before completion tracking qualify only if their manifest uses the supported format. It must identify this host, record five-field file stamps for the absolute paths of this VM's `firecracker.json` and `rootfs.ext4`, contain a valid policy digest and match the saved memory and state files. The VM's disk and policy may have changed since that earlier save. Unregistered directories and unverifiable saves stay on disk.

Normal stops and suspends apply this policy. The lifecycle watcher also retries cleanup for stopped or suspended VMs under idle management. After a scan finds no candidates, the watcher waits up to two minutes to check unchanged records again. Registry changes and interrupted cleanup bypass this delay. A start or resume skips cleanup. A waiting start takes priority before the watcher stops a paused VM and between generations.

Before removing files, VMNook records the directory and file identities in the pruning queue. On retry it checks all remaining files against that record. If the directory or a file changed, or an older queue recorded only the name, VMNook leaves the files in place. Review the reason in the preview before investigating the affected directory. Manage Firecracker through VMNook so lifecycle and systemd state reflect which process may be using the files.

Archived recovery generations in `obsolete/` require separate operator approval for disposal. The proposed policy keeps the newest recovery generation for each VM. After a successful cold boot and backup checksum verification, review generations older than 30 days by path and allocated size. Approve manual disposal only while the VM is stopped, the unit is inactive and no interrupted recovery references the generation.

### Set the running VM limit

```bash
sudo vmnook capacity
sudo vmnook capacity 5
```

The first command shows the current limit. The second saves a limit of five. Choose a value from 1 to 64 based on the host's resources. The limit applies immediately to VM starts and resumes, including from the Gateway. Running VMs keep their slots if you lower the limit.

If the limit blocks a cold boot, the suspended VM keeps its active snapshot. You can still resume it with `vmnook start` once a slot is free.

Before rolling back to a controller that only supports one or two running VMs, run `sudo vmnook capacity 2` with the current controller.

### Set the idle suspend timeout

> **When to use**
>
> A VM stays running too long or suspends too soon after work finishes.

New enrollments default to a 15-second probe interval and one minute of confirmed idle time. The watcher starts the countdown at the first idle probe and checks the guest and request queue again before sleep. An inconclusive probe keeps the VM running. Existing VMs keep their timeout and probe interval, including on re-enrollment.

Check the configured timeout with `sudo vmnook idle get demo` and the remaining time with `sudo vmnook status demo`. To set a one-minute timeout on an existing VM while keeping its probe interval, run

```bash
sudo vmnook idle set demo --after 1m
```

To verify automatic suspend, leave the running VM idle for the configured interval after the first idle probe. Allow time for the final check, then run `sudo vmnook status demo` and check that its state is `suspended`.

### Force a VM to suspend

> **When to use**
>
> The host has reached its limit on running VMs and you need to free capacity even if that interrupts active work.

From the Harness chat, use [`/force-suspend confirm` to suspend the VM assigned to your Gateway account](lan-gateway.md#suspend-your-vm-from-harness).

If start reports the runtime limit, use `vmnook list` to see which VMs are active. If one is idle, use `sudo vmnook suspend NAME`. To allow interruption of active work, run:

```bash
sudo vmnook force-suspend --below-priority 20
```

This suspends the lowest-priority eligible running VM with priority strictly below 20. To change how many VMs can run, use [`vmnook capacity`](#set-the-running-vm-limit). Set per-VM `priority` in `/etc/vm-lifecycle.json`. Higher values have precedence. The enrollment defaults are 30 for member, 20 for test and 10 for service. Restart the watcher and the affected Gateways after editing priorities manually.

### Check whether Harness is busy

> **When to use**
>
> A VM refuses to stop or suspend, and you need to tell whether Harness still has work or the activity probe is failing.

```bash
sudo vmnook status demo
sudo vmnook health
sudo journalctl -u vm-lifecycle.service -n 40 --no-pager
```

- **`sudo vmnook status demo`** shows the state of this VM. Check `Last probe` and its age. A recent `busy` means the probe found activity, `idle` means it found none at that time, and `unknown` means it could not determine activity. Also check `Queued work` for a nonzero count and `Request` for an unresolved request such as `uncertain`. Either can block sleep even after an idle probe.
- **`sudo vmnook health`** summarizes the last recorded probes across managed VMs. Find the `demo` row and check `HEALTH` for `unknown-probe` and `LAST PROBE` for the result and age. Compare it with other running VMs to see whether the issue appears on more than one VM.
- **`sudo journalctl -u vm-lifecycle.service -n 40 --no-pager`** prints the latest 40 journal entries for the watcher service directly to the terminal. Look for `probe demo:` lines and compare the results over time. In a line such as `probe demo: unknown 15.01/15s sessions=? (100%)`, `15.01/15s` is the elapsed time against the configured probe budget. Also look for `consecutive unknown probes` warnings and `Lifecycle config reload failed` errors.

An idle browser tab or a user web terminal waiting at the default Bash prompt can stay open while the VM sleeps. Commands, background jobs, agent terminals, tracked owner SSH sessions, pending input and running turns keep the VM awake. Typing or pasting resets the automatic sleep timer. Input registered during the final filesystem flush cancels automatic sleep. Once the controller has committed to stopping, reconnect and check the terminal before retyping anything. The Gateway never replays input into another guest process.

If probes repeatedly report `unknown` only with an open terminal, check the guest helper and Harness versions. DSH launches interactive Bash with `--rcfile /tmp/dsh-shell-XXXXXX/bashrc -i`. Its private `state` file records the shell PID, prompt sequence and activity. A missing or unreadable record, an unexpected format or an uncertain shell state prevents sleep and counts toward the health warning. Other processes, including nested shells, count as busy.

For repeated `unknown` results, check Harness and guest connectivity. With an idle shell open, the probe requests session state and the terminal list in parallel for up to four sessions at a time. All requests share one deadline. If probes in a large workspace repeatedly approach or exceed their budget, review `probe_budget_seconds` and `probe_interval_seconds` in the VM's host config. See the [activity checks](testing.md#4-lifecycle-acceptance-on-lifecycle-test) for probe diagnostics.

### Interrupted turns and connection breaks

> **When to use**
>
> The browser or Gateway lost its connection around submission, and you need to work out whether the turn ran before retrying.

| Symptom | Action |
| --- | --- |
| 503 with “Running VM limit reached” after submission | The Gateway did not send the request. Retry when a slot is free. |
| 503 while waking | If the progress page stops refreshing, check `State` and `Power` and look for recent errors in the Gateway and Firecracker journals.<br><br>`sudo vmnook status demo`<br>`sudo journalctl -u harness-gateway@demo.service -n 40 --no-pager`<br>`sudo journalctl -u firecracker-demo.service -n 40 --no-pager`<br><br>Retry once the VM is available. |
| Browser closed after submission | Reopen the Harness session and check the transcript. A submitted turn can still finish. If the outcome is unclear, check `Request` and `Queued work`.<br><br>`sudo vmnook status demo` |
| 502 after submission, 409 due to an earlier request, or `Request: uncertain` | Check `Request` and look for Gateway errors around submission.<br><br>`sudo vmnook status demo`<br>`sudo journalctl -u harness-gateway@demo.service -n 40 --no-pager`<br><br>Check the Harness transcript, tool activity and side effects. If the request is still `uncertain`, acknowledge it after those checks.<br><br>`sudo vmnook acknowledge demo`<br><br>Resend only if you confirm the turn did not run. |
| Provider error appears in the session | Check `Model`.<br><br>`sudo vmnook status demo`<br><br>If the VM uses the host proxy, check the allowlist and proxy journal.<br><br>`sudo vmnook model policy --vm demo`<br>`sudo journalctl -u vmnook-model-proxy.service -n 50 --no-pager`<br><br>For direct access, check the route, credential and quota with the provider. Retry after fixing the cause. |

An unresolved request survives a guest crash and restart. Start the VM to inspect the session if needed. Acknowledgement requires a terminal and never replays the turn. Stop and suspend can be refused while a request is unresolved.

## Open the Harness UI

> **When to use**
>
> You want to find the shared sign-in page, open a workspace directly, or set up its Gateway.

To find the shared sign-in URL, read the latest portal startup entry from this boot.

```bash
sudo journalctl -u vmnook-gateway-portal.service -b --no-pager -o cat --grep='Gateway sign-in URL:' -n 1
```

Open the reported URL and enter your Gateway username and password. If you have multiple workspaces, select one to open in a new tab. [Shared sign-in setup](lan-gateway.md#shared-sign-in-on-one-host)

To find the direct Gateway URL for one VM, check its status.

```bash
sudo vmnook status demo
```

Open the reported Gateway URL from the LAN. If no URL is configured, follow [Gateway setup](vmnook-cli.md#gateway-setup) with the VM stopped. Trust the host's public certificate if setup generated a self-signed one.

### Grant, reset or revoke browser access

> **When to use**
>
> A member needs a Gateway account, has lost their password, or should no longer have access to the workspace.

Use separate Gateway accounts for members. Choose the command for the task at hand.

**List accounts.** Show the Gateway accounts assigned to `demo` and their origins.

```bash
sudo vmnook access list --vm demo
```

**Grant access.** If `demo-helper` exists, this adds `demo` to that account. For a new login, set the password at the prompt. The VM must be stopped, with a configured Gateway and matching policy.

```bash
sudo vmnook access grant demo-helper --vm demo
```

**Reset a password.** Set a new password for `demo-helper` at the prompt. The member must sign in again on every assigned VM.

```bash
sudo vmnook access reset-password demo-helper
```

**Revoke access.** Remove access to `demo` only. Omit `--vm demo` to revoke every grant for this login on the host. The last removal deletes the account. Existing sessions lose access at the next authorization check.

```bash
sudo vmnook access revoke demo-helper --vm demo
```

**Check access configuration.** Validate the Gateway configuration, accounts, session key and enrollment. The command exits with status `3` if a check fails.

```bash
sudo vmnook access check
```

After revoke on a running VM, stop it and record pending policy with `sudo vmnook policy bump demo`. If policy is missing, use `policy init` on the stopped VM after confirming the account store is intact.

### Disable the web terminal or tool approvals

The first account on a new Gateway gets the web terminal, the Files panel and manual tool approvals (**Allow once** and **Reject**) by default.

**New Gateways.** In `/etc/vm-lifecycle.json`, set `terminal`, `tool_approvals` or both to `false` inside `gateway_defaults`. See the [host configuration example](lan-gateway.md#web-terminal-access).

**Existing Gateway.** Edit `/etc/harness-gateway/demo.json`.

- To disable the web terminal and Files panel, remove `terminal_user`. If `approval_user` is missing and you want to keep tool approvals, first copy the terminal username to `approval_user`.
- To disable **Allow once** and **Reject**, set `"approval_user": null`.

Check the config and restart the Gateway.

```bash
sudo vmnook access check && sudo systemctl restart harness-gateway@demo.service
```

### Owner SSH access

> **When to use**
>
> You need a temporary SSH login to the guest.

**Generate a key.** On the VMNook host, create a separate Ed25519 key pair for temporary access. Use a new filename if `workspace-admin` already exists.

```bash
ssh-keygen -t ed25519 -f ./workspace-admin
```

**Authorize the public key.** The VM must be stopped and have no active snapshot. Pass the `.pub` file to VMNook and keep the private key for the SSH client.

```bash
sudo vmnook ssh authorize demo --key ./workspace-admin.pub
```

**Start the VM.** It needs an assigned network slot.

```bash
sudo vmnook start demo
```

**Find the guest IP.** Look for `Guest IP` in the output.

```bash
sudo vmnook status demo
```

**Connect over SSH.** From the host, connect as `demo` with the private key. Replace `172.16.0.2` with the reported guest IP. The example uses the default VMNook host-key file.

```bash
sudo ssh -i ./workspace-admin -o IdentitiesOnly=yes -o HostKeyAlias=vmnook-demo \
  -o UserKnownHostsFile=/etc/vm-lifecycle/known_hosts -o StrictHostKeyChecking=yes demo@172.16.0.2
```

**Stop the VM.** Log out of the guest SSH session first, then run this on the host.

```bash
sudo vmnook stop demo
```

**Revoke the public key.** Run this once the VM is stopped.

```bash
sudo vmnook ssh revoke demo --key ./workspace-admin.pub
```

### Serial console access

> **When to use**
>
> You need to log in to the guest from the host when SSH is unavailable.

The console attaches to a running VM. To log in as `demo`, use the guest Linux password set at creation with `vmnook create --guest-password` or later with `guest-password set`. SSH still requires a key.

**Set the password on an existing VM.** Stop the VM and retire any active snapshot before running this command. It prompts for the new password twice.

```bash
sudo vmnook guest-password set demo
```

**Start the VM.** If the VM is already running and has a guest password, go straight to the console.

```bash
sudo vmnook start demo
```

**Open the serial console.** Log in as `demo` and detach with Ctrl-].

```bash
sudo vmnook console demo
```

Firecracker logs can appear alongside the guest shell prompt. Periodic `GET /` and `200 OK` lines come from the VMNook watcher checking the VM's state. If a log line interrupts the prompt, press Enter to redraw it.

### Policy version and key rotation

> **When to use**
>
> The VM reports policy drift or an obsolete snapshot after a host policy change, or you need to replace a direct provider key.

The VM's host policy records its class (`member`, `test` or `service`), its allowed outbound connections (`egress` in `vm.json`), and the list of Gateway users who can access it. VMNook hashes these settings together with the policy version (`key epoch`) to produce the policy digest, a SHA-256 fingerprint.

The current digest changes when the VM class changes, an outbound rule is added or removed, or a Gateway user gains or loses access to the VM. For example, switching from direct DeepSeek access to the host model proxy changes the outbound rules. If the stored digest still reflects the old rules, VMNook reports `policy mismatch`. Running `policy bump` records a new digest with a new key epoch.

**Inspect policy and snapshots.** Compare `stored digest` with `current digest`. A mismatch means the host policy differs from the recorded version. The snapshot list shows which snapshot is active and whether it is usable.

```bash
sudo vmnook policy status demo
```

**Check whether the policy and active snapshot are usable.** The command exits with status `3` on policy drift or an incomplete or obsolete active snapshot. Read the message for the next step.

```bash
sudo vmnook policy check demo
```

**Record an approved policy change.** Run this only after reviewing the mismatch and confirming the host change was intentional. The VM must be stopped or suspended with its Firecracker unit inactive. Snapshots recorded under the previous policy can become obsolete.

```bash
sudo vmnook policy bump demo
```

**Boot from disk if the active snapshot is obsolete.** This retires the active snapshot and starts the VM without restoring its saved memory.

```bash
sudo vmnook cold-boot demo
```

To rotate a direct model key, pause member access during maintenance.

**Stop a running VM.** Wait for it to be idle so it can flush the guest disk and shared folders before powering down.

```bash
sudo vmnook stop demo
```

**Retire the active snapshot of a suspended VM.** Use this in place of ordinary stop if the VM is suspended. The command asks for confirmation. Work held only in saved memory will be lost.

```bash
sudo vmnook stop demo --abandon-snapshot
```

**Replace the provider key.** On the stopped, enrolled VM, set a new DeepSeek key for direct provider access. Enter the key at the prompt. Add `--allow-ip` only if you need to configure new approved provider addresses.

```bash
sudo vmnook model set demo --provider deepseek --replace-key
```

**Start the VM.** Boot with the updated model profile and credential.

```bash
sudo vmnook start demo
```

Revoke the old key at the provider and verify a new request in Harness.

### Recover an interrupted suspend

> **When to use**
>
> A crash left the VM stuck in a lifecycle transition or with an incomplete snapshot, and you need to boot from disk.

After a crash during suspend or resume, Firecracker can be stopped while VMNook still records a transition such as `saving` or `resuming`. An active snapshot can also be marked `incomplete` if the save did not finish or files are missing. Use `policy recover` once Firecracker has stopped and either symptom is present. If the VM is already `suspended` and its active snapshot is `obsolete` because it no longer matches policy or its recorded files, go straight to the cold-boot step once the current policy matches.

**Inspect the VM.** Check `State` for a transition that did not finish and `Snapshot` for an `incomplete` or `obsolete` active snapshot.

```bash
sudo vmnook status demo
```

**Confirm Firecracker has stopped.** Check the systemd unit directly, since VMNook's recorded lifecycle state can be stale after a crash. Continue only if `MainPID=0` and `ActiveState` is `inactive` or `failed`.

```bash
sudo systemctl show -p ActiveState -p MainPID firecracker-demo.service
```

**Check the policy and active snapshot.** When the policy matches, `policy check` suggests recovery followed by a cold boot for an `incomplete` snapshot, or a cold boot for an `obsolete` snapshot. If it reports policy drift, review the cause first.

```bash
sudo vmnook policy check demo
```

**Recover the lifecycle state.** This clears the interrupted transition, moves any remaining recorded snapshot files to `obsolete` and leaves the VM in `stopped`. Check for `recovered to stopped` and the list of preserved snapshots.

```bash
sudo vmnook policy recover demo
```

**Boot from the guest disk.** This starts a fresh VM process using the existing disk. Work that was only in guest memory may be lost. If disk integrity is in doubt, verify a backup before booting.

```bash
sudo vmnook cold-boot demo
```

If cold boot reports policy drift, review the cause before updating policy. If the policy file is corrupt, preserve it in a root-only directory while the VM and its entry services are stopped.

**Initialize missing policy.** With valid VM metadata and the original Gateway user store present, this records the current policy under a new key epoch. Treat old snapshot memory as obsolete under the new epoch.

```bash
sudo vmnook policy init demo
```

## Back up and restore VM disks

> **When to use**
>
> You need a fresh VM disk backup before maintenance, or you want to copy it off the host and verify its freshness.

New VM units queue a background disk backup after stop or suspend. During the disk copy, the hook checks for a pending start or resume between 16 MiB blocks. If a Gateway, CLI or RPC request is waiting, the hook releases the VM, discards the partial copy and waits for the start to finish. Existing generations stay intact.

If the VM starts, the hook logs `wake requested, backup deferred`. The next stop or suspend checks again. Repeated quick restarts can leave a VM without a recent backup. If the start fails or is cancelled and the VM remains stopped or suspended, the same hook rechecks VM identity, power state and backup age. It restarts a due copy from the beginning. An unsafe or unconfirmed power state still blocks the backup.

Use `vmnook backup create` when you need a fresh copy. A start waits for a manual backup to finish. Keep the guest disk, host credentials and shared storage in separate backup plans. For recovery on another host, save the protected `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle/` and `/etc/harness-gateway/` state, plus any proxy configuration, certificates and Firecracker and guest kernel files.

**Stop the VM.** Wait for the guest to be idle so it can flush the disk and shares before shutdown.

```bash
sudo vmnook stop demo
```

**Create and pin a backup.** Save the stopped VM's disk to the local store. The label `before-update` helps you find the generation later, and `--pin` protects it from automatic pruning.

```bash
sudo vmnook backup create demo --name before-update --pin
```

**Find the backup generation.** Check the list for the `before-update` label, generation ID and pin.

```bash
sudo vmnook backup list demo
```

**Check local backup freshness.** Status checks metadata checksums and disk chunk sizes for the newest generation with a valid manifest. For a full local checksum pass, use `sudo vmnook versions demo --preflight --verify-backup`.

```bash
sudo vmnook backup status demo
```

**Check the external mount.** Verify that `/mnt/backup` is mounted before copying.

```bash
findmnt --mountpoint /mnt/backup
```

**Copy backups to the external store.** VMNook checks SHA-256 for each new copy before publishing it. If a generation fails validation, the job reports failure, continues copying healthy generations and skips pruning. Existing copies stay in place.

```bash
sudo vmnook backup copy demo --to /mnt/backup
```

**Check external backup freshness.** Check the latest copy on `/mnt/backup` against a 48-hour limit. Exit status `3` means the backup is overdue, missing, unavailable or invalid. If a generation is dated in the future, check the host clock. VMNook defers pruning when timestamps are out of order.

```bash
sudo vmnook backup status demo --from /mnt/backup --max-age-hours 48
```

**Set the automatic local backup interval.** The default is 24 hours. On stop or suspend, the hook checks the age of the latest local backup and skips the copy if it is younger than the configured interval. The next stop or suspend after the interval has elapsed triggers the next check. On a Rust installation, use this command to install or update the hook for `demo`. Replace `24` to choose a different interval.

```bash
sudo vmnook host install-vm-disk-backup --interval-hours 24 demo
```

### Copy backups to a NAS

> **When to use**
>
> You want to store VM disk backups on a NAS and optionally copy them on a weekly schedule.

VMNook copies completed local backup generations to a mounted filesystem. You can use Synology or another NAS that offers a compatible SMB 3 share. The built-in timer uses the historical `backup-to-synology` command and unit names and expects the NAS at `/mnt/synology-backup` regardless of vendor. For manual copies, `vmnook backup copy --to` takes any compatible mountpoint on a separate filesystem.

Use SMB for a file share. VMNook publishes backups with an atomic rename that refuses to replace an existing generation. The Linux NFS client rejects the flag that implements this operation. [Linux NFS rename implementation](https://codebrowser.dev/linux/linux/fs/nfs/dir.c.html#2769)

**Prepare the NAS.** In Synology DSM, enable SMB in **Control Panel → File Services → SMB** and make SMB3 available. In **Control Panel → Shared Folder**, create a dedicated share called `vm-backups`. Give a dedicated NAS user read/write access to that share. For another NAS, create the same kind of SMB share in its administration interface. [Synology SMB setup](https://kb.synology.com/en-global/DSM/help/SMBService/smbservice_smb_settings?version=7) · [Shared folder permissions](https://kb.synology.com/en-me/DSM/tutorial/How_to_manage_ACL_settings_on_your_Synology_NAS)

**Prepare the VMNook host.** Install the SMB mount helper on Debian, Ubuntu or Raspberry Pi OS and create the mountpoint.

```bash
sudo apt-get install cifs-utils
sudo install -d -m 0755 /mnt/synology-backup
```

Create a root-only credentials file, then open it in your editor. If the file already exists, edit it directly.

```bash
sudo install -m 0600 /dev/null /root/.vmnook-nas.credentials
sudoedit /root/.vmnook-nas.credentials
```

Enter the NAS account name and password in this format.

```ini
username=vmnook-backup
password=REPLACE_WITH_NAS_PASSWORD
```

Add the following entry to `/etc/fstab`. Replace `nas.example.lan` and `vm-backups` with the NAS address and share name.

```fstab
//nas.example.lan/vm-backups /mnt/synology-backup cifs credentials=/root/.vmnook-nas.credentials,vers=3.1.1,uid=0,gid=0,file_mode=0600,dir_mode=0700,_netdev,nofail 0 0
```

**Verify a real copy.** Reload the mount definitions and mount the share. Check that `findmnt` shows the expected SMB source. With a local backup of `demo` available, copy it and confirm the generation appears on the NAS.

```bash
sudo systemctl daemon-reload
sudo mount /mnt/synology-backup
findmnt --mountpoint /mnt/synology-backup
sudo vmnook backup copy demo --to /mnt/synology-backup
sudo vmnook backup list demo --from /mnt/synology-backup
```

**Configure the weekly copy.** The installer creates the systemd units. Create `/etc/default/backup-to-synology` yourself if it is missing, or edit the existing file.

```bash
sudo vmnook host install-backup-to-synology
sudoedit /etc/default/backup-to-synology
```

The file is a systemd environment file. Set `BACKUP_VMS` to a space-separated list of VM names in quotes, without an `export` prefix. For one VM, use `BACKUP_VMS="demo"`. For two, the whole file can be:

```ini
BACKUP_VMS="demo prompt-demo"
```

**Preview retention and enable the schedule.** Pass the same VM names to the preview. It prints the destination and current prune candidates. The weekly job keeps the five newest unpinned copies per VM plus pinned copies.

```bash
sudo vmnook host backup-to-synology --dry-run --dest /mnt/synology-backup demo prompt-demo
sudo systemctl enable --now backup-to-synology.timer
systemctl list-timers backup-to-synology.timer
```

The timer is scheduled for Sundays at 03:00 in the host's local time, with up to 30 minutes of random delay. Check the scheduled job's journal after it runs.

```bash
sudo journalctl -u backup-to-synology-timer.service -n 40 --no-pager
```

### Restore

> **When to use**
>
> You need to verify a backup in a scratch directory or recover a live workspace from a known good generation.

Start with a scratch restore to verify a generation. The destination must be absent and end in the VM name. It can be outside the live inventory. If you mounted the NAS using the previous section, use `/mnt/synology-backup` for `--from` in the examples below.

**Select a backup from the external store.** Find the generation labeled `before-update`. Use the generation ID if several backups share the label.

```bash
sudo vmnook backup list demo --from /mnt/backup
```

**Restore a scratch copy.** Restore the selected disk and metadata to `/srv/restore/demo` for inspection, without installing live systemd units.

Use this to test the actual backup before moving the working VM aside. A generation can appear in `backup list` even if one of its disk chunks is missing or damaged. During the scratch restore, VMNook checks the sizes and SHA-256 checksums of the stored disk chunks, verifies the archived configuration files against the manifest and reconstructs `rootfs.ext4`. Both scratch and live restores require the archived VM name to match, a Firecracker root drive, and a stopped lifecycle record with no active memory snapshot. If one of these checks fails, leave the original disk in place and verify another generation. Check that Linux boots, Harness opens and shared folders are accessible after starting the restored VM.

```bash
sudo vmnook backup restore demo --name before-update \
  --from /mnt/backup --to /srv/restore/demo --scratch
```

For live recovery on the same host, pause the VM's Gateway and watcher to prevent wake. Stop the VM and retire any active snapshot first. Keep its old directory in a root-only location outside the live inventory. This example assumes matching systemd units and a backup from a managed VM. Use a free slot after restoring. A proxy route tied to a guest IP must use the same slot or be reconfigured before opening member access.

On a [DLP host](model-dlp.md#update-revoke-and-recover), live restore clears network access and the proxy registration. Assigning a slot issues a new token and assignment generation, even if you reuse the old slot. The restored VM has no model access until you bind this generation. Keep the Gateway and watcher paused through this check.

The commands below prepare the live restore. Each runs only after the previous one succeeds.

1. `systemctl stop` pauses the Gateway for `demo` and the host watcher to prevent a wake during recovery.
2. `vmnook stop` shuts down the idle guest and flushes its disk and shares.
3. `vmnook slot release` frees the network slot held by the old VM.
4. `install -d -m 0700` creates the root-only recovery directory.
5. `test ! -e` checks that the destination for the old VM directory is available.
6. `mv -T` moves the old VM directory out of the live inventory while keeping it available for fallback. The destination is treated as the new directory path.

```bash
sudo systemctl stop harness-gateway@demo.service vm-lifecycle.service &&
sudo vmnook stop demo &&
sudo vmnook slot release demo &&
sudo install -d -m 0700 /srv/ssd/recovery &&
sudo test ! -e /srv/ssd/recovery/demo-before-restore &&
  sudo mv -T -- /srv/ssd/vms/demo /srv/ssd/recovery/demo-before-restore
```

If `demo` is already unassigned, omit `slot release`. Continue only after the old directory has been moved successfully.

Then restore the disk. If the restore refuses conflicting units, compare the current units with those in the scratch restore and preserve the original files before choosing which set to use.

1. `backup restore` restores the generation labeled `before-update` from the external store into the live inventory.
2. `policy bump` records the restored VM's current host policy under a new epoch.
3. `enroll` renews lifecycle enrollment and the managed SSH configuration for the restored VM.
4. `slot assign` assigns free slot 0 to `demo`. Substitute the free slot you selected.
5. On a DLP host, read `assignment_generation` from `vmnook status demo --json`. Have the operator verify the intended profile and [apply the new binding](model-dlp.md#activate-and-verify) at a higher policy revision. A stale binding fails the policy check.
6. `cold-boot` starts the VM from the restored disk without loading saved memory.
7. After verification, `systemctl start` brings the host watcher and the VM's Gateway back online.

```bash
sudo vmnook backup restore demo --name before-update \
  --from /mnt/backup --to /srv/ssd/vms/demo &&
sudo vmnook policy bump demo &&
sudo vmnook enroll demo &&
sudo vmnook slot assign 0 demo
```

Once assignment succeeds, complete the DLP step if applicable. Boot the guest and verify the restored history, model route and available shared folders before reopening access. On a protected host, confirm the expected profile in `status` and check a synthetic allowed and blocked request.

```bash
sudo vmnook cold-boot demo
```

After the checks pass, resume normal operation.

```bash
sudo systemctl start vm-lifecycle.service harness-gateway@demo.service
```

Keep the preserved disk until the restored workspace passes checks.

### Owner alerts

> **When to use**
>
> You want the owner to receive a webhook when a VM fails, activity probes repeatedly return `unknown`, or backups go stale.

The alert timer sends an HTTP POST with a JSON body when a VM fails, activity probes repeatedly return `unknown`, or backups are stale, missing or invalid. For `backup-local-invalid` or `backup-external-invalid`, run `backup status` against the affected store. Start by choosing an HTTP receiver that accepts this payload and returns a `2xx` response. For Synology, follow the Web Station example below. The release installer puts the [configuration example](../scripts/vmnook-alerts.json.example) on the VMNook host.

**Create the initial alert configuration.** On a first setup, run this from any directory on the VMNook host. It copies the installed example to `/etc` with mode `0600`. On an already configured host, edit the existing file.

```bash
sudo install -m 0600 /usr/local/lib/vmnook/vmnook-alerts.json.example /etc/vmnook-alerts.json
```

If an older installation has neither the bundled example nor an existing configuration, create an empty root-only file with `sudo install -m 0600 /dev/null /etc/vmnook-alerts.json` and use the JSON example below.

**Edit the alert settings.** Keep `schema` set to `1`. Change `url` and `recipient`, then review the backup paths and time limits for your host.

```bash
sudoedit /etc/vmnook-alerts.json
```

| Field | What to set |
| --- | --- |
| `url` | Full HTTP or HTTPS endpoint, including its path. For the Synology example below, use `http://nas.example.lan:18080/alert.php` with your NAS address. VMNook sends the request directly to this URL and expects a `2xx` response. |
| `recipient` | A non-empty label such as `vm-operator`. VMNook includes it in the JSON so the receiver can identify the intended recipient. |
| `timeout_seconds` | How long to wait for the webhook response. The default is 5 seconds. |
| `local_store`, `local_max_age_hours` | Local backup store and maximum age. Defaults are `/srv/ssd/backups` and 26 hours. |
| `external_store`, `external_max_age_hours` | External backup store and maximum age. If you mounted the NAS using the weekly copy example, use `/mnt/synology-backup`. The default limit is 192 hours (8 days). Omit `external_store` or set it to `null` if you only want local backup alerts. |

This example sends alerts to the Synology receiver and checks local backups. Replace `nas.example.lan` with the NAS address.

```json
{
  "schema": 1,
  "recipient": "vm-operator",
  "url": "http://nas.example.lan:18080/alert.php",
  "external_store": null
}
```

**Install the alert units.** Install the systemd service and timer for periodic checks.

```bash
sudo vmnook host install-vmnook-alerts
```

**Run an alert check now.** Start the one-shot service to evaluate current conditions and deliver any alert that is due.

```bash
sudo systemctl start vmnook-alerts.service
```

**Inspect the alert service journal.** Read the latest 30 entries directly in the terminal and look for check or delivery errors.

```bash
sudo journalctl -u vmnook-alerts.service -n 30 --no-pager
```

**Check alert state.** Inspect the current state recorded by the alert service.

```bash
sudo vmnook host vmnook-alerts status
```

**Activate the alert timer.** Start periodic checks now and enable the schedule for future host boots.

```bash
sudo systemctl enable --now vmnook-alerts.timer
```

Before relying on alerts, confirm an actual notification at the intended receiver. A check with no new incident can report zero deliveries even when the receiver works.

**Local receiver used in testing.** The acceptance rehearsal used `vmnook-alert-sink.service` on the VMNook host with `url` set to `http://127.0.0.1:18080/alert`. The receiver appended JSON records to `/var/log/vmnook-alerts.jsonl`. The rehearsal delivered ten alerts and suppressed duplicate deliveries on the next check. To reproduce the local setup, start the sink after installing the alert units and use the loopback URL in the configuration.

```bash
sudo systemctl start vmnook-alert-sink.service
```

#### Synology Web Station receiver

This example stores alerts on the NAS as JSON Lines. In DSM Package Center, install **Web Station** and a supported PHP package. In **Web Station → Web Service**, create a native script language website with a PHP profile and `web/vmnook-alerts` as its document root. In **Web Portal**, create a port-based portal on HTTP port `18080` for that service. Configure the DSM firewall to allow that port from the VMNook host's LAN IP. [Web Station setup](https://kb.synology.com/en-global/DSM/tutorial/How_to_host_a_website_on_Synology_NAS) · [Web Service Portal settings](https://kb.synology.com/en-us/DSM/help/WebStation/application_webserv_virtualhost?version=7)

In DSM, create a separate shared folder for the log, such as `/volume1/vmnook-alert-data`, outside the web document root. Give the Web Station `http` group write access to this directory and keep it private to the receiver and its administrators. If the PHP profile restricts filesystem access with `open_basedir`, include this directory along with the document root. [PHP profile settings](https://kb.synology.com/en-global/DSM/help/WebStation/application_webserv_php)

Save this as `alert.php` in the document root. Replace the log path if your shared folder is on a different volume.

```php
<?php
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    exit;
}

$body = file_get_contents('php://input', false, null, 0, 65537);
if ($body === false || strlen($body) > 65536) {
    http_response_code($body === false ? 400 : 413);
    exit;
}
$alert = json_decode($body);
if (!is_object($alert)) {
    http_response_code(400);
    exit;
}

$line = json_encode($alert);
if ($line === false) {
    http_response_code(400);
    exit;
}
$line .= "\n";
$log = '/volume1/vmnook-alert-data/alerts.jsonl';
$written = @file_put_contents($log, $line, FILE_APPEND | LOCK_EX);
http_response_code($written === strlen($line) ? 204 : 500);
```

From the VMNook host, test the receiver before starting the timer. Replace `nas.example.lan` with the NAS address. Expect HTTP `204` and a test entry in `alerts.jsonl`. Then use the same endpoint in `/etc/vmnook-alerts.json`.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Content-Type: application/json' \
  --data '{"schema":1,"recipient":"vm-operator","vm":"demo","reasons":["receiver-test"]}' \
  http://nas.example.lan:18080/alert.php
```

## Shared folder

> **When to use**
>
> You need to make shared storage available to VMs and LAN clients or check why access failed.

Member VMs access their private folder and the exchange over NFS. Computers on the LAN access the same shares through Samba (SMB). See the [share permissions](permissions.md#4-shared-folder-layout).

### Set up shared storage and LAN access

> **When to use**
>
> You want to make the private and exchange shares available to VMs and computers on the LAN.

Assign a network slot to each `member` VM that needs shared storage. VMNook updates the NFS exports when the slot changes. Inside a running member VM, the private folder is at `/mnt/storage` and the exchange is at `/mnt/exchange`. [Assign a network slot](vmnook-cli.md#network-slots)

For SMB access from the LAN, set `LAN_CIDR` to the subnet of the clients that should have access. For example, `192.168.1.0/24` covers addresses on the `192.168.1.x` network. Replace the example subnet with your own.

```bash
LAN_CIDR=192.168.1.0/24
```

In the same shell, pass the full list of VM names that should have shares, separated by spaces. The setup command updates Samba's host access settings and prompts for a separate password for each new SMB account. Existing accounts keep their passwords.

```bash
sudo env MEMBERS="demo prompt-demo" LAN_NET="${LAN_CIDR:?set the approved LAN subnet}" \
  vmnook host smb-share
```

**Change an SMB password.** Run this on the VMNook host and enter the new password at the prompt. For the other account, replace `demo` with `prompt-demo`.

```bash
sudo smbpasswd demo
```

**Connect from another computer.** The examples use `192.0.2.10` as a placeholder. Replace it with the VMNook host's LAN IP. Sign in as `demo` with the SMB password set during Samba setup.

| Client         | How to connect                                                                                                                                                                                                                                                                      | Private share             | Exchange share                |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | ----------------------------- |
| macOS          | In Finder, choose **Go → Connect to Server** (⌘K), enter the address and choose **Registered User** when prompted. [Apple Finder guide](https://support.apple.com/en-gb/guide/mac-help/mchlp1660/mac)                                                                               | `smb://192.0.2.10/demo` | `smb://192.0.2.10/exchange` |
| Windows        | Open **File Explorer**, paste the path into the address bar and press Enter. Enter the SMB account credentials when prompted. [Microsoft file sharing guide](https://support.microsoft.com/en-us/windows/experience/connectivity-networking/file-sharing-over-a-network-in-windows) | `\\192.0.2.10\demo`     | `\\192.0.2.10\exchange`     |
| Ubuntu Desktop | Open **Files → Other Locations**, enter the address in **Connect to Server** and choose **Registered User** when prompted. [Ubuntu Files guide](https://help.ubuntu.com/stable/ubuntu-help/nautilus-connect.html.en)                                                                | `smb://192.0.2.10/demo` | `smb://192.0.2.10/exchange` |

Verify each member's private share from its own account and VM.

### Troubleshoot shared folder access

> **When to use**
>
> A guest cannot see its shared storage, or a LAN client cannot open the private or exchange share.

**If a guest cannot see its folders**, run the NFS check on the VMNook host. Look for failures in the storage mount, NFS service, TCP port 2049 or expected exports.

```bash
sudo vmnook health --nfs
```

If the host check passes, use `sudo vmnook status demo` on the host to confirm the VM is a `member` and has an assigned slot. Check the two mountpoints inside the guest:

```bash
findmnt --mountpoint /mnt/storage
findmnt --mountpoint /mnt/exchange
```

**If a LAN client cannot open a share**, verify the host address and the SMB account from the setup section. On the host, check that Samba is active and that the effective configuration includes the requested share and permits the client's subnet.

```bash
systemctl is-active smbd.service
sudo testparm -s
```

## Host model proxy

> **When to use**
>
> You want a workspace to send model requests through a host-managed proxy and keep the upstream credential on the host.

Use [automatic setup](model-proxy.md#enable-automatic-setup) to activate the proxy and configure new VMs at slot assignment. For a VM that already exists, use the [attach or detach command](model-proxy.md#add-a-vm-to-an-existing-proxy).

See [Change the upstream provider](model-proxy.md#change-the-upstream-provider) to point the proxy directly at DeepSeek, and [Stop or disable the proxy](model-proxy.md#stop-or-disable-the-proxy) for the service controls.

Use `sudo vmnook model policy --vm demo` to inspect any explicit host model policy. See the [CLI reference](vmnook-cli.md#services-and-reports) for usage reports.

## Host DLP

> **When to use**
>
> You need to update a DLP policy on a protected host, revoke model access, or recover the protected proxy after a failure or restore.

Host DLP is a host-wide mode described in [Filter model requests on the host](model-dlp.md). Every VM class, including the administrative VM, uses the managed proxy and a policy binding; direct provider access, internet grants, detaching and provider switches are refused.

Policy changes use a root-owned candidate file and a monotonically increasing `revision`. Keep the candidate at `/etc/vmnook-dlp-candidate.json`. VMNook installs the active policy at `/etc/vmnook-model-proxy-managed/dlp.json` and keeps the requirement marker `/etc/vmnook-dlp.required`.

Applying a policy without `--check` stops the proxy, replaces the policy and starts it again. All active model streams on every VM are interrupted, even when the policy bytes are identical. Apply updates and revocations when no model requests are active.

### Update the DLP policy

> **When to use**
>
> You need to change masking profiles, plain-text mask sources, dictionary entries or VM bindings.

Edit `/etc/vmnook-dlp-candidate.json`, raise `revision` when any byte changes, and keep the file root-owned with mode `0600`. Validate and apply the policy, then check the service and a VM binding:

```bash
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json --check
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy-managed/config.json --require-dlp --check
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
systemctl is-active vmnook-model-proxy.service
```

Expect `dlp.state` to be `bound` for a bound VM and `dlp.revision` to match the candidate. If the check reports `Increase the DLP policy revision when changing rules`, raise `revision`; a changed policy cannot reuse the same or a lower revision. Other check failures, such as a stale binding, the wrong provider or an unfinished network change, require fixing that condition first. To roll back rules, copy the reviewed earlier rules into a candidate with a higher revision. Reinstalling identical bytes leaves the policy unchanged, but the apply still restarts the proxy and interrupts active streams.

### Revoke DLP access

> **When to use**
>
> One VM should no longer use the model, or the whole host should stop sending model requests.

Remove the VM entry from `bindings` in `/etc/vmnook-dlp-candidate.json`, increase `revision`, then validate and apply the policy. Applying the policy stops and restarts the proxy, interrupting active model streams on every VM on the host, not only the revoked VM. Let other VMs finish active requests first.

```bash
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json --check
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
```

Expect `dlp.state` to be `unassigned` with no profile. New model requests from the VM are refused. Slot changes also rotate the assignment and token; remove or replace a stale binding the same way.

To stop model traffic for the whole host while keeping the DLP restrictions and registrations:

```bash
sudo vmnook model proxy disable
```

Restore the protected proxy with:

```bash
sudo vmnook model proxy enable
```

Direct provider access, detaching, provider switches and internet grants stay disabled.

### Recover a protected host

> **When to use**
>
> The protected proxy does not start or forward requests after an update, upgrade, missing file or restore, or a restored VM has no model access.

Check the service configuration, requirement marker, policy and logs:

```bash
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy-managed/config.json --require-dlp --check
sudo ls -l /etc/vmnook-dlp.required /etc/vmnook-model-proxy-managed/dlp.json /var/log/vmnook-model-proxy/dlp-decisions.jsonl
sudo systemctl status vmnook-model-proxy.service --no-pager
sudo journalctl -u vmnook-model-proxy.service -n 50 --no-pager
```

If the policy or logs are missing or unsafe, restore them from the protected host backups. An interrupted policy installation can leave the service stopped; rerun the checked apply command with a valid candidate, then verify the service:

```bash
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json --check
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json
sudo vmnook host model-proxy --config /etc/vmnook-model-proxy-managed/config.json --require-dlp --check
systemctl is-active vmnook-model-proxy.service
```

A missing, changed or unreadable policy stops new forwarding. A running proxy that detects a changed, missing or unsafe policy returns `503 dlp_unavailable`; if the policy is missing or invalid at startup, the service exits before serving requests. There is no unfiltered fallback. After deliberate decision-log rotation restart the protected proxy:

```bash
sudo systemctl restart vmnook-model-proxy.service
systemctl is-active vmnook-model-proxy.service
```

For a VM restored from a live managed backup with no slot assignment, assign a free slot (the example uses slot `0`), read the new assignment generation, bind the VM in the candidate with that generation, increase `revision`, then validate and apply the policy:

```bash
sudo vmnook slot status
sudo vmnook slot assign 0 demo
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
```

If the VM already has a reassigned slot, do not run `slot assign` again; read its current `assignment_generation` directly, update the binding in the candidate, increase `revision`, then validate and apply the policy:

```bash
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
```

After either path, validate and apply the updated candidate and verify the binding:

```bash
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json --check
sudo vmnook model proxy protect --policy /etc/vmnook-dlp-candidate.json
sudo vmnook status demo --json | jq '{assignment_generation, dlp}'
```

Expect `dlp.state` to be `bound` with the selected profile after the new binding is applied. A pre-existing service VM with empty egress and no internet grant remains isolated until it is explicitly attached and bound. New service VMs use the managed route automatically.

## Check how a VM reaches its model

> **When to use**
>
> You need to tell whether a VM uses the host proxy, connects directly to a provider, or has no model route configured.

On the VMNook host, replace `prompt-demo` with the VM name and check its status.

```bash
sudo vmnook status prompt-demo
```

- `Model proxy attached` means the VM is configured to use the managed host proxy.
- `Model proxy attach on next boot from disk` or `Model proxy detach on next boot from disk` shows a scheduled change. The VM keeps its current route until it starts from disk.
- `Model` shows the provider and model selected in the Harness profile. Check the egress rules to determine the route when the proxy line is missing or shows a scheduled change.

Read the VM's configured egress rules on the host. Each line shows the rule type and the destination IP and port. A provider with multiple allowed addresses has one line per address.

```bash
sudo python3 - /srv/ssd/vms/prompt-demo/vm.json <<'PY'
import json
import sys

with open(sys.argv[1]) as metadata:
    rules = json.load(metadata).get("egress", [])

for rule in rules:
    print(f'{rule["type"]} {rule["destination"]}:{rule["port"]}')
PY
```

| Rule type | Configured route |
| --- | --- |
| `model-proxy` | Through the host proxy. |
| `model-provider` | Directly to a provider. |
| Neither type, for example only `nfs` | No model route configured in VMNook. |

If both model rule types appear, use [owner SSH](#owner-ssh-access) to check the selected provider's endpoint in the guest's `~/.dsh/profiles/web/cordis.patch.yml`. Send a test prompt in Harness to verify that the configured connection works.

## Administer hosts from the adm VM

> **When to use**
>
> You want help drafting commands in Harness and a root terminal on the selected host, or per-script approval using the host CLI.

The optional administrator runs in two topologies:

- **Independent.** Each host has role `controller` and its own `adm` VM. `vmadm` and the Gateway panel manage that host. Hosts do not need to be paired.
- **Shared.** One host has role `controller` with the `adm` VM. Additional hosts have role `node` with only the host executor and `vmadm` client. The controller can manage paired nodes from one Harness conversation; each node accepts only the controller identities configured during pairing.

The role is stored on the host in `/etc/vmnook/admin/config.json`. Naming a VM `adm` grants no rights by itself. In Harness, `/vmadm` returns commands to copy. Use the [Gateway host terminal](lan-gateway.md#host-administration-panel) to run them. The portal keeps the current VM and the target host visible. The host CLI `vmadm` retains per-script confirmations. See the [permission matrix](permissions.md#6-administrator-host-access).

The controller sends only the local and paired aliases to `~/.dsh/vmnook-hosts.json` during setup and pairing changes. This can wake the guest. After pairing changes, reload the portal and check the target in its header. If the guest list is stale, use the actual selector and rerun `sudo vmnook admin setup` to refresh it. The list grants no access.

### Adopt an existing adm

If an `adm` VM already exists, for example a member VM created by an earlier prototype, run setup on that host and choose `1 Create or adopt adm here`.

```bash
sudo vmnook admin setup
```

Setup shows the existing VM class, phase and slot and warns that member VMs may have shared storage. It lists the VM's Gateway accounts and asks for confirmation before reusing the VM, waking it and installing the administrator skill. Before confirming, review the VM class and accounts: a dedicated `adm` Gateway must have exactly one operator account. Remove shared folders or extra accounts you do not want before confirming. Existing sessions, files and local custom edits are preserved. Managed client and skill files are refreshed; a custom or locally modified copy is replaced only after confirmation and is backed up first.

### Connect another host

**Shared `adm`.** Use two local consoles or terminal sessions. On the second host, run setup and choose `2 Connect to an existing controller`. If prompted, choose the LAN or VPN IPv4 address the controller can reach. It installs the client, prints the local public identity and SHA-256 fingerprint, asks for the controller identity, and then asks for the controller's trusted Gateway operator and Linux `sudo` user (defaults `adm` and `root`). Enter the exact Gateway login, including any `@` in the account name. The Linux username is separate.

```bash
sudo vmnook admin setup
```

On the controller, run `admin pair` in a second session. If prompted, choose the LAN or VPN IPv4 address the other host can reach. It prints the controller public identity and fingerprint and asks for the other host's identity.

```bash
sudo vmnook admin pair
```

Paste the node identity into the controller prompt and the controller identity into the node prompt. Each side prints the other host's SHA-256 fingerprint. Compare both fingerprints on the local consoles over an independent channel, then confirm on both hosts. After pairing, allow TCP port `18444` only between these two hosts in their firewalls. The hosts use mutual TLS 1.3 with the pinned certificates in `/etc/vmnook/admin/host.crt`; the peer listener runs as `vmnook-admin-peers.service` only while peers exist. Both sides listen on port `18444` and verify the other certificate on every connection.

Check both sides and send a read-only test request from the controller:

```bash
sudo vmnook admin status
sudo vmadm --host worker-1 'Show free disk space and running VMs'
```

On the controller you can also use `vmadm 'Show free disk space on worker-1'`. If the CLI shows a hint, include the missing detail in a new request. Otherwise, check the displayed target, edit the command at `vmadm>` if needed and press Enter to run it once. Ctrl+C cancels. Output stays in the terminal. See [Terminal client vmadm](vmnook-cli.md#terminal-client-vmadm).

On the node, `sudo vmadm 'Show free disk space'` sends the request through the controller's `adm` VM and asks the node to confirm and run the command locally.

**Independent hosts.** Choose `1 Create or adopt adm here` on each server and do not pair them. No peer port is needed. Disabling or losing one server does not affect the other.

### Add or disconnect a host

Run `sudo vmnook admin pair` on the controller for each additional node. A node can have only one controller. To replace it, run `sudo vmnook admin unpair OLD_CONTROLLER` on the node or `sudo vmnook admin disable` if the node should drop all administration first, then run setup again.

To disconnect a host, run unpair on either side with the peer name shown by `admin status`:

```bash
sudo vmnook admin status
sudo vmnook admin unpair worker-1
```

Unpair removes local trust immediately and asks the authenticated peer to revoke its side too. When the peer is unreachable, run `sudo vmnook admin unpair NAME` there as well, using the local name of the opposite host. Check `admin status` on each side. The disconnected side can no longer use the supported client, but an offline node retains its trust in the controller certificate until locally revoked. If a controller key is compromised, revoke on the node first. A disconnected target never falls back to another host.

### Revoke administrative access

Resetting the password invalidates the operator's sessions and suspends the browser administration grant. To authorize the new login, review the account and rerun `sudo vmnook admin setup` afterwards.

```bash
sudo vmnook access reset-password adm
```

To stop administering a host while keeping its VM and data, run on that host:

```bash
sudo vmnook admin disable
```

After confirmation, disable sets the role to `disabled`, removes all peers, rotates the grant, stops `vmnook-admin-peers.service` and moves a managed `vmadm` client into `/etc/vmnook/admin/`. It retains the VM and its data and tries to clear the guest alias list. If the disk is unavailable, the retained list is inactive. The host requests reciprocal revocation from each peer. Check the warning above for offline peers. To configure the host again later, run `sudo vmnook admin setup`.

If the service fails to stop or the client cannot be moved, correct the reported problem and rerun `sudo vmnook admin disable`. A disabled role still allows local cleanup to finish. During `vmnook uninstall`, the installer leaves the inactive alias list in the suspended guest. If disabling administration fails, the installer tries to restore the storage mount and paused services. Revoked grants stay revoked. Resolve the error and retry the uninstall.

For a single connection, run `admin unpair NAME`. Revocation or grant rotation terminates active terminal sessions and invalidates pending CLI scripts. Inspect any interrupted work before retrying.

### Update admin components

Use the same VMNook release on the controller and nodes. Before sending a task or approving a script, paired hosts compare the VMNook version and CLI help digest. Update each host using the normal [controller upgrade](runbook.md#upgrade-the-installed-controller) procedure, then rerun setup on the controller:

```bash
sudo vmnook admin setup
```

Rerunning setup on an existing controller adopts the configured `adm` VM, refreshes `/usr/local/bin/vmadm`, the `/vmadm` skill and its command reference, and preserves peer connections and settings. Setup rotates the local grant, so request a fresh preview for any pending or previously approved script. If the local `/vmadm` skill was modified or its `.vmnook.json` marker is missing or unreadable, setup asks before replacing it and saves the previous directory under `~/.dsh/vmadm-backup-*`. A custom `/usr/local/bin/vmadm` that differs is backed up in `/etc/vmnook/admin/vmadm.backup-*` after confirmation; a previously managed client is replaced directly.

On each node, rerun setup to refresh its `vmadm` client and restart the peer service:

```bash
sudo vmnook admin setup
```

Updating one host does not update paired hosts or the guest skill on the controller. After updating, check `sudo vmnook admin status` on both sides and confirm the version and supported commands on the target host before proposing remote commands. The skill reference is shipped with the release; an older target host may not support every documented option.

### Troubleshoot administration

| Symptom | Check |
| --- | --- |
| `admin status` reports `disabled` or setup says no administrator is configured | Run `sudo vmnook admin setup`. After `disable`, set up the role again; the retained `adm` VM can be adopted. |
| Chat waits for a proposal or refers to a review sidebar | On the controller rerun `sudo vmnook admin setup` to refresh the bundled skill. Reload the shared portal and start a fresh chat. The current skill prints commands in Harness. Only the host CLI waits for a proposal. |
| `No matching operation`, `Review the exact script first` or `Grant expired or revoked` | The preview expired after 180 seconds, the operator or session differs, the grant changed, or the script or VM inventory changed. Request a fresh read-only preview instead of reusing the old confirmation. |
| `VM inventory changed. Review a new plan.` | The worker rejected the command before execution. Check `sudo vmnook list` and `sudo vmnook slot status --all` on the target, then request a new preview. Only the registered controller VM `adm` going from `running` to `suspended` can leave a preview valid across a power change. |
| Host mismatch or blank host selector | Check `admin status`, reload the portal and select the target explicitly. The planner requires the exact local alias of the host running it. |
| Dropped connection or portal restart | A browser terminal cannot reattach. Reopen it and inspect actual host state before repeating commands. Approved CLI jobs can outlive a disconnected client. If the CLI could not print a recovery command, run `sudo vmnook audit log --vm host --since 24h` on the target host. Match the `admin.approved` event by actor and time, then use its `operation` ID in `sudo vmnook admin result --host HOST ID`. |
| `adm` is unavailable or the VM will not wake | Check `sudo vmnook status adm`, `sudo journalctl -u harness-gateway@adm.service -n 40 --no-pager`, and the lifecycle and Firecracker units. `vmadm` uses `--start` to wake `adm`; a suspended guest may take time to answer. If the controller host is down, manage nodes with their local `sudo vmnook` CLI; shared Harness and remote `vmadm` are unavailable and there is no automatic failover. |
| The model does not answer or the proxy fails | Check `sudo vmnook status adm`, `sudo vmnook model policy --vm adm`, `systemctl status vmnook-model-proxy.service` and `sudo journalctl -u vmnook-model-proxy.service -n 50 --no-pager`. Fix the provider key or route on the host; never paste credentials into the chat or script. New proposals wait while the model is unavailable, but an already approved command can still finish and be checked with `admin result`. |
| `Unknown or revoked target`, TLS or pairing errors | Run `sudo vmnook admin status` on both hosts. Check the peer name, the pinned public identities, that both fingerprints were confirmed on the consoles, and that TCP `18444` is allowed only between the paired hosts. Inspect `sudo journalctl -u vmnook-admin-peers.service -n 40 --no-pager`. Duplicate host names or identities and an existing unmanaged service file are refused. |
| `Incomplete peer identity. Recover host.crt first.` | `/etc/vmnook/admin/host.key` exists without `host.crt`. Restore the matching public certificate from backup or console before pairing again. |
| `No clear command` | Specify a single host, action and VM where applicable. A mixed reply or a different target is refused. Check that the controller's skill and the hosts are up to date if this persists. |
| Password input | In `vmadm`, press Enter to run the reviewed command. Wait for the program's hidden prompt and type each answer separately. If a password confirmation fails, check the current state before retrying. Keep secrets out of chat and command text. |
| Need to trace an admin action | The journal records terminal open and close events. Only CLI jobs have individual receipts. See [audit events](audit.md). |

## Find an audit event

> **When to use**
>
> You need to trace a recent Gateway or operator action for a specific VM in the host journal.

```bash
sudo vmnook audit log --vm demo --since 24h
```

The query reads the host journal. For service errors, also inspect `sudo journalctl -u harness-gateway@demo.service -n 40 --no-pager`. Manage retention on the host and verify delivery independently if you [forward audit records](audit.md#5-retention-and-storage) to a collector.

## Guest image build

> **When to use**
>
> You need to build and verify a guest template bundle separately from the release installer.

The release installer builds this image on the VM host. To build or inspect a template separately, use an ARM64 or x86_64 Linux build machine with Docker and set `VMNOOK_ELF` to the absolute path of the verified VMNook executable for that architecture. The build writes its finished bundle into a new directory.

```bash
build_dir=$(mktemp -d)
docker run --rm --privileged \
  --mount "type=bind,source=$build_dir,target=/work" \
  --mount "type=bind,source=${VMNOOK_ELF:?set the verified ELF path},target=/usr/local/bin/vmnook,readonly" \
  ubuntu:24.04 sh -ec '
    apt-get update -qq
    apt-get install -y --no-install-recommends ca-certificates curl e2fsprogs util-linux systemd
    unshare --mount --pid --fork --kill-child --mount-proc \
      vmnook host build-guest-template /work/delivery
    vmnook host check-guest-template /work/delivery --no-profile --chroot
  '
(cd "$build_dir/delivery" && sha256sum -c SHA256SUMS)
```

A bundle contains `template.ext4.gz`, `template.json`, `vmlinux`, `versions.txt` and `SHA256SUMS`. Store manual builds in separate versioned directories and pass the absolute path to `template.ext4.gz` to `vmnook create --template`. Keep old directories available while VMs reference their kernels.

### Capture a template from a stopped VM

> **When to use**
>
> A VM already has the software and model profile you want to reuse in new workspaces.

Use a trusted, enrolled VM with no active snapshot and enough disk space. Capture needs at least 13 GiB free. It keeps software and a sanitized model profile and leaves out user home directories and sessions.

Inspect the profile before capture. The status reader, template checker and capture tool reject YAML anchors, aliases and explicit tags. Capture removes recognized credential fields at every level of `cordis.patch.yml`, including `Authorization`, `access_token` and `clientSecret`. Secrets in arbitrary values or custom fields can survive. Remove them at the source and verify the resulting template before sharing it.

```bash
sudo vmnook stop demo
sudo vmnook template capture demo --name workspace-base
sudo vmnook create demo-next --template /srv/ssd/template/workspace-base/template.ext4.gz
```

Assign the clone a free slot and configure fresh credentials before use.

## Update guest software, kernel and Firecracker

> **When to use**
>
> You need to update Node.js, Harness, the guest kernel or Firecracker on an existing workspace and keep a way to roll back.

1. Pause the Gateway and watcher. Stop the VM and retire any snapshot. Record current versions and create a pinned generation. Verify it by [restoring to scratch](#restore). Save the old binaries, kernels and unit settings for rollback.

   ```bash
   sudo vmnook versions demo --record
   sudo vmnook backup create demo --name pre-upgrade --pin
   sudo vmnook versions demo --preflight --verify-backup
   ```

2. Build and verify the new release. Apply only the intended guest changes offline. For Node.js and Harness updates, copy `/opt/node` and `/opt/harness` from the release image into the mounted guest disk. Keep guest home directories, identity and network settings. Run the [offline guest checks](testing.md#offline-guest-checks) before unmounting. If changing the managed SSH setup or lifecycle helper, run `vmnook enroll demo --invalidate` before editing the disk and `vmnook enroll demo` after unmounting it.
3. For a guest kernel update, place the new `vmlinux` in a versioned directory and point `boot-source.kernel_image_path` in `/srv/ssd/vms/demo/firecracker.json` at it. When replacing Firecracker or the host kernel, stop all guests and run the [KVM checks](testing.md#kvm-regression) on the target combination.
4. Cold boot and check the assistant end to end using the [smoke checks](testing.md#cold-boot-smoke). Bring the Gateway up for the operator's smoke test. When idle, verify a fresh suspend and resume. Restart the watcher and end the maintenance window after verification.

   For Office previews on an existing Ubuntu guest, install `fonts-liberation` inside the guest if it has no usable fonts, then open an Office document from Files. [Check the Office engine](lan-gateway.md#web-terminal-access)

   ```bash
   sudo vmnook cold-boot demo
   sudo systemctl start harness-gateway@demo.service
   sudo vmnook status demo
   # After checking that Harness answers and the VM is idle:
   sudo vmnook suspend demo
   sudo vmnook start demo
   sudo systemctl start vm-lifecycle.service
   ```

If a check fails, keep member access paused, stop the VM and restore the matching pre-update disk, kernel, Firecracker binary and units. Follow [live restore](#restore), then cold boot and repeat the checks. Saved memory from before an update or disk restore is unsafe to reuse.

## Limit Firecracker on the host

> **When to use**
>
> An older VM needs systemd resource limits and isolation, or you need to verify that its memory cap is enforced.

New VM units include systemd restrictions. For an older VM, while it is stopped, preview and install the isolation drop-in:

```bash
sudo vmnook host install-vmnook-isolation --vm demo --dry-run
sudo vmnook host install-vmnook-isolation --vm demo
sudo vmnook host check-vm-permissions demo
systemctl show firecracker-demo.service -p CPUQuotaPerSecUSec -p TasksMax -p MemoryMax
```

If the boot check reports unsafe permissions, correct the specific path before restarting. The unit's memory cap requires `memory` in `/sys/fs/cgroup/cgroup.controllers`. After booting the guest, check that the unit's cgroup has an enforced `memory.max`. Enable the memory controller through the host's boot configuration if needed.

## Archive old Harness sessions offline

> **When to use**
>
> Old Harness sessions are taking up space and you want to archive them while keeping a way to restore them.

Pause browser and watcher access, stop the VM, take a pinned backup and mount its guest disk offline. Point the archive tool at the guest user's `.dsh` directory. Preview the selection, then run it against the stopped disk. Keep the manifest to reverse the move.

```bash
vm=demo
sessions_root="/mnt/guest/home/$vm/.dsh"
sudo vmnook host prune-harness-sessions --root "$sessions_root" --keep 20 --dry-run
sudo vmnook host prune-harness-sessions --root "$sessions_root" --keep 20
```

To undo a complete or interrupted archive, use the same `--root` and `--restore "$sessions_root/archive/RUN/manifest.json"` while the VM is still offline. You can repeat an interrupted restore with the same manifest. A conflict at either location requires inspection before retrying. Unmount the disk before starting the VM. See the [session archive checks](testing.md#session-retention-measurement).
