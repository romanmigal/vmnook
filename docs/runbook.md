# VMNook runbook

Use this runbook to operate, update and recover an installed host. Examples use a VM named `demo`. Run commands on the VMNook host unless a step says otherwise. See the [CLI reference](vmnook-cli.md) for all arguments.

## Installation

Follow the [quick setup guide](quick-setup-guide.md) to prepare the host, install VMNook and verify the first workspace.

### VMNook CLI and movable slots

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

`destroy` permanently removes the guest disk, units and Gateway access. Backups and shared folders are kept. Verify any backup you need before removal. For an assigned VM, while it is idle:

```bash
sudo vmnook stop demo &&
sudo vmnook slot release demo &&
sudo vmnook destroy demo
```

For a suspended VM, first retire its snapshot with `sudo vmnook stop demo --abandon-snapshot`. Skip slot release if the VM is unassigned. The CLI shows the disk path and asks for the VM name.

### Reconcile the boot entry

With `/srv/ssd` mounted and at least one VM enrolled, the installer enables the watcher and configured Gateways and disables guest autostart.

```bash
sudo vmnook host install-vmnook-entry --dry-run
sudo vmnook host install-vmnook-entry
findmnt --mountpoint /srv/ssd
systemctl is-active vm-lifecycle.service
sudo vmnook list
```

After a reboot, check that the watcher and configured Gateways are active. Before any member opens the Gateway, each VM should be stopped.

### Upgrade the installed controller

Schedule a maintenance window and place the verified ARM64 ELF at `/root/vmnook-stage`. A suspended guest must first resume and shut down under its current controller. Wait for any backup or slot transaction to finish and run the read-only preflight.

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

```bash
sudo vmnook list
sudo vmnook status demo
sudo vmnook start demo
sudo vmnook stop demo
```

`start` resumes a valid snapshot when present. To intentionally boot from disk, run `sudo vmnook cold-boot demo`. This retires any active snapshot. Use `stop` for normal shutdown so the guest can flush its disk and shares while idle.

If normal stop is unavailable and the VM must be shut down, inspect its unit first. As a last resort, `sudo systemctl stop firecracker-demo.service` stops the process outside the guest's idle and flush checks. Unsaved work may be lost. Inspect lifecycle state afterward and use [recovery](#recover-an-interrupted-suspend) if the transition was interrupted.

### Manage idle shutdown and suspend

New enrollments default to sleep after 15 minutes of confirmed idleness. The watcher checks the guest and the request queue. An inconclusive probe keeps the VM running. Set the idle timeout and verify suspend and resume during an idle period:

```bash
sudo vmnook idle set demo --after 15m
sudo vmnook suspend demo
sudo vmnook start demo
```

If start reports the runtime limit, use `vmnook list` to see which VMs are active and suspend an idle one. The host sets `max_running_vms` to 1 or 2 and per-VM `priority` in `/etc/vm-lifecycle.json`. Higher values have precedence. The enrollment defaults are 30 for member, 20 for test and 10 for service. Restart the watcher and the affected Gateways after manual config changes. For an explicit interruption, `sudo vmnook force-suspend --below-priority 20` can stop active work on the lowest-priority eligible VM below 20.

### Check whether Harness is busy

```bash
sudo vmnook status demo
sudo vmnook health
sudo journalctl -u vm-lifecycle.service -n 40 --no-pager
```

`status` shows the last probe, queued work and request state. An open idle browser tab alone does not count as work. Tracked owner shells, pending input, queued requests or a running turn can block sleep. For repeated `unknown` probes, check Harness and guest connectivity. If healthy probes time out in large workspaces, review `probe_budget_seconds` and `probe_interval_seconds` in the VM's host config. The [activity checks](testing.md#4-lifecycle-acceptance-on-lifecycle-test) cover probe diagnostics.

### Interrupted turns and connection breaks

| Symptom | Action |
| --- | --- |
| 503 while waking | If the progress page stops refreshing, check `vmnook status demo` and the Gateway journal. Retry once the VM is available. |
| Browser closed after submission | Reopen the session and check the transcript. A submitted turn can still finish. |
| 502 after submission, 409 due to an earlier request, or `Request: uncertain` | Check the transcript, tool activity and side effects before acknowledging. Resend only if the turn did not run. |
| Provider error appears in the session | Check the configured model, credential, quota and route. Retry after fixing the provider issue. |

To clear an uncertain request after checking the session:

```bash
sudo vmnook status demo
sudo vmnook acknowledge demo
```

Acknowledgement requires a terminal and never replays the turn. Stop and suspend can be refused while a request is unresolved.

## Open the Harness UI

Run `sudo vmnook status demo` and open the Gateway URL from the LAN. If no URL is configured, follow [Gateway setup](vmnook-cli.md#gateway-setup) with the VM stopped. Trust the host's public certificate if setup generated a self-signed one.

### Grant, reset or revoke browser access

Use separate Gateway accounts for members. Grant requires a stopped VM with an existing Gateway and valid policy. Reset prompts for a new password. Revoke takes effect on the next authorization check.

```bash
sudo vmnook access list --vm demo
sudo vmnook access grant demo-helper --vm demo
sudo vmnook access reset-password demo-helper
sudo vmnook access revoke demo-helper
sudo vmnook access check
```

After revoke on a running VM, stop it and record pending policy with `sudo vmnook policy bump demo`. If policy is missing, use `policy init` on the stopped VM after confirming the account store is intact.

### Owner shell and serial console

To grant temporary shell access, authorize a separate public key while the VM is stopped. Start it, read its guest IP with `status`, and connect as `demo` using the matching private key.

```bash
sudo vmnook ssh authorize demo --key ./workspace-admin.pub
sudo vmnook start demo
sudo vmnook status demo
```

Log out and stop the VM before running `sudo vmnook ssh revoke demo --key ./workspace-admin.pub`. For a running VM with a guest login password, `sudo vmnook console demo` opens the local serial terminal. Detach with Ctrl-]. Set the Linux password at VM creation with `--guest-password`.

### Policy version and key rotation

Use `policy status` to diagnose drift and `policy check` to check the active snapshot and policy. If the host policy changed deliberately, stop the VM and record that change. A suspended VM can be updated while its Firecracker unit is inactive. Boot from disk if the saved memory is obsolete.

```bash
sudo vmnook policy status demo
sudo vmnook policy check demo
# After reviewing and approving the reported policy change:
sudo vmnook policy bump demo
sudo vmnook cold-boot demo
```

To rotate a direct model key, close member access during maintenance, stop the VM and retire its snapshot if one is active. The command prompts for the new key. Revoke the old key at the provider and verify a new request in Harness.

```bash
sudo vmnook stop demo
sudo vmnook model set demo --provider deepseek --replace-key
sudo vmnook start demo
```

If a **suspended** VM still has a snapshot, use `sudo vmnook stop demo --abandon-snapshot` in place of the ordinary stop. Use `--allow-ip` only if you must configure new approved provider addresses.

### Recover an interrupted suspend

When the active snapshot is incomplete or a lifecycle transition is stuck after a crash, confirm the Firecracker unit is inactive. Recovery preserves old snapshot files and leaves the VM stopped. A cold boot uses only the disk. Work held only in guest memory may be lost.

```bash
sudo vmnook status demo
sudo systemctl show -p ActiveState -p MainPID firecracker-demo.service
sudo vmnook policy recover demo
sudo vmnook cold-boot demo
```

If cold boot reports policy drift, review the cause before updating policy. If the policy file is corrupt, preserve it in a root-only directory while the VM and its entry services are stopped. With valid VM metadata and the original Gateway user store present, initialize missing policy with `sudo vmnook policy init demo`. Treat old snapshot memory as obsolete under the new epoch. If disk integrity is in doubt, verify a backup before booting.

## Back up and restore VM disks

New VM units queue a background disk backup after stop or suspend. The hook is throttled and a quick restart can cancel the generation. Request an explicit backup when you need a fresh copy. Keep the guest disk, host credentials and shared storage in separate backup plans. For recovery on another host, save the protected `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle/` and `/etc/harness-gateway/` state, plus any proxy configuration, certificates and Firecracker and guest kernel files.

```bash
sudo vmnook stop demo
sudo vmnook backup create demo --name before-update --pin
sudo vmnook backup list demo
sudo vmnook backup status demo
```

To copy to a mounted backup filesystem and check its freshness:

```bash
findmnt --mountpoint /mnt/backup
sudo vmnook backup copy demo --to /mnt/backup
sudo vmnook backup status demo --from /mnt/backup --max-age-hours 48
```

To change the stop-hook interval on a Rust installation, use `sudo vmnook host install-vm-disk-backup --interval-hours 24 demo`. The NAS timer requires a mounted `/mnt/synology-backup` and `BACKUP_VMS="demo"` in `/etc/default/backup-to-synology`. It keeps the five newest unpinned external copies per VM in addition to the pinned copies. Preview the copy to review the selected mount, VMs and retention before enabling the timer.

```bash
sudo vmnook host install-backup-to-synology
sudoedit /etc/default/backup-to-synology
sudo vmnook host backup-to-synology --dry-run --dest /mnt/synology-backup demo
sudo systemctl enable --now backup-to-synology.timer
```

### Restore

Start with a scratch restore to verify a generation. The destination must be absent and end in the VM name. It can be outside the live inventory.

```bash
sudo vmnook backup list demo --from /mnt/backup
sudo vmnook backup restore demo --name before-update \
  --from /mnt/backup --to /srv/restore/demo --scratch
```

For live recovery on the same host, pause the VM's Gateway and watcher to prevent wake. Stop the VM and retire any active snapshot first. Keep its old directory in a root-only location outside the live inventory. This example assumes matching systemd units and a backup from a managed VM. Use a free slot after restoring. A proxy route tied to a guest IP must use the same slot or be reconfigured before opening member access.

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

```bash
sudo vmnook backup restore demo --name before-update \
  --from /mnt/backup --to /srv/ssd/vms/demo &&
sudo vmnook policy bump demo &&
sudo vmnook enroll demo &&
sudo vmnook slot assign 0 demo &&
sudo vmnook cold-boot demo &&
sudo systemctl start vm-lifecycle.service harness-gateway@demo.service
```

Verify the restored history, model route and available shared folders in Harness. Keep the preserved disk until the restored workspace passes checks.

### Owner alerts

The alert timer can send a webhook for VM failures, repeated unknown probes and stale or missing backups. Set the local and external freshness thresholds, URL and recipient in the root-only configuration. Use [the configuration example](../scripts/vmnook-alerts.json.example).

```bash
sudo install -m 0600 scripts/vmnook-alerts.json.example /etc/vmnook-alerts.json
sudoedit /etc/vmnook-alerts.json
sudo vmnook host install-vmnook-alerts
sudo systemctl start vmnook-alerts.service
sudo journalctl -u vmnook-alerts.service -n 30 --no-pager
sudo vmnook host vmnook-alerts status
sudo systemctl enable --now vmnook-alerts.timer
```

On an already configured host, edit the existing file. Before relying on alerts, confirm an actual test notification at the intended receiver.

## Shared folder

The CLI updates member NFS exports when slots change. Check the mount and exports with `sudo vmnook health --nfs`. The VM sees its private folder at `/mnt/storage` and the exchange at `/mnt/exchange`. See the [share permissions](permissions.md#4-shared-folder-layout).

For SMB access from the LAN, set `LAN_CIDR` to the approved client network. Pass the full list of VM names that should have shares. The setup command updates Samba's host access settings and prompts for missing passwords.

```bash
sudo env MEMBERS="demo" LAN_NET="${LAN_CIDR:?set the approved LAN subnet}" \
  vmnook host smb-share
```

Open the host's `demo` and `exchange` shares using the `demo` SMB account. Verify each member's private share from its own account and VM.

## Host model proxy

For a centrally managed provider route, use the [proxy configuration and installer](model-proxy.md#configuration). Configure TLS, the VM's source IP, a token hash and the upstream credential on the host. Keep the host config private. To switch an existing workspace:

1. Verify the TLS certificate covers the proxy address of the VM. Install the proxy with `sudo vmnook host install-model-proxy` after validating the config using `sudo vmnook host model-proxy --config /etc/vmnook-model-proxy.json --check`.
2. Stop the VM and retire any active snapshot. In `/srv/ssd/vms/demo/vm.json`, replace direct provider entries with a `model-proxy` entry for the VM's gateway on TCP/18443. Keep its NFS entry if it has one. If you need shell access for the next step, authorize your key while the VM is off. Run `sudo vmnook policy bump demo` and `sudo vmnook cold-boot demo` to apply the new host policy.
3. Through an authorized operator shell, install the trusted proxy CA at `~/.config/dsh/model-proxy-ca.pem`. For OpenCode Go, store the guest token in `~/.config/dsh/opencode-go-api-key` with mode `0600`. In `~/.dsh/profiles/web/cordis.patch.yml`, set the provider's `baseURL` to the proxy HTTPS address and route prefix, such as `/go/v1`. Use `apiKeyEnv: OPENCODE_GO_API_KEY`. If starting with an empty profile, add the provider under the `llm-pi-ai` entry and select it in `agent-default-model`. Use the model IDs allowed by your proxy and set any [provider forwarding headers](model-proxy.md#install-status-stop).
4. Log out of the guest and use `vmnook stop demo` then `vmnook start demo` to load the guest profile. Verify an answer in Harness and a request for the correct VM in the proxy log. Confirm that direct model egress is closed, then revoke the old key at the provider.

`model set` configures direct provider access. For proxy usage, edit the profile as above. Use `sudo vmnook model policy --vm demo` to inspect allowed models. See the [budget](model-proxy.md#monthly-budget) and [usage reports](model-proxy.md#monthly-report) for cost controls.

## Find an audit event

```bash
sudo vmnook audit log --vm demo --since 24h
```

The query reads the host journal. For service errors, also inspect `sudo journalctl -u harness-gateway@demo.service -n 40 --no-pager`. Manage retention on the host and verify delivery independently if you [forward audit records](audit.md#5-retention-and-storage) to a collector.

## Guest image build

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

Use a trusted, enrolled VM with no active snapshot and enough disk space. Capture needs at least 13 GiB free. It keeps software and a sanitized model profile and leaves out user files, keys and sessions.

```bash
sudo vmnook stop demo
sudo vmnook template capture demo --name workspace-base
sudo vmnook create demo-next --template /srv/ssd/template/workspace-base/template.ext4.gz
```

Assign the clone a free slot and configure fresh credentials before use.

## Update guest software, kernel and Firecracker

1. Pause the Gateway and watcher. Stop the VM and retire any snapshot. Record current versions and create a pinned generation. Verify it by [restoring to scratch](#restore). Save the old binaries, kernels and unit settings for rollback.

   ```bash
   sudo vmnook versions demo --record
   sudo vmnook backup create demo --name pre-upgrade --pin
   sudo vmnook versions demo --preflight
   ```

2. Build and verify the new release. Apply only the intended guest changes offline. For Node.js and Harness updates, copy `/opt/node` and `/opt/harness` from the release image into the mounted guest disk. Keep guest home directories, identity and network settings. Run the [offline guest checks](testing.md#offline-guest-checks) before unmounting. If changing the managed SSH setup or lifecycle helper, run `vmnook enroll demo --invalidate` before editing the disk and `vmnook enroll demo` after unmounting it.
3. For a guest kernel update, place the new `vmlinux` in a versioned directory and point `boot-source.kernel_image_path` in `/srv/ssd/vms/demo/firecracker.json` at it. When replacing Firecracker or the host kernel, stop all guests and run the [KVM checks](testing.md#kvm-regression) on the target combination.
4. Cold boot and check the assistant end to end using the [smoke checks](testing.md#cold-boot-smoke). Bring the Gateway up for the operator's smoke test. When idle, verify a fresh suspend and resume. Restart the watcher and end the maintenance window after verification.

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

New VM units include systemd restrictions. For an older VM, while it is stopped, preview and install the isolation drop-in:

```bash
sudo vmnook host install-vmnook-isolation --vm demo --dry-run
sudo vmnook host install-vmnook-isolation --vm demo
sudo vmnook host check-vm-permissions demo
systemctl show firecracker-demo.service -p CPUQuotaPerSecUSec -p TasksMax -p MemoryMax
```

If the boot check reports unsafe permissions, correct the specific path before restarting. The unit's memory cap requires `memory` in `/sys/fs/cgroup/cgroup.controllers`. After booting the guest, check that the unit's cgroup has an enforced `memory.max`. Enable the memory controller through the host's boot configuration if needed.

## Archive old Harness sessions offline

Pause browser and watcher access, stop the VM, take a pinned backup and mount its guest disk offline. Point the archive tool at the guest user's `.dsh` directory. Preview the selection, then run it against the stopped disk. Keep the manifest to reverse the move.

```bash
vm=demo
sessions_root="/mnt/guest/home/$vm/.dsh"
sudo vmnook host prune-harness-sessions --root "$sessions_root" --keep 20 --dry-run
sudo vmnook host prune-harness-sessions --root "$sessions_root" --keep 20
```

To undo the archive, use the same `--root` and `--restore /path/to/archive/manifest.json` while the VM is still offline. Unmount the disk before starting the VM. See the [session archive checks](testing.md#session-retention-measurement).
