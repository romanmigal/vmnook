# VMNook CLI reference

Run `vmnook` on the VMNook host, locally or over SSH. Help works as a regular user. Installed copies of `create` and `uninstall` invoke sudo when needed. Run other host commands with sudo. See the [installation steps](quick-setup-guide.md#1-install).

The examples use a workspace named `demo`. Choose an unused name, a free network slot and an unused HTTPS port for your host. Replace example file paths and generation IDs with your own.

For a new browser workspace, [create the VM](#create-and-enroll), [assign a slot](#network-slots), configure a [model route](#model-setup) and [set up the Gateway](#gateway-setup).

## Inspect VMs

| Command | What it does |
| --- | --- |
| `help` | Lists command groups. Use `COMMAND [SUBCOMMAND] --help` for arguments and options. |
| `list [--json]` | Lists VMs with class, enrollment, power and slot. |
| `status NAME [--json]` | Shows one VM's disk, lifecycle, request and snapshot state, network, Gateway URL, model and last probe. |
| `health [--json]` | Reads the last recorded guest probes and their age without waking VMs. |
| `health --nfs [--json]` | Checks the host data mount, NFS service, port and expected exports. |
| `versions NAME [--json] [--preflight] [--record]` | Reads versions on a stopped VM. `--preflight` reports backup and snapshot presence. `--record` saves the observed versions to the VM's lifecycle directory. |
| `audit log --vm NAME --since DURATION` | Shows the VM's Gateway and operator events from the local host journal. |

```sh
vmnook help
vmnook backup restore --help
sudo vmnook list
sudo vmnook status demo --json
sudo vmnook health
sudo vmnook health --nfs
sudo vmnook versions demo --preflight --record
sudo vmnook audit log --vm demo --since 24h
```

## Create and enroll

| Command | What it does |
| --- | --- |
| `create [NAME] [--template PATH] [--class CLASS] [--guest-password]` | Creates and enrolls a powered-off VM without a slot. Prompts for a missing name and uses the installed template by default. Class defaults to `member`. Choose `test` or `service` for a workspace without shared storage. |
| `enroll NAME [--invalidate]` | Enrolls a stopped VM without an active snapshot. Use `--invalidate` before offline changes to managed SSH or the guest helper, then enroll again. |

Use a gzip-compressed template disk with its companion `vmlinux` and `template.json`. VM names start with a lowercase letter and have at most 20 lowercase letters, digits or hyphens. The names `root` and `ubuntu` are reserved for creation. If creation leaves a disk after enrollment fails, correct the reported problem and retry with `enroll`.

```sh
vmnook create demo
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
| `slot reconcile SLOT` | Retries the pending change for a blocked slot. Fix the cause reported by `slot status SLOT` first. |

```sh
sudo vmnook slot status
sudo vmnook slot assign 0 demo
sudo vmnook slot status 0
# If slot 0 is blocked and the cause has been fixed:
sudo vmnook slot reconcile 0
# When demo is stopped and no longer needs the slot:
sudo vmnook slot release demo
```

## Start, stop and suspend

| Command | What it does |
| --- | --- |
| `start NAME` | Boots or resumes an enrolled VM with a network slot. |
| `stop NAME [--abandon-snapshot]` | Flushes the guest disk and mounted shares before powering off an idle VM. For a suspended VM, `--abandon-snapshot` asks for confirmation and retires its snapshot. |
| `suspend NAME` | Saves an idle running VM's state and frees runtime capacity. The VM keeps its network slot. |
| `cold-boot NAME` | Boots from disk. For a suspended VM, moves the active snapshot to obsolete storage and discards its use for resume. |
| `force-suspend --below-priority N` | Suspends the lowest-priority eligible running VM with priority strictly below `N`. Skips queued work and can interrupt active work. |
| `idle set NAME --after DURATION` | Sets automatic suspend after confirmed idleness. Use seconds (`180` or `180s`), minutes (`3m`) or hours (`1h`). Requires the lifecycle watcher. |
| `acknowledge NAME` | Clears an uncertain request after interactive confirmation. The operator checks the Harness session first and resends manually if the turn is missing. |

Stop and suspend require an idle guest. Queued work, an active tracked shell or an unresolved request can block them. Use `status` to inspect the state. If a request reads `uncertain`, see [interrupted turns](runbook.md#interrupted-turns-and-connection-breaks).

```sh
sudo vmnook start demo
sudo vmnook idle set demo --after 15m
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

`gateway setup NAME --user USER (--port PORT | --origin HTTPS_URL) [--listen IP] [--certificate PATH --key PATH]` configures and enables browser access. The VM must be stopped, enrolled, assigned a slot and have no active snapshot.

Use `--port` to select the port on the host's LAN address. An explicit `--origin` must include HTTPS and a port. Use `--listen` for a DNS origin or when the host has multiple candidate addresses. A preissued certificate and key must reside under `/etc/harness-gateway/` and cover the origin.

```sh
sudo vmnook gateway setup demo --user demo-user --port 8443
sudo vmnook status demo
```

Set the new account's password at the prompt. Trust the generated certificate on the client if using a self-signed certificate. Open the reported Gateway URL and sign in. The VM starts on demand.

## Access

| Command | What it does |
| --- | --- |
| `access list [--vm NAME]` | Lists Gateway accounts, their assigned VMs and origins. |
| `access grant USER --vm NAME` | Adds a Gateway account for one stopped VM with a configured Gateway and matching policy. Prompts for a password. |
| `access reset-password USER` | Sets a new password and requires existing sessions to sign in again. |
| `access revoke USER` | Removes the grant. Live HTTP and WebSocket sessions lose access at the next authorization check. |
| `access check` | Checks Gateway config, accounts, session key and enrollment. Exits `3` on a failed check. |

After revoking an account on a running VM, stop the VM and run `policy bump` to record the new policy. Use `policy init` if policy is missing.

```sh
sudo vmnook access list --vm demo
sudo vmnook access grant demo-helper --vm demo
sudo vmnook access reset-password demo-helper
sudo vmnook access revoke demo-helper
sudo vmnook access check
```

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

`console NAME` opens the serial console of a running VM to one local client. Detach with Ctrl-]. Set the Linux login password at creation with `--guest-password` if you need to log in through the console. SSH password login is disabled.

```sh
vmnook create console-demo --guest-password
# Assign a free slot and start console-demo before attaching.
sudo vmnook console console-demo
```

## Model setup

| Command | What it does |
| --- | --- |
| `model set NAME --provider PROVIDER [--model MODEL] [--allow-ip IPV4 ...] [--replace-key]` | Sets the Harness web profile for direct provider access. Requires a stopped, enrolled VM without an active snapshot. |
| `model policy [--vm NAME] [--json]` | Shows the default and allowlist from the host proxy configuration. |

`model set` supports `deepseek` (default model `deepseek-flash`) and `opencode-go` (default model `deepseek-v4.1-flash`). If a host model allowlist is configured, the CLI checks OpenCode Go selections against it. Use one `--allow-ip` per approved provider IPv4 address to set hostname pins and HTTPS egress. Omit it when the route is already configured. The command prompts for a missing key. Use `--replace-key` to rotate it, then revoke the old credential at the provider. See [model proxy setup](model-proxy.md#configuration) for deployments that use host-held upstream credentials.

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

`destroy NAME` **permanently deletes the VM disk and its local state**, removes its units and revokes Gateway access. Backups and shared storage are retained. Stop the VM, retire any active snapshot and release any slot first. The command displays the disk path and asks you to type the VM name.

```sh
sudo vmnook stop demo && sudo vmnook slot release demo && sudo vmnook destroy demo
```

### Uninstall

`uninstall` runs the release installer's removal path and is available only for installations made by that installer. After confirmation it suspends running guests, waits for queued backups, removes the entry units, timers, CLI links and any data mount unit it owns, and keeps guest disks, backups, shared storage, `/etc/vm-lifecycle.json`, `/etc/vm-lifecycle` and `/etc/harness-gateway`. To remove one VM instead, use `destroy NAME`.

```sh
sudo vmnook uninstall
```

## Host utilities

`vmnook host` exposes the services, timers and installation tools behind the public commands. The branch does not appear in `vmnook help`; use `vmnook host COMMAND --help` for arguments. Run these commands on the host; most need sudo. Systemd starts the long-running services normally, so call them directly only for diagnostics and recovery.

### Services and reports

| Command | What it does |
| --- | --- |
| `host vm-lifecycle network\|launch\|tick\|rpc\|start\|cold-boot\|acknowledge\|status\|watch\|health\|policy\|force-suspend` | Lifecycle controller behind `vm-lifecycle.service` and the per-VM units. `network`, `launch`, `tick` and `rpc` are unit-side operations; `watch` runs the periodic watcher (`--interval`, default 5 seconds); `policy` takes the same actions as `vmnook policy`; `start`, `cold-boot`, `acknowledge`, `status` and `force-suspend` mirror the public commands; `health` prints the controller's health summary. |
| `host harness-gateway NAME --config PATH` | Per-VM HTTPS and WebSocket Gateway (`harness-gateway@NAME.service`). `--lifecycle` overrides `/etc/vm-lifecycle.json`. |
| `host vmnook-console serve --vm NAME --socket PATH PROGRAM...` | Serial console relay started by the VM unit. `attach --socket PATH` connects one local client and backs `vmnook console`. |
| `host model-proxy --config PATH [--check]` | Host model proxy service. `--check` validates the configuration and exits. |
| `host model-usage-report --month YYYY-MM` | Builds the monthly token and cost report from proxy logs. `--proxy-log`, `--provider-csv`, `--tz`, `--prices`, `--json-out` and `--markdown-out` override the defaults. |
| `host vmnook-alerts check\|status` | Evaluates failed VMs, probe streaks and stale backups. `check` delivers the configured webhook; `status` prints the current state. |
| `host vmnook-alert-sink` | Local webhook receiver on `127.0.0.1:18080`; appends JSON alerts to `/var/log/vmnook-alerts.jsonl`. |
| `host setup-pi-ssh` | macOS workstation bootstrap for SSH hosts and keys. `HOSTS` and `SSH_KEY` override the defaults. |

### Backups

| Command | What it does |
| --- | --- |
| `host vm-disk-backup snapshot VM DEST [--stop-post] [--interval-hours N]` | Backup engine used by the post-stop hook and the public `vmnook backup` commands. `snapshot --stop-post` is the throttled post-stop hook. `restore` and `copy` select the store with `--store` and take the VM, generation and destination positionally. |
| `host backup-to-synology VMS... [--store] [--dest] [--keep] [--origin] [--dry-run]` | Copies new generations to a mounted store and prunes old unpinned copies. The weekly timer runs it with `--origin timer`; `--dry-run` prints the plan. |
| `host install-vm-disk-backup VMS... [--store] [--interval-hours 24]` | Installs the post-stop backup hook for the named VMs. |
| `host install-backup-to-synology [--units-dir] [--dry-run]` | Installs the weekly NAS copy units. The timer needs `/mnt/synology-backup` and `BACKUP_VMS` in `/etc/default/backup-to-synology`. |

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
| `host export-storage-nfs [--refresh] [MEMBERS...]` | Rewrites the managed member and exchange NFS exports for the `MEMBERS` environment list or the named accounts. `--refresh` also verifies the active exports. |
| `host refresh-installed-storage` | Rebuilds the NFS exports for every installed member VM from the current slot table and verifies them. |
| `host smb-share` | Configures the Samba member and exchange shares. `MEMBERS`, `LAN_NET`, `MOUNT`, `SMB_CONF` and `SMB_DROPIN_DIR` override the defaults. |
| `host setup-ssd` | Partitions an empty data device and creates the ext4 mount unit. `DEV`, `MOUNT` and `LABEL` override the defaults; a foreign filesystem or partition table is refused. |
| `host bench-vm-ssd` | Runs the disk benchmark against an unmanaged VM. `VM`, `GUEST`, `BENCH_SSD` and `BENCH_SD` override the defaults. |
| `host wipe-old-vms [--yes] [--reboot]` | Destructive legacy teardown: removes old VM units and data below `VMS_DIR` and `OLD_BASE`. Preview without `--yes`. |
| `host install-vmnook-isolation [--vm NAME] [--dry-run] [--remove]` | Installs or removes the systemd isolation drop-in for a VM unit. |

### Installation and checks

| Command | What it does |
| --- | --- |
| `host install-vmnook-entry [--dry-run] [--upgrade] [--rollback] [--adopt-test NAME]` | Installs the host entry units and configuration. `--upgrade` runs the staged controller cutover and `--rollback` restores the previous one. |
| `host install-model-proxy [--config] [--units-dir] [--dry-run] [--remove]` | Installs or removes the host model proxy service. |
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
