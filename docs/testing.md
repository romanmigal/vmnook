# Testing and acceptance

Use a dedicated VM or an approved scratch copy. Choose free slots and ports. Keep test disks, kernels and backup stores separate from live artifacts. Record the date, versions, commands and observed results. Keep credentials and member data out of test evidence.

## Security checks

CI audits the committed `Cargo.lock` against the [RustSec advisory database](https://rustsec.org/). Run the same check locally with Docker. It fetches the locked packages and the registry index so the audit can also reject versions withdrawn from crates.io.

```bash
docker run --rm -v "$PWD:/repo:ro" -w /repo rust:1.88.0-alpine3.22 \
  sh -ec 'apk add --no-cache ca-certificates git cargo-audit; cargo fetch --locked; cargo-audit audit --deny yanked'
```

Review advisories against the enabled features and rerun the Linux tests after updating dependencies. CI actions use full commit IDs. Check each release and its source commit before updating those pins.

The Gateway and model proxy tests cover ambiguous headers, key permissions, linked files and provider transport. The admin tests use temporary disks and JSON stores to exercise grant checks. Template capture checks for nested credentials and verifies the source stays intact. Use synthetic credentials throughout.

## Model request filter

Use the static Linux binary and the Python standard library in a disposable Linux environment with `ip` and `unshare`. The test namespace has only loopback and a synthetic guest address.

```sh
sudo unshare --net -- sh tests/run_model_dlp.sh /path/to/vmnook
```

The [DLP test](../tests/model_dlp.py) exercises both managed providers with and without a budget, checks the exact receiver payload, revokes an assignment mid-upload, and verifies that a failed audit write prevents forwarding. The mock sees exactly two allowed POSTs per combination.

A separate OpenCode Go scenario checks that distinct sessions get different IDs and that missing, empty and duplicate headers select the same fallback ID. It verifies that IDs survive a proxy restart, change after VM reassignment and stay out of both logs.

The [factory test](../tests/factory_protocol.py) checks activation, restore, service VMs, slot rotation and enforcement while the proxy is disabled in an isolated root with a simulated service manager.

### Firecracker acceptance

Use an isolated test host with KVM, a private backup store, a clean test guest and no route to the public internet. In that environment only, resolve the configured provider hostname to a local HTTPS receiver with a test certificate. Trust its CA in the proxy service via `SSL_CERT_FILE`. Keep the normal provider URL and TLS checks. Use synthetic credentials and record only counts and assertion results at the receiver. Have it return a known answer for both JSON and SSE.

1. Enable the [sample policy](model-dlp.md) with no bindings. Create a test VM, assign a slot and check for HTTP 403 with zero receiver calls. Bind the current assignment to `support`. Verify a clean request and a masked request before relying on any negative result. Check the actual received body for both replacement tags and absence of the input email and phone. Run `vmnook ask` with the sample dictionary term and expect a nonzero exit, 422 and no new receiver call.
2. Record the guest boot ID and a checksum of a random file in `/dev/shm`. Suspend the VM and confirm the Firecracker unit is inactive. Change the profile to `ops` at a higher revision. Resume with `vmnook sh --start`, verify the same boot ID and checksum, then repeat the contact request. Expect 422. A clean request must still reach the receiver. Also exercise `vmnook ask --start --stop` from a suspended state.
3. Use a second, isolated TCP endpoint behind the test uplink. Confirm the host can reach it. Check the guest connection fails and increments the guest firewall drop counter before and after resume, and with the proxy disabled. Check all three internet grants and proxy detach are refused. With the proxy running, temporarily move the policy aside or make the decision log unsafe. Each fault must give 503 with zero new calls. Restore the files and verify service recovery.
4. Back up the stopped guest. Test a new slot and a [live restore](runbook.md#restore) to the original slot. Each assignment must get a new generation. Verify that the previous token gets 401 even after rebinding, that a new token without a binding gets 403, and that only a current binding restores access. Compare receiver counts with `requests.jsonl` and `dlp-decisions.jsonl`. Check both logs for synthetic markers.

## Release installation acceptance

Run on a clean Raspberry Pi ARM64 host, an ARM64 KVM VPS and an x86_64 KVM VPS. Use a disposable host, a free slot and test data. Exercise the directory choice on one host and the UUID choice on a host with a spare ext4 volume. Record the OS version, host kernel, architecture, release tag and Firecracker version. Record the result for each host in the release notes.

Download the candidate assets on an authenticated maintainer workstation. Set `TAG` to the draft tag and `ARCH` to the target host's `aarch64` or `x86_64`.

```sh
assets=$(mktemp -d)
gh release download "${TAG:?set the draft tag}" --repo romanmigal/vmnook \
  --pattern install.sh --pattern "vmnook-linux-${ARCH:?set the target architecture}.tar*" \
  --dir "$assets"
```

Copy that directory to the test host and run the following from the directory in an interactive terminal. The installer reads the local archive and manifest. It needs internet access to install host packages and build the guest template.

```sh
sh ./install.sh --bundle-dir .
vmnook create demo
sudo vmnook status demo --json
sudo vmnook slot status
vmnook create
```

Enter `prompt-demo` when prompted. Check that both VMs are enrolled and stopped with no slot. Confirm the installer builds the template on the first run and reuses it when run again with the same assets. With slot 0 free, use a temporary SSH key to boot and inspect `demo`. Give the key an empty passphrase when asked.

```sh
check_dir=$(mktemp -d)
ssh-keygen -t ed25519 -f "$check_dir/guest"
sudo vmnook ssh authorize demo --key "$check_dir/guest.pub"
sudo vmnook slot assign 0 demo
sudo vmnook start demo
guest_ssh() {
    sudo ssh -i "$check_dir/guest" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=3 \
      -o HostKeyAlias=vmnook-demo \
      -o UserKnownHostsFile=/etc/vm-lifecycle/known_hosts \
      -o StrictHostKeyChecking=yes demo@172.16.0.2 "$@"
}
wait_guest_ssh() {
    attempts=30
    until guest_ssh true; do
        attempts=$((attempts - 1))
        [ "$attempts" -gt 0 ] || return 1
        sleep 2
    done
}
wait_guest_ssh &&
guest_ssh 'set -e; uname -m; /usr/bin/env PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin dsh --version; printf "release check\n" > ~/.vmnook-release-check; sync'
test "$(printf 'guest input\n' | sudo vmnook sh demo 'read -r line && echo "$(id -un): $line"')" = "demo: guest input"
status=0
sudo vmnook sh demo 'exit 42' || status=$?
test "$status" -eq 42
findmnt --mountpoint /srv/ssd
disk_inode=$(sudo stat -c %i /srv/ssd/vms/demo/rootfs.ext4)
```

For directory storage, compare the disk's device and inode under the chosen directory and under `/srv/ssd/vms/demo`. For ext4 storage, check the mounted filesystem UUID. Expect `aarch64` in the ARM64 guests and `x86_64` in the x86_64 guest. Compare the Harness version to the local template's `versions.txt`.

```sh
sh ./install.sh --bundle-dir .
vmnook uninstall
sh ./install.sh --bundle-dir .
test "$(sudo stat -c %i /srv/ssd/vms/demo/rootfs.ext4)" = "$disk_inode"
sudo vmnook status demo
sudo vmnook start demo
wait_guest_ssh &&
guest_ssh 'test "$(cat ~/.vmnook-release-check)" = "release check"'
```

Confirm the uninstall prompt. Give Harness time to finish starting before suspending a newly booted guest. If the guest is busy, wait until it is idle. Check that the release command and owned units are gone after uninstall, and that unrelated units, packages and fstab entries remain. Use the [GICv2 regression](#kvm-regression) on a Pi 4.

Use the [browser setup](quick-setup-guide.md#3-add-a-browser-workspace) to complete a prompt on each architecture. Leave the tab open through sleep and [test **Wake up** with a draft and an idle terminal](lan-gateway.md#acceptance-on-a-dedicated-guest). Check that the session history is intact. Record the result separately from the SSH boot check.

On an idle VM with a configured model, run `sudo vmnook ask --start --suspend prompt-demo 'Reply with just the number 42.'`. Check the answer on stdout, the exit code and the suspended state. Repeat with a direct provider and a managed model proxy. These checks send real model requests.

The following protocol test runs in a disposable container. It uses real bind and loop-backed ext4 mounts and fixtures for systemd, Firecracker, the successful KVM probe and the guest build. It covers build failure and retry, verified template reuse, a damaged archive, a resumed download, a busy guest and a disconnected volume.

```sh
docker run --rm --privileged -v "$PWD:/source:ro" ubuntu:24.04 sh /source/tests/install_protocol.sh
```

Guest template builds download packages and run npm lifecycle scripts as an unprivileged user in the guest root. npm runs in a separate process and mount namespace, with access to the build host's network. Use a disposable build host or container with network access limited to the required package sources if it can reach private services.

## Preparing a release

1. Check the latest public release and choose the next version. Set it in `Cargo.toml` and update the VMNook entry in `Cargo.lock`. Add the user-facing changes and any known limits to [Release notes](../RELEASE-NOTES.md).
2. Push the matching version tag to run the [release workflow](../.github/workflows/release.yml). It tests a native guest build on both architectures and uploads the host archives, their SHA-256 manifests and the tag-specific installer to a draft release.
3. Verify that both archives contain the VMNook and Firecracker executables, the VMNook license and Firecracker notices. The installer builds the guest disk and fetches its kernel on the target host. Check the [Firecracker source](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0) and the [ARM64 patch](firecracker-gicv2-build.md) against the shipped binaries.
4. Complete [release installation acceptance](#release-installation-acceptance) from the draft assets. Use the matching entry from [Release notes](../RELEASE-NOTES.md) for the GitHub release and include the tested host configurations and known limits. Record the publication date and link in the release history when you publish.
5. From a clean host without GitHub credentials, repeat the [quick setup](quick-setup-guide.md#1-install) from the public download URL. Verify the installer and that the browser workspace returns a model response.

## Update acceptance

Follow the [update runbook](runbook.md#update-guest-software-kernel-and-firecracker). Record the original versions and a restorable backup before applying a change.

### KVM regression

From the patched Firecracker source on a GICv2 host with KVM, run the snapshot regression with the build toolchain.

```bash
cargo test --release -p vmm test_save_restore_banked_dist_regs
```

With a fresh snapshot, verify that a guest timer advances after resume and that a new guest process runs successfully.

### Offline guest checks

With the updated guest root mounted at `"$work/guest-root"`, compare the runtime versions and native modules with the local template's manifests.

```sh
sudo chroot "$work/guest-root" /opt/node/bin/node --version
sudo chroot "$work/guest-root" /usr/bin/env PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin dsh --version
sudo chroot "$work/guest-root" /opt/node/bin/node -e '
const { createRequire } = require("node:module");
const load = createRequire("/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json");
load("node-pty"); load("koffi"); console.log("Native addons loaded");'
```

Use `versions.txt` and `template.json` from the exact template being tested.

### Cold-boot smoke

```bash
sudo vmnook cold-boot lifecycle-test
sudo vmnook status lifecycle-test
sudo vmnook health
```

Open the Gateway and complete a prompt. Check the expected guest kernel, Harness version, shared mounts if configured, and the activity probe. Verify that the backup restores to scratch. Rehearse a live rollback on the test VM before deploying a different version to member VMs.

## 4. Lifecycle acceptance on `lifecycle-test`

Use an enrolled test VM with a free network slot and a Gateway account. Choose a timeout long enough to finish the check.

```bash
sudo vmnook idle set lifecycle-test --after 3m
sudo vmnook start lifecycle-test
sudo vmnook status lifecycle-test
sudo vmnook stop lifecycle-test
```

Before stopping the VM, exercise these cases through the Gateway.

| Case | Expected result |
| --- | --- |
| Idle guest | It suspends and frees runtime capacity. Revisiting the workspace restores the session. |
| Upgrade with a suspended test VM under idle management | The next lifecycle check prunes verified inactive generations without waking the VM. The active snapshot and recovery archives survive. Resume still works. |
| Interrupted restore with an obsolete active snapshot | The preview shows zero eligible bytes. Both manual and automatic cleanup preserve the older generations. |
| Start queued while a saved VM is paused | The watcher leaves the paused process available for resume. Cleanup waits for a later stop or lifecycle check. |
| Work during the final idle probe | The turn proceeds once and the timer resets. |
| Turn after stop commitment | The Gateway waits for wake and delivers the turn once. |
| Active turn or detached Harness job | Probe reports busy and keeps the VM running. |
| User web terminal at the default Bash prompt | The guest can suspend with the terminal open. After resume the prompt accepts input. |
| Web terminal running `read -r answer`, `sleep 60` or `sleep 60 &` | Each case keeps the guest busy until the command finishes, including the background job. |
| Type during the final idle probe or filesystem flush | Input registered before stop commitment cancels automatic sleep and arrives once. Attaching or resizing the terminal leaves the timer unchanged. |
| Missing or malformed DSH prompt record for a sleeping foreground Bash | The probe reports unknown, keeps the VM awake and counts toward the repeated probe warning. |
| Unavailable activity probe | Probe reports unknown and leaves the VM running. Repeated failures produce a health warning. |

Repeat the web terminal cases on a VM created from the candidate template after a Harness update. Start with one idle session, open two default terminals and verify `idle` with both prompts visible. Run `read -r answer` in one, confirm `busy`, then press Enter and confirm `idle` again. Check the latest probe timestamp after each step. This exercises the installed DSH shell hooks and terminal API that the guest protocol fixture simulates.

For a restart that discards guest memory, verify that the UI still opens the session and reports any interrupted turn. See [Gateway acceptance](lan-gateway.md#acceptance-on-a-dedicated-guest) for authentication and capacity checks.

## 5. Backup and restore rehearsal

Run on a test host with its own local backup store and a mounted external store. Take two backups of a stopped test VM. Check that unchanged chunks share an inode on the local filesystem. Copy a generation to separate storage, compare its manifest and restore it to scratch.

```bash
sudo vmnook backup create lifecycle-test
sudo vmnook backup create lifecycle-test --name restore-check
sudo vmnook backup copy lifecycle-test --to /mnt/test-backups
sudo vmnook backup list lifecycle-test --from /mnt/test-backups
sudo vmnook backup restore lifecycle-test 20260101T120000Z-000001 \
  --from /mnt/test-backups --to /srv/test-restore/lifecycle-test --scratch
```

Use the generation ID from the listing. The scratch destination must be absent and end in the VM name. Verify the restored disk and metadata against the manifest. See the [backup runbook](runbook.md#back-up-and-restore-vm-disks) for retention and live recovery.

## Session retention measurement

On a scratch copy with a large history, record session IDs and activity probe duration before and after the [archive and restore procedure](runbook.md#archive-old-harness-sessions-offline). Keep the archive manifest and verify the restored tree. The activity probe has a 15-second default budget. For a live-turn acceptance test, use an approved provider route and check unfinished work separately from saved history.

## Capacity and start-to-ready latency

Start VMs up to the configured runtime limit. Confirm that one more start is refused and running guests stay healthy. Free a runtime slot and retry. Measure cold boot, resume and connection to an already-running VM from navigation to an active editor. Record VM and browser versions, workload and sample count.

Reference measurements on 2026-12-05 used a 4 GiB ARM64 host, two runtime slots and 1 GiB / one vCPU per guest. The deployment used an older controller. These figures describe that run.

| Browser path               |   HTML | Active editor | First WebSocket frame |
| -------------------------- | -----: | ------------: | --------------------: |
| Cold boot, median of three | 56.6 s |        61.4 s |                59.4 s |
| Resume, median of three    |  5.3 s |        10.1 s |                 8.6 s |
| Connect, one sample        | 0.27 s |         5.7 s |                 4.4 s |

Cold and connect exceeded that run's 60 s and 5 s editor targets. Resume met its 15 s target. Two concurrent cold boots took 79.1 s and 84.3 s to an idle guest probe, with peak process RSS of 660 MB and 654 MB. No OOM or forced suspend was observed. No additional workload ran inside the guests.

On a Raspberry Pi 4, writing a 1 GiB memory snapshot took 33.0 s on SD and 4.0 s on USB SSD. Firecracker API resume took about 0.025 s on both devices. These storage measurements predate the release installer and measure different work from browser readiness.

## Known acceptance gaps

- An earlier update rehearsal kept the software versions fixed. A version-changing update and live rollback still need verification.
- Restoring the VM disk to a scratch directory passed. Restoring to a clean host and checking scheduled NAS retention still need verification.
- The sleep and wake checks covered idle guests and saved history. Continuing a real model turn across suspend and resume remains unverified.

## 11. Isolation tests

Use an authorized guest and repeat after changes to networking, SSH or shared folders. Record each expected and observed result.

| Check | Expected result |
| --- | --- |
| Read another guest disk, key or the host audit | Paths and data are unavailable to the guest. |
| Open another guest's SSH or Harness, reach the host control socket or connect to a LAN host | Access is denied. |
| Connect to an unapproved public endpoint, then to the configured model endpoint | First connection is denied, second succeeds when configured. |
| Mount a member's NFS folder and `exchange`, then another member's folder | Own folder and exchange work, the other member's folder is denied. |
| Use the same member's SMB credentials from a LAN client | The same folder policy applies. |
| Start another VM, change host policy or use owner SSH features through managed access | Access is denied. |

See the [permissions matrix](permissions.md) for the intended policy.

### Internet grants

The Linux namespace test runs two guest interfaces and a routed upstream with a controlled DNS server. The `linux-network` CI job builds the test executable before entering private mount and network namespaces. Run the same check in a disposable Linux container.

```sh
docker run --rm --privileged -v "$PWD:/source:ro" -w /source rust:1.88.0-alpine3.22 sh -ec '
  apk add --no-cache ca-certificates curl iproute2 iptables musl-dev nftables openssh openssl python3 util-linux
  mkdir -p /etc/netns
  ssh-keygen -A
  export CARGO_TARGET_DIR=/tmp/vmnook-target
  sh tests/run_internet_network.sh
'
```

On an isolated KVM host, repeat with two managed Firecracker VMs and a controlled upstream. Record the VM class and the result of each check.

| Action | Expected result |
| --- | --- |
| Start a legacy VM with no internet grant. Set the first grant while stopped and cold-boot it. | The baseline denies unapproved traffic. After the cold boot, a regular process resolves names through the VMNook DNS path. |
| Grant `--all` to one VM. Try HTTPS, SSH and UDP on both VMs, then probe the LAN, host and peer guest. | The granted VM reaches the upstream services. Its peer keeps its independent policy. Local isolation and IPv6 blocking remain in effect. |
| Point two names at one IP. Grant `--only` for one name, then test direct IP, a redirect and a TLS connection with a different HTTP Host. | Only HTTP and HTTPS to the listed name succeed. |
| Exclude one of the shared names with `--except`. Change its DNS answer and then let the TTL expire while DNS is down. | All current A records are blocked on every protocol. Other public IPv4 works until the DNS set expires. Status reports the block and the remaining extra access resumes after recovery. |
| Switch from `--all` to a restricted mode and revoke during traffic in both directions. Keep a member NFS or approved model-proxy connection open. | Forbidden traffic stops. The locally approved connection continues and baseline direct rules return after revocation. |
| Suspend a prepared VM, change its grant, and attempt resume. Reboot the host and repeat after revocation. Release the slot and assign it to the other VM. | The old snapshot is rejected. Cold boot applies the persisted policy. The replacement VM keeps its own policy. |
| Repeat the same grant, then send a grant with a URL, IP literal or mixed modes. | The repeated grant keeps the epoch. Invalid input leaves metadata and firewall policy intact. |

## Administration and browser tests

Run the following checks on Linux with Python 3.12, OpenSSL and Node.js. The Python tests use temporary directories, fake inventories, isolated terminals and a loopback TLS connection. No running VM, provider key or host credentials are needed.

```sh
python3 -B tests/admin_guest.py
python3 -B tests/admin_host.py
node --check src/admin/admin.js
node tests/wake_client.cjs
```

For the portal test, install the Python Playwright package in a development environment. Use a local Chromium executable or install the browser supplied with Playwright. The test serves synthetic pages and intercepts the WebSocket connections.

```sh
python3 -m pip install playwright==1.66.0
python3 -m playwright install chromium --only-shell
python3 -B tests/admin_panel.py
```

For an existing browser, skip the browser installation and run `CHROMIUM=/path/to/chrome python3 -B tests/admin_panel.py`. Check that waking the guest leaves the host terminal connected and preserves unsubmitted input. The Linux tests below also exercise the compiled Gateway and verify that a slow session check leaves the terminal responsive.

## Rust ARM64 development checks

This repository contains the Rust implementation. Run the operational procedures above to verify a live deployment.

Run from the repository root in an ARM64 Linux build container. The CI job uses `rust:1.88.0-alpine3.22` with `binutils`, `busybox-static`, `coreutils`, `e2fsprogs`, `e2fsprogs-extra`, `jq`, `musl-dev`, `openssl`, `python3`, `rsync` and `tzdata`. The chroot checks require root inside the disposable container. Python runs the fixture driver outside the chroot.

```sh
export CARGO_TARGET_DIR=/tmp/vmnook-target
rustup component add clippy
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release --target aarch64-unknown-linux-musl --bin vmnook
cargo test --locked --release --target aarch64-unknown-linux-musl --test tls
mkdir -p /work/dist
install -m 755 "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/vmnook" /work/dist/vmnook
python3 tests/check_arm64_release.py /work/dist
python3 tests/clean_root.py /work/dist/vmnook tests/fixtures/legacy/vm-disk-backup.py
python3 tests/guest_protocol.py /work/dist/vmnook
python3 tests/factory_protocol.py /work/dist/vmnook
python3 tests/admin_gateway.py /work/dist/vmnook
python3 tests/console_protocol.py /work/dist/vmnook
python3 tests/alert_sink.py /work/dist/vmnook
python3 tests/template_capture.py /work/dist/vmnook
python3 tests/model_proxy.py /work/dist/vmnook
python3 tests/model_usage.py /work/dist/vmnook
python3 tests/upgrade_protocol.py /work/dist/vmnook
sha256sum /work/dist/vmnook
```

The host fixtures use synthetic systemd and mount responses. They use real PTYs, locks, Unix sockets, file operations, HTTPS and WebSocket connections. Use the KVM acceptance sections above to test on an isolated host with the matching Firecracker and systemd versions.

To inspect generated unit files, set `VMNOOK_TEST_UNITS` to an empty output directory when running `tests/factory_protocol.py`. In a disposable Debian installation, copy the output and its drop-ins under `/etc/systemd/system`, install the tested ELF under `/usr/local/bin`, and run `systemd-analyze verify /etc/systemd/system/vm-lifecycle.service /etc/systemd/system/harness-gateway@.service /etc/systemd/system/firecracker-*.service`. Checking effective service properties after a reload requires running systemd.
