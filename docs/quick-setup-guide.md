# VMNook quick setup guide

## Before you start

- Use a 64-bit ARM64 or x86_64 Debian, Ubuntu or Raspberry Pi OS host with systemd and root or `sudo` access. On a VPS, confirm that the host provides nested KVM or bare metal. Run `test -c /dev/kvm` and `grep -w memory /sys/fs/cgroup/cgroup.controllers` on the host. The installer also checks that KVM can create a VM. The ARM64 release includes the Raspberry Pi 4 snapshot fix.
- Verification on x86_64 is pending.
- Each VM defaults to 1 GiB RAM and one vCPU. Leave memory for the host. A 4 GiB ARM64 reference host ran two idle guests in [capacity tests](testing.md#capacity-and-start-to-ready-latency). For a clean install, leave 12 GiB plus twice the release archive size and 64 MiB on the data filesystem. This includes 6 GiB of temporary build space. Leave 128 MiB under `/usr/local/lib`. Allow additional space for snapshots and backups.
- Use a trusted network between the browser and the host. Have a DeepSeek API key ready for the first prompt. The example sends model requests directly to DeepSeek from the guest.

## 1. Install

The command below requires the first [published binary release](https://github.com/romanmigal/vmnook/releases), which is pending. Run it from the host or an interactive SSH session. If `curl` is missing, run `sudo apt-get update && sudo apt-get install -y curl ca-certificates` first. Omit `sudo` in a root shell.

```sh
curl -fsSL https://github.com/romanmigal/vmnook/releases/latest/download/install.sh -o vmnook-install.sh && sh ./vmnook-install.sh
```

The installer uses sudo, installs host packages with apt and checks KVM and available space before downloading and verifying the native VMNook and Firecracker executables. It then builds the guest template on the selected data filesystem. The build downloads Ubuntu Base and guest packages from Ubuntu, Node.js, DeepSeek Harness from npm, and a guest kernel from Firecracker's CI artifacts. Allow several minutes and outbound internet access. The installer runs directly on the host. Docker is optional for manual builds. Rerun the same installer to resume an interrupted release download or restart a failed guest build. Reinstalling the same release reuses its verified template.

For directory storage, press Enter twice to use `/var/lib/vmnook/data`. You can also choose a root-owned directory under `/srv`, `/var/lib` or `/opt` on the root filesystem. VMNook binds it to `/srv/ssd` with a persistent systemd mount unit. For a separate disk, choose an existing ext4 filesystem by UUID. The installer shows the device, size and mount point and asks for confirmation before mounting it at `/srv/ssd`. The filesystem and its contents are kept. An existing ext4 mount at `/srv/ssd` is reused. The build needs a writable mount that permits execution. Restore an expected SSD mount before retrying if the drive is absent.

The existing VM, NFS share and local backup paths remain under `/srv/ssd`. Member shared folders need a filesystem the Linux NFS server can export, such as ext4. The installer records its storage choice for reinstall and leaves existing fstab entries in place. Guest templates and kernels live in `/srv/ssd/template/release-TAG-ARCH`. Keep those paths available while VMs reference them. For the previous controller, use the [staged upgrade](runbook.md#upgrade-the-installed-controller).

## 2. Create a VM and assign a slot

```sh
vmnook create demo && sudo vmnook slot status
```

Pick a free slot from `slot status`. This example uses slot 0. Keep the VM stopped while you configure the model and Gateway.

```sh
sudo vmnook slot assign 0 demo
```

## 3. Add a browser workspace

Look up `api.deepseek.com` on the host and choose an approved IPv4 address from the output. Repeat `--allow-ip` for additional approved addresses. Enter the API key at the CLI prompt. See [model proxy setup](runbook.md#host-model-proxy) for host-managed credentials and budgets.

```bash
getent ahostsv4 api.deepseek.com
read -r -p 'Approved provider IPv4 address: ' PROVIDER_IP
sudo vmnook model set demo --provider deepseek \
  --allow-ip "${PROVIDER_IP:?set PROVIDER_IP to the approved address}"
```

Choose the host's LAN or VPN IPv4 address and an unused HTTPS port. Before starting the Gateway, restrict incoming traffic to that port to trusted clients in the host firewall and any VPS firewall. On a VPS with a public IPv4 address, use a private network or VPN address with `--listen`. Enter a separate Gateway password at the prompt.

```bash
ip -br -4 address show scope global
read -r -p 'Host LAN or VPN IPv4 address: ' GATEWAY_IP
sudo vmnook gateway setup demo --user demo-user --port 8443 \
  --listen "${GATEWAY_IP:?set GATEWAY_IP to the host LAN or VPN address}"
```

## 4. Open the workspace

If setup created a self-signed certificate, copy the public certificate from the path printed by setup to the client and trust it there. Open the exact HTTPS URL printed by setup and sign in with the Gateway account. The first authenticated visit starts the VM. Send a short prompt in Harness and wait for an answer.

New VMs default to sleep after 15 minutes of confirmed idle time. To check sleep and wake, run `sudo vmnook suspend demo` when the VM is idle, reopen the Gateway URL and confirm that the previous turn is visible. See the [runbook](runbook.md) for backups, recovery and shared folders.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The installer reports KVM is unavailable | Check that `/dev/kvm` exists and the host can create KVM guests. On a VPS, confirm nested virtualization with the provider. |
| The browser refuses the connection or rejects the certificate | Use the exact URL printed by setup, verify the client trusts the public certificate, and check the LAN or VPN route and firewall. Run `sudo vmnook access check` on the host. |
| The VM fails to boot | Check `sudo vmnook status demo` and `sudo vmnook health --nfs`. Run `sudo vmnook start demo` to diagnose boot from the host and inspect `sudo journalctl -u firecracker-demo.service -n 40 --no-pager`. |
| Harness opens but the model fails | Check the API key and quota. If the provider's IPv4 addresses changed, finish guest work, stop the VM, retire any active snapshot, and rerun `model set` with the current approved addresses. See [model setup](vmnook-cli.md#model-setup). |

## Uninstall and reinstall

```sh
vmnook uninstall
```

Uninstall runs locally and asks for confirmation. It uses VMNook's safe suspend procedure for running guests. If a guest is busy, finish its work and retry. Uninstall waits for the disk backups started by suspend. The command removes the release binaries and stops and removes VMNook-owned unit files. It retains VM disks, snapshots, templates and kernels, backups, shared files, host settings and keys. It keeps the `storage` account so shared files retain their owner, along with apt packages and pre-existing fstab entries. It prints the saved storage location. Run the same release installer to restore the command, the systemd units and the saved storage mount.
