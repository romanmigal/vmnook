# VMNook quick setup guide

## Hardware requirements

For one VM, start with this host configuration.

- **CPU.** At least 2 cores or VPS vCPUs and working KVM on 64-bit ARM or x86. A Raspberry Pi 4 has four cores.
- **RAM.** 4 GB. Each VM defaults to 1 GiB RAM and one vCPU.
- **Storage.** A 32 GB or larger SSD for VM data. Use ext4 and check the free-space requirement below. Allow more space for extra VMs, snapshots and backups.

## Before you start

- Use a 64-bit ARM64 or x86_64 Debian, Ubuntu or Raspberry Pi OS host with systemd and root or `sudo` access. The ARM64 release includes the Raspberry Pi 4 snapshot fix.
- VMNook was tested on Raspberry Pi 4 (ARM64) and Intel Core i5 (x86_64). [Tested configurations and results](../RELEASE-NOTES.md#v022--2026-12-09)
- Leave memory for the host. A 4 GiB ARM64 reference host ran two idle guests in [capacity tests](testing.md#capacity-and-start-to-ready-latency).
- Use a trusted network between the browser and the host. Have a DeepSeek API key ready for the first prompt. The example sends model requests directly to DeepSeek from the guest.

Run these checks on the host before installing.

**KVM**

```sh
test -c /dev/kvm && echo "KVM device found" || echo "KVM device missing"
```

`KVM device found` confirms that `/dev/kvm` is a character device. The installer also opens the device and asks KVM to create a VM. If the device is missing, use a 64-bit kernel with KVM support on Raspberry Pi. On a VPS, check whether your provider offers working nested KVM or bare metal.

**Memory cgroup controller**

```sh
grep -w memory /sys/fs/cgroup/cgroup.controllers
```

The output should include `memory`. If there is no match, enable the controller in the host's boot configuration so systemd can enforce VM memory limits. On Raspberry Pi OS, append `cgroup_enable=memory cgroup_memory=1` to the existing line in `/boot/firmware/cmdline.txt`. Keep the file on one line, reboot and rerun the checks. [Raspberry Pi OS memory cgroup setup](https://github.com/RPi-Distro/pi-gen/issues/917)

**Storage**

Use an ext4 SSD for VM data. On a Raspberry Pi, you can keep the host OS on the microSD card and use a USB SSD for VM disks, snapshots and backups. VM disks make frequent small reads and writes, so a microSD card or slow hard drive can make boot and disk-heavy guest work take longer. Slow writes also delay suspend. In a Raspberry Pi 4 test, writing a 1 GiB memory snapshot took 33 seconds on the SD card and 4 seconds on a USB SSD. [Storage measurements](testing.md#capacity-and-start-to-ready-latency)

For a clean install and the first VM, leave **12 GiB plus twice the release archive size plus 64 MiB free** on the data filesystem. The 12 GiB covers 6 GiB of temporary space for the guest template build, a 4 GiB disk for the first VM and a 2 GiB reserve. Leave at least 128 MiB free on the filesystem that contains `/usr/local/lib`. Budget extra space for additional VMs, snapshots and backups.

Use `df -h` on the chosen data filesystem and on `/usr/local/lib` to check the available space. If the SSD is already mounted at `/srv/ssd`, run `df -h /srv/ssd /usr/local/lib`.

## 1. Install

Run the command below from the host or an interactive SSH session. It downloads the installer from the [latest published release](https://github.com/romanmigal/vmnook/releases/latest). If `curl` is missing, run `sudo apt-get update && sudo apt-get install -y curl ca-certificates` first. Omit `sudo` in a root shell.

```sh
curl -fsSL https://github.com/romanmigal/vmnook/releases/latest/download/install.sh -o vmnook-install.sh && sh ./vmnook-install.sh
```

The installer uses sudo, installs host packages with apt and checks KVM and available space before downloading and verifying the native VMNook and Firecracker executables. It then builds the guest template on the selected data filesystem. The build downloads Ubuntu Base and guest packages from Ubuntu, Node.js, DeepSeek Harness from npm, and a guest kernel from Firecracker's CI artifacts. Allow several minutes and outbound internet access. The installer runs directly on the host. Docker is optional for manual builds. Rerun the same installer to resume an interrupted release download or restart a failed guest build. Reinstalling the same release reuses its verified template.

The template build runs npm lifecycle scripts as an unprivileged user with access to the build host's network. If the host can reach private services, restrict build traffic to approved package sources.

To configure the optional administrator during installation, pass `--with-admin`. The installer finishes the base installation first and then starts the same interactive setup as `sudo vmnook admin setup`. If setup is interrupted or fails, the base host remains usable; rerun `sudo vmnook admin setup` to continue. Without the flag, the installer prints that command at the end.

```sh
curl -fsSL https://github.com/romanmigal/vmnook/releases/latest/download/install.sh -o vmnook-install.sh && sh ./vmnook-install.sh --with-admin
```

The installer reuses a saved storage configuration or an ext4 filesystem already mounted at `/srv/ssd` without prompting. Restore an expected SSD mount before retrying if the drive is absent.

On a first install with no saved storage configuration or existing mount at `/srv/ssd`, the installer prompts for a storage choice:

- **Directory.** Press Enter twice to use `/var/lib/vmnook/data`. You can also choose a root-owned directory under `/srv`, `/var/lib` or `/opt` on the root filesystem. VMNook binds it to `/srv/ssd` with a persistent systemd mount unit.
- **Separate ext4 disk.** Choose option 2 and enter the filesystem UUID. The installer shows the device, size and UUID and asks for confirmation before mounting it at `/srv/ssd`. The filesystem and its contents are kept.

The guest template build needs a writable mount that permits execution.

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

Run these steps on the host with `demo` assigned a slot and still stopped.

If you created `demo` with the [automatic model proxy](model-proxy.md#enable-automatic-setup) running, slot assignment has already connected Harness to the proxy. Continue with [choosing a Gateway address and port](#33-choose-a-gateway-address-and-port).

### 3.1. Choose a model provider and look up its IPv4 addresses

Harness can use DeepSeek directly or reach a DeepSeek model through another supported provider. Use the API key issued by the provider you choose.

- **DeepSeek API.** Use a DeepSeek API key and run `getent ahostsv4 api.deepseek.com`.
- **OpenCode Go.** Use a key from your OpenCode Go subscription and run `getent ahostsv4 opencode.ai`.

The first column lists the IPv4 addresses. An address can appear on several lines with different socket types, such as `STREAM`, `DGRAM` and `RAW`. If the hostname resolves to multiple distinct IPv4 addresses, include all of them with one `--allow-ip` per address.

### 3.2. Configure the provider in the VM

Run the command for your provider. Replace `IPV4` with an address from the lookup and append another `--allow-ip IPV4` for each additional distinct address.

```sh
# Direct DeepSeek API
sudo vmnook model set demo --provider deepseek --allow-ip IPV4

# OpenCode Go subscription
sudo vmnook model set demo --provider opencode-go --allow-ip IPV4
```

For example, this lookup on a Raspberry Pi returned two distinct OpenCode Go addresses.

```console
$ getent ahostsv4 opencode.ai
8.47.69.0       STREAM opencode.ai
8.47.69.0       DGRAM
8.47.69.0       RAW
8.6.112.0       STREAM
8.6.112.0       DGRAM
8.6.112.0       RAW
```

To switch a running VM named `prompt-demo` to OpenCode Go, stop it first and pass each address once. Use the addresses from your own lookup.

```sh
sudo vmnook stop prompt-demo &&
sudo vmnook model set prompt-demo --provider opencode-go \
  --allow-ip 8.47.69.0 \
  --allow-ip 8.6.112.0
```

The command configures Harness for the next boot. `--allow-ip` lets the VM connect to the approved addresses on TCP port 443. Enter the chosen provider's API key at the CLI prompt. [Host-managed credentials and budgets](runbook.md#host-model-proxy)

For an optional host administration VM, use the `--with-admin` installer flag in [step 1](#1-install) or run `sudo vmnook admin setup` after the base installation. See [step 5](#5-optional-admin-access).

### 3.3. Choose a Gateway address and port

```sh
ip -br -4 address show scope global
sudo ss -ltn 'sport = :8443'
```

The first command lists host IPv4 addresses. Choose a private LAN or VPN address that your browser can reach.

The second command checks for TCP listeners on port 8443. If it prints only the table header, no TCP socket is listening on that port. If it lists a listener, choose another port and use it in both the check and the setup command below. Reserve port `8440` for the shared sign-in page. Restrict incoming traffic to both ports to trusted clients in the host firewall and any VPS firewall.

### 3.4. Set up the HTTPS Gateway

```bash
read -r -p 'Host LAN or VPN IPv4 address: ' GATEWAY_IP
sudo vmnook gateway setup demo --user demo-user --port 8443 \
  --listen "${GATEWAY_IP:?set GATEWAY_IP to the host LAN or VPN address}"
```

Setup starts an HTTPS Gateway for `demo` on the chosen address and port and creates the browser account `demo-user`. Enter a separate Gateway password at the prompt. Setup prints the HTTPS URL and, if it creates a self-signed certificate, the path to the public certificate.

## 4. Open the workspace

Use the [shared sign-in page](lan-gateway.md#shared-sign-in-on-one-host) on port `8440` to choose a VM on this host. You can also open the Gateway URL printed during setup.

### 4.1. Trust the Gateway certificate

If Gateway setup generated a self-signed certificate, install its public `.crt` file on each device you use to sign in. By default, one certificate covers the shared page on port `8440` and all direct Gateways on the same host. Repeat for each host. Use the certificate path printed by setup and keep the private key on the host.

For a phone, skip to [Android and iPhone](#android-and-iphone). For a desktop browser, follow the steps below.

On the VMNook host, make a readable copy of the public certificate in your SSH user's home directory.

```sh
sudo install -m 0644 /etc/harness-gateway/host.crt "$HOME/vmnook-gateway.crt"
```

On your computer, download that copy. Replace `USER@HOST` with the SSH login you use for the VMNook host. You can run this in a terminal on macOS or Ubuntu, or in PowerShell on Windows with the OpenSSH client installed.

```sh
scp USER@HOST:vmnook-gateway.crt .
```

#### macOS

1. Open **Keychain Access** using Spotlight and select the **login** keychain.
2. Drag `vmnook-gateway.crt` from Finder into Keychain Access.
3. Open the imported **VMNook Gateway** certificate. Expand **Trust**, set **Secure Sockets Layer (SSL)** to **Always Trust** and close the certificate window. Confirm the change if macOS asks.

[Apple certificate import guide](https://support.apple.com/en-ca/guide/keychain-access/kyca2431/mac) · [Apple trust settings guide](https://support.apple.com/en-euro/guide/keychain-access/kyca11871/mac)

#### Windows

In PowerShell, from the folder containing the downloaded file, add the certificate to **Trusted Root Certification Authorities** for your Windows user. Confirm the import if Windows asks.

```powershell
certutil -user -addstore Root .\vmnook-gateway.crt
```

[Microsoft certificate import reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil#-addstore)

#### Ubuntu

In a terminal, from the folder containing the downloaded file, install the certificate in Ubuntu's system trust store.

```sh
sudo install -m 0644 vmnook-gateway.crt /usr/local/share/ca-certificates/vmnook-gateway.crt
sudo update-ca-certificates
```

If your browser uses its own certificate store, import the same file there as a trusted authority for websites. [Ubuntu trust store guide](https://ubuntu.com/server/docs/how-to/security/install-a-root-ca-certificate-in-the-trust-store/)

#### Android and iPhone

On the VMNook host, export the public certificate in DER format and check its CA flag and SHA-256 fingerprint.

```sh
sudo openssl x509 -in /etc/harness-gateway/host.crt -outform DER > "$HOME/vmnook-mobile.crt"
openssl x509 -inform DER -in "$HOME/vmnook-mobile.crt" -noout -ext basicConstraints
openssl x509 -inform DER -in "$HOME/vmnook-mobile.crt" -noout -sha256 -fingerprint
```

Only proceed if the output includes `CA:TRUE`. If it is missing, [configure the Gateway](vmnook-cli.md#gateway-setup) with a certificate issued by a CA your phone trusts.

On your computer, replace `USER@HOST` with your SSH login and download the file.

```sh
scp USER@HOST:vmnook-mobile.crt .
```

Transfer only `vmnook-mobile.crt` directly to your phone, for example over USB or AirDrop. Install one host at a time because all generated certificates have the name **VMNook Gateway**.

Trusting a root certificate can affect other websites. If the phone shows a SHA-256 fingerprint, compare it with the host's output. Stop if they differ.

##### Android

1. Save the file in **Downloads**. In **Settings**, search for **Install a certificate**. On a [Pixel](https://support.google.com/pixelphone/answer/2844832?hl=en), look under **Security & privacy → More security settings → Encryption & credentials**.
2. Tap **Install a certificate → CA certificate**. The **Wi-Fi certificate** option is for network access. Review the warning, tap **Install anyway** and unlock the phone if prompted.
3. Select `vmnook-mobile.crt` in **Downloads**. Reopen Chrome and verify that the Gateway URL opens without a certificate warning.

##### iPhone

1. Open `vmnook-mobile.crt` on the iPhone. Allow the profile download if prompted.
2. Within eight minutes, open **Settings → Profile Downloaded**. Check that the profile contains only the **VMNook Gateway** certificate. Tap **Install**, enter your passcode if prompted and confirm.
3. Open **Settings → General → About → Certificate Trust Settings**. Under **Enable Full Trust for Root Certificates**, turn on **VMNook Gateway** and confirm.
4. Reopen Safari and verify that the Gateway URL opens without a certificate warning.

[Apple profile installation guide](https://support.apple.com/en-us/102400) · [Apple certificate trust guide](https://support.apple.com/en-us/102390)

### 4.2. Sign in and test

Restart the browser after changing certificate trust. Open the exact HTTPS URL printed by setup and sign in with the Gateway account. The first authenticated visit starts the VM. Send a short prompt in Harness and wait for an answer.

New VMs default to sleep after one minute of confirmed idle time. Leave the Harness tab open and wait for the VM to sleep, or run `sudo vmnook suspend demo` on the host when the VM is idle. Choose [**Wake up**](lan-gateway.md#wake-a-sleeping-vm) in the sidebar and confirm that the previous turn is still visible. With the sidebar collapsed or a full-screen terminal open, the button appears at the top of the window.

See the [runbook](runbook.md) for backups, recovery and shared folders.

## 5. Optional admin access

The `adm` guest runs DeepSeek Harness with the `/vmadm` skill. In chat it writes commands for you to copy. The portal gives the configured operator an interactive root terminal on the chosen host. The `vmadm` CLI keeps a separate review step for each script.

### 5.1. Choose the topology

Run `sudo vmnook admin setup` on the host (or use the installer flag above). The setup asks how this host should work.

| Choice | What runs on this host | When to use |
| --- | --- | --- |
| `1 Create or adopt adm here` | Controller role: `adm` VM, `/vmadm` skill, Gateway, `vmadm` client and host executor. | Use on each server for independent administration, or on the first server of a shared `adm`. Independent servers do not need to be paired. |
| `2 Connect to an existing controller` | Node role: host executor and `vmadm` client only. Harness and the model run on the controller's `adm` VM. | Use on additional servers managed from one `adm`. Nodes are paired with one controller. |

The host alias defaults to the hostname. The administrator role is configured only on the host; naming a VM `adm` does not grant any host rights. If an `adm` VM already exists, for example a member VM from an older setup, setup shows its class, phase and slot, warns that member VMs may have shared storage, lists its accounts and asks before reusing it. Existing sessions and files are retained. The guest account must be outside the Linux system group `adm`. Review the listed guest groups and NFS mounts. Setup asks before backing up and replacing custom skill files.

### 5.2. Create a controller

On an empty host, setup checks for a free network slot, at least 6 GiB free on `/srv/ssd` and at least 1280 MiB available memory. It uses the existing host model proxy or offers to enable one; provider selection and the API key are entered on the host. Enabling the proxy affects future member and test VMs too. Then setup:

1. Creates the `adm` VM from the standard template with class `test`, default 1 GiB RAM and suspend after 60 seconds of confirmed idle time. The guest user `adm` gets its own group `vm-adm`.
2. Assigns a free slot, attaches `adm` to the model proxy and sets up an HTTPS Gateway with the single account `adm` on a free port. Use the shared sign-in port `8440` to open it; setup does not use that port for the Gateway.
3. Installs the `/vmadm` skill and `/usr/local/bin/vmadm` and asks whether to let the dedicated operator open root terminals through the shared portal.
4. Prints the Gateway URL, the operator name and the example `vmadm` command. It offers an optional billable test request to the model.

If the setup is interrupted, the base installation remains working and rerunning `sudo vmnook admin setup` continues from the current state.

### 5.3. Connect the first command

On the controller, open the shared sign-in page on port `8440` and enter VM name `adm` and the operator credentials. The portal opens Harness at `/admin`. The red **ADMIN · adm** label identifies the current VM. **Host** selects the server you will administer.

On a newly created `adm` VM, **create the workspace only under Home** (`~`). In **Select Workspace Directory**, choose **Home → New folder**, enter `workspace`, then create and open `~/workspace`. The `~/storage` shortcut points to a shared folder that is not mounted on this VM, so creating a folder there fails with `EACCES` (permission denied).

Try this request in Harness.

```text
/vmadm Show free disk space on the host and list the VMs.
```

With one host the target is automatic. With several, specify an alias in chat or answer the skill’s question, then select that host in the header. Check the target, choose **Open root terminal**, paste a line or block, review it and press Enter. The model cannot see terminal output. Use **Close terminal** when finished.

For `/vmadm Create a VM named demo`, paste the suggested `vmnook admin plan-create` command first. It checks the host and prints a copyable block for creation, slot assignment and Gateway setup. Run the block or its individual commands in order. Type the password only at the terminal prompts. See the [host terminal guide](lan-gateway.md#host-administration-panel).

From a host terminal with sudo, the same request works locally:

```sh
sudo vmadm 'Show free disk space and list the VMs'
```

With several hosts, try `vmadm 'List VMs on worker-1'` using your paired alias. An unclear request produces a hint and exits. Otherwise, check the target and edit the command at `vmadm>`. Press Enter to run it once or Ctrl+C to cancel. The output stays in the terminal. Without a terminal, the CLI only prints a preview. See [Terminal client vmadm](vmnook-cli.md#terminal-client-vmadm).

### 5.4. Connect a second host to a shared `adm`

1. On the second host, run `sudo vmnook admin setup` and choose `2 Connect to an existing controller`. If prompted, choose the LAN or VPN IPv4 address the controller can reach. It installs `vmadm` and prints the local public identity and its SHA-256 fingerprint.
2. On the controller, run `sudo vmnook admin pair`. If prompted, choose the LAN or VPN IPv4 address the other host can reach. It prints the controller public identity and fingerprint and asks for the other host's identity.
3. Paste the second host's identity into the controller prompt and the controller identity into the second host prompt.
4. Compare both printed SHA-256 fingerprints on the hosts' local consoles over an independent channel. On the node, set the trusted controller Gateway operator (default `adm`) and trusted controller Linux sudo user (default `root`). Confirm the verification on both hosts.
5. Allow TCP port `18444` only between the two paired hosts in the firewalls. Both hosts verify the other side's pinned certificate over mutual TLS. Confirm connectivity from both sides with `sudo vmnook admin status` and a read-only request from the controller and from the node.

On a controller with paired nodes, name a host in the request or use `vmadm --host worker-1 'Show free disk space'`. On a node, `vmadm` sends the request through the controller's `adm` and runs the approved command on the node itself. See the [runbook](runbook.md#connect-another-host) for disconnecting, revocation, updates and troubleshooting.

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

Uninstall runs locally and asks for confirmation. It uses VMNook's safe suspend procedure for running guests. If a guest is busy, finish its work and retry. Uninstall waits for the disk backups started by suspend. It then disables configured host administration without waking `adm` and removes the release binaries and VMNook-owned unit files. It retains VM disks (including `adm`), snapshots, templates and kernels, backups, shared files, host settings and keys. It keeps the `storage` account so shared files retain their owner, along with apt packages and pre-existing fstab entries. It prints the saved storage location. Run the same release installer to restore the command, the systemd units and the saved storage mount.

If the managed model proxy was configured, uninstall also lists its saved settings and keys at `/etc/vmnook-model-proxy-managed`.
