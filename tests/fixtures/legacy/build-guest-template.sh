#!/bin/bash
# Building the guest VM template. Run inside an ARM64 container with the project at /project.
#
# The base is debootstrap (Ubuntu minbase), NOT the Firecracker CI image: the latter has
# an empty /var/lib/dpkg, so apt inside the image doesn't work and gcc can't be installed.
# With debootstrap the package database is real, and all software installs via standard apt-get.
#
#   docker run --rm --privileged --platform linux/arm64 \
#     --mount type=bind,source=/private/tmp/fc-template,target=/work \
#     --mount "type=bind,source=$PWD,target=/project,readonly" \
#     public.ecr.aws/firecracker/fcuvm@sha256:36d81dd62f79c2f3ae5f97429d4c1504999539daa27c4797c993efc799702720 \
#     bash /project/scripts/build-guest-template.sh /work/delivery
#
# --privileged is needed for mount --bind /proc,/sys,/dev before chroot apt-get:
# without CAP_SYS_ADMIN the bind-mount doesn't happen inside the container.
set -euo pipefail

output=${1:?Specify a new output directory}
test ! -e "$output" || { echo "Output already exists: $output" >&2; exit 1; }
test "$(uname -m)" = aarch64

suite=noble
mirror=http://ports.ubuntu.com/ubuntu-ports
node_version=24.22.3
node_archive=node-v${node_version}-linux-arm64.tar.gz
node_sha256=261af2af250dfd7e9f25cf151d1b2713a0adf8f10a9ad116c4947f68627affe8
dsh_version=0.2.2-rc.5
# The registry serves metadata for @aws-sdk/middleware-websocket@3.972.68, but that
# version's tarball returns 404 (broken AWS SDK publication). We override with the working one.
aws_sdk_middleware_websocket=3.972.67
kernel_url=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261118-6d7cfa9c6b53-0/aarch64/vmlinux-6.18.62

# Software inside the VM. build-essential, not "just gcc": without libc6-dev gcc can't
# even compile hello.c. nfs-common is needed to mount the shared folder.
packages=(
  udev
  openssh-server
  python3 python3-venv python3-pip python3-dev
  build-essential make gcc
  git curl jq unzip rsync less nano
  nfs-common
  ca-certificates
)

install -d /build
work=$(mktemp -d /build/guest-template.XXXXXX)
rootfs="$work/rootfs"
export DEBIAN_FRONTEND=noninteractive

echo "== 1/8 debootstrap base ($suite) =="
apt-get update -qq
# zstd/xz-utils — in case dpkg-deb in the container doesn't support the required
# compression; distro-info-data is needed by debootstrap to check the release codename.
apt-get install -y -qq debootstrap zstd xz-utils distro-info-data
debootstrap --arch=arm64 --variant=minbase --components=main,universe \
  --include=systemd,systemd-sysv,iproute2,ca-certificates \
  "$suite" "$rootfs" "$mirror"

echo "== 2/8 Packages inside the image =="
for dir in proc sys dev dev/pts; do mount --bind "/$dir" "$rootfs/$dir"; done
cleanup_mounts() {
  for dir in dev/pts dev sys proc; do umount "$rootfs/$dir" 2>/dev/null || true; done
}
trap cleanup_mounts EXIT
printf 'nameserver 1.1.1.1\n' > "$rootfs/etc/resolv.conf"
chroot "$rootfs" apt-get update -qq
chroot "$rootfs" apt-get install -y --no-install-recommends "${packages[@]}"
chroot "$rootfs" apt-get clean
rm -rf "${rootfs:?}/var/lib/apt/lists"/* "${rootfs:?}/var/cache/apt/archives"/*.deb

echo "== 3/8 Node.js $node_version and Harness $dsh_version =="
curl -fL "https://nodejs.org/dist/v$node_version/$node_archive" -o "$work/$node_archive"
printf '%s  %s\n' "$node_sha256" "$work/$node_archive" | sha256sum -c -
install -d "$rootfs/opt/node" "$rootfs/opt/harness/bin" "$rootfs/opt/harness/lib"
tar -xzf "$work/$node_archive" -C "$rootfs/opt/node" --strip-components=1
path_before=$PATH
export PATH="$rootfs/opt/node/bin:$PATH"
# Install as a local project rather than globally: only this way do the overrides work,
# which are needed because of the broken AWS SDK publication (see the variable above).
install -d "$work/harness"
cat > "$work/harness/package.json" <<JSON
{
  "name": "harness-bundle",
  "private": true,
  "dependencies": { "@deepseek-ai/dsh": "$dsh_version" },
  "overrides": { "@aws-sdk/middleware-websocket": "$aws_sdk_middleware_websocket" }
}
JSON
(cd "$work/harness" && npm install --no-progress)
mv "$work/harness/node_modules" "$rootfs/opt/harness/lib/node_modules"
# Layout as in a global install: /opt/harness/bin/<command> + lib/node_modules.
for entry in "$rootfs/opt/harness/lib/node_modules/.bin"/*; do
  [ -e "$entry" ] || continue
  ln -sfn "../lib/node_modules/.bin/$(basename "$entry")" \
    "$rootfs/opt/harness/bin/$(basename "$entry")"
done
export PATH=$path_before

echo "== 4/8 Image hygiene =="
# Fresh images contain shared host keys and root configuration.
mv "$rootfs/root" "$work/discarded-root"
install -d -m 700 "$rootfs/root" "$work/discarded-host-keys"
find "$rootfs/etc/ssh" -maxdepth 1 -type f -name 'ssh_host_*' \
  -exec mv -t "$work/discarded-host-keys" {} +
autologin="$rootfs/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf"
if test -f "$autologin"; then mv "$autologin" "$work/discarded-autologin.conf"; fi
chroot "$rootfs" passwd -l root
chroot "$rootfs" sh -c ': > /etc/machine-id'

echo "== 5/8 Agent runtime =="
cat > "$rootfs/etc/profile.d/agent-runtime.sh" <<'EOF'
export PATH="/opt/node/bin:/opt/harness/bin:$PATH"
EOF

cat > "$rootfs/usr/local/bin/dsh-run" <<'EOF'
#!/bin/sh
set -eu
export PATH="/opt/node/bin:/opt/harness/bin:$PATH"
DEEPSEEK_API_KEY=$(cat "$HOME/.config/dsh/api-key")
export DEEPSEEK_API_KEY
exec /opt/harness/bin/dsh "$@"
EOF
chmod 755 "$rootfs/usr/local/bin/dsh-run"

echo "== 6/8 Guest network: address from MAC, default route =="
# The IP is computed from the guest's own MAC: 06:00:ac:10:00:NN -> 172.16.0.NN/30.
cat > "$rootfs/usr/local/bin/fcnet-setup.sh" <<'EOF'
#!/bin/bash
# The IP is obtained by converting the last 4 hexa groups of the MAC into decimals.
main() {
    devs=$(ls /sys/class/net | grep -v lo)
    for dev in $devs; do
        mac_ip=$(ip link show dev "$dev" | grep link/ether \
            | grep -Po "(?<=06:00:)([0-9a-f]{2}:?){4}")
        [ -n "$mac_ip" ] || continue
        ip=$(printf "%d.%d.%d.%d" $(echo "0x${mac_ip}" | sed "s/:/ 0x/g"))
        ip addr add "$ip/30" dev "$dev"
        ip link set "$dev" up
    done
}
main
EOF
chmod 755 "$rootfs/usr/local/bin/fcnet-setup.sh"

cat > "$rootfs/etc/systemd/system/fcnet.service" <<'EOF'
[Unit]
Description=Assign the guest address from its MAC
After=sysinit.target
Before=ssh.service

[Service]
Type=oneshot
ExecStartPre=/usr/bin/udevadm trigger --settle --subsystem-match=net --action=add
ExecStart=/usr/local/bin/fcnet-setup.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

cat > "$rootfs/usr/local/bin/guest-default-route" <<'EOF'
#!/usr/bin/python3
import ipaddress
import json
import subprocess

addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "eth0"]))
address = addresses[0]["addr_info"][0]
network = ipaddress.ip_interface(f"{address['local']}/{address['prefixlen']}").network
gateway = str(network.network_address + 1)
subprocess.run(["ip", "route", "replace", "default", "via", gateway, "dev", "eth0"], check=True)
EOF
chmod 755 "$rootfs/usr/local/bin/guest-default-route"

cat > "$rootfs/etc/systemd/system/guest-default-route.service" <<'EOF'
[Unit]
Description=Default route for the assigned Firecracker subnet
Requires=fcnet.service
After=fcnet.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/guest-default-route
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
chroot "$rootfs" systemctl enable fcnet.service guest-default-route.service

echo "== 7/8 Shared folder =="
# Mount directory and a symlink from the home directory: useradd -m copies
# /etc/skel, so ~/storage appears for any future VM user.
install -d -m 0755 "$rootfs/mnt/storage"
ln -sfn /mnt/storage "$rootfs/etc/skel/storage"
# NFS is built statically into the kernel, so modprobe.d alone won't work —
# the effective parameter is passed on the kernel cmdline (see boot_args in create-personal-vm.py).
install -d "$rootfs/etc/modprobe.d"
printf 'options nfs nfs4_disable_idmapping=Y\n' > "$rootfs/etc/modprobe.d/nfs-no-idmap.conf"

cat > "$rootfs/etc/ssh/sshd_config.d/00-personal-vm.conf" <<'EOF'
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication yes
EOF

echo "== 8/8 Checks and image =="
# We use chroot: some paths in the rootfs are absolute symlinks.
chroot "$rootfs" /usr/bin/env PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin dsh --version
chroot "$rootfs" /opt/node/bin/node -e '
const { createRequire } = require("node:module");
const load = createRequire("/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json");
load("node-pty");
load("koffi");
console.log("Native addons loaded");
'
chroot "$rootfs" python3 -c 'import sys; print("python", sys.version.split()[0])'
chroot "$rootfs" gcc --version | head -1
chroot "$rootfs" make --version | head -1
test -x "$rootfs/usr/sbin/mount.nfs"
test -L "$rootfs/etc/skel/storage"

curl -fL "$kernel_url" -o "$work/vmlinux"
cleanup_mounts
trap - EXIT
mkdir "$work/output"
truncate -s 4G "$work/output/template.ext4"
mkfs.ext4 -F -d "$rootfs" "$work/output/template.ext4"
e2fsck -fn "$work/output/template.ext4"
gzip -1 "$work/output/template.ext4"
python3 - "$work/output" <<'PY'
import gzip
import json
from pathlib import Path
import sys

output = Path(sys.argv[1])
zeros = bytes(65536)
total = 0
allocated = 0
with gzip.open(output / "template.ext4.gz", "rb") as image:
    while chunk := image.read(len(zeros)):
        total += len(chunk)
        if chunk != zeros[:len(chunk)]:
            allocated += len(chunk)
(output / "template.json").write_text(json.dumps({
    "disk_size_bytes": total,
    "sparse_copy_bytes": allocated,
}, indent=2) + "\n")
PY
cp "$work/vmlinux" "$work/output/vmlinux"
printf '%s\n' "Ubuntu $suite ARM64 (debootstrap minbase); Node $node_version; dsh $dsh_version; kernel 6.18.62" \
  > "$work/output/versions.txt"
(cd "$work/output" && sha256sum template.ext4.gz template.json vmlinux versions.txt > SHA256SUMS)
# We move the finished artifact into the directory mounted from the Mac. All the heavy work
# happens in the container's internal directory: on a macOS bind (Docker Desktop file sharing)
# debootstrap fails while unpacking packages ("tar failed").
mkdir -p "$output"
cp -a "$work/output/." "$output/"
echo "Template ready: $output"
