#!/bin/sh
set -eu

tag='@VMNOOK_TAG@'
repo=https://github.com/romanmigal/vmnook/releases/download
state=/etc/vmnook/package
lib=/usr/local/lib/vmnook
bin=/usr/local/bin/vmnook
fallback=/usr/bin/vmnook
mount=/srv/ssd
units=/etc/systemd/system
mount_unit=$units/srv-ssd.mount
exports=/etc/exports.d/vmnook-release.exports
mode=install
path_fallback=no
bundle_dir=
with_admin=no
usage='Usage: sh install.sh [--bundle-dir DIR] [--with-admin]'
fail() { printf 'VMNook: %s\n' "$*" >&2; exit 1; }
case ":$PATH:" in *:/usr/local/bin:*) ;; *) path_fallback=yes ;; esac
if [ "${1-}" = --uninstall ]; then
    mode=uninstall
    shift
elif [ "${1-}" = --sudo-install ]; then
    [ "$#" -ge 2 ] || fail "$usage"
    path_fallback=$2
    shift 2
fi
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
install_path=$(realpath -- "$0")
umask 077

if [ "$mode" = uninstall ]; then
    [ "$#" -eq 0 ] || { printf '%s\n' 'Usage: vmnook uninstall' >&2; exit 2; }
else
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --bundle-dir)
                [ "$#" -ge 2 ] && [ -z "$bundle_dir" ] || { printf '%s\n' "$usage" >&2; exit 2; }
                shift
                [ -n "$1" ] && bundle_dir=$(realpath -e -- "$1") && [ -d "$bundle_dir" ] ||
                    fail 'Pass a directory containing the release archive and manifest.'
                shift ;;
            --with-admin)
                with_admin=yes
                shift ;;
            *) printf '%s\n' "$usage" >&2; exit 2 ;;
        esac
    done
fi

ask() {
    printf '%s' "$1" >&3
    IFS= read -r answer <&3 || fail 'Input ended.'
}

# Refuse symlinks and writable ancestors before touching data as root.
directory() (
    [ "$1" = / ] || directory "$(dirname -- "$1")"
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        mkdir -m 755 -- "$1"
    fi
    [ -n "$(find "$1" -maxdepth 0 -type d -uid 0 ! -perm /022 -print)" ] ||
        fail "Unsafe directory: $1"
)

regular() {
    [ -n "$(find "$1" -maxdepth 0 -type f -uid 0 ! -perm /022 -print 2>/dev/null)" ]
}

link_slot() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        [ "$(readlink -- "$1" || :)" = "$lib/vmnook" ] ||
            fail "$1 belongs to another installation. See the staged upgrade in docs/runbook.md."
    fi
}

replace() (
    temporary=$(mktemp "$2.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    install -m "$3" -- "$1" "$temporary"
    mv -fT -- "$temporary" "$2"
)

verify_storage() {
    case "$kind" in
        bind)
            findmnt -rnM "$mount" >/dev/null &&
                [ "$(stat -Lc '%d:%i' "$source")" = "$(stat -Lc '%d:%i' "$mount")" ] ;;
        ext4|existing)
            [ "$(findmnt -rnM "$mount" -o FSTYPE,UUID)" = "ext4 $source" ] ;;
        *) fail 'Invalid saved storage choice.' ;;
    esac
}

managed_unit() {
    [ -f "$1" ] && regular "$1" || return 1
    name=${1##*/}
    case "$name" in
        vm-lifecycle.service|harness-gateway@.service|vmnook-gateway-portal.service)
            head -n 1 "$1" | grep -Fxq '# Managed by vmnook host install-vmnook-entry' ;;
        vmnook-alerts.service|vmnook-alerts.timer|vmnook-alert-sink.service)
            case "$name" in
                vmnook-alerts.service) grep -Fxq "ExecStart=$bin host vmnook-alerts check" "$1" ;;
                vmnook-alert-sink.service) grep -Fxq "ExecStart=$bin host vmnook-alert-sink" "$1" ;;
                vmnook-alerts.timer)
                    grep -Fxq 'Unit=vmnook-alerts.service' "$1" &&
                        grep -Fxq 'Description=Run the VMNook owner alert check periodically' "$1" ;;
            esac ;;
        backup-to-synology.service|backup-to-synology-timer.service|backup-to-synology.timer)
            head -n 1 "$1" | grep -Fxq '# Managed by vmnook host install-backup-to-synology' ;;
        vmnook-model-proxy.service|vmnook-model-proxy-firewall.service)
            head -n 1 "$1" | grep -Fxq '# Managed by install-model-proxy.py' ;;
        firecracker-*.service)
            guest=${name#firecracker-}
            guest=${guest%.service}
            # A VM named network-* can have a launch unit with the same prefix.
            grep -Fxq "ExecStart=$bin host vm-lifecycle launch $guest" "$1" ||
                { [ "$guest" != "${guest#network-}" ] &&
                    grep -Fxq "ExecStart=$bin host vm-lifecycle network ${guest#network-}" "$1"; } ||
                grep -Fq "ExecStart=$bin host vmnook-console serve --vm $guest --socket /run/firecracker-$guest/console.sock -- " "$1"
            ;;
        *) return 1 ;;
    esac
}

guest_active() {
    status=$(systemctl show -p ActiveState --value "$1")
    case "$status" in inactive|failed) return 1 ;; '') fail "Cannot determine state of $1." ;; esac
}

wait_stop_backups() (
    announced=no
    while :; do
        active=$(systemctl list-units --type=service --state=activating,active,deactivating --plain --no-legend 'run-*.service')
        backup=no
        for job in $(printf '%s\n' "$active" | awk 'NF {print $1}'); do
            command=$(systemctl show -p ExecStart --value "$job" 2>/dev/null) || continue
            case "$command" in
                *"argv[]=$bin host vm-disk-backup snapshot --stop-post "*) backup=yes; break ;;
            esac
        done
        [ "$backup" = yes ] || break
        if [ "$announced" = no ]; then
            printf '%s\n' 'Waiting for VM disk backups to finish before unmounting storage.'
            announced=yes
        fi
        sleep 2
    done
)

stash_dropins() {
    unit_dir=$units/$1.d
    [ -d "$unit_dir" ] && [ ! -L "$unit_dir" ] || return 0
    for dropin in "$unit_dir"/90-vmnook.conf "$unit_dir"/50-vm-disk-backup.conf \
        "$unit_dir"/90-isolation.conf "$unit_dir"/10-firewall.conf; do
        regular "$dropin" || continue
        case "${dropin##*/}" in
            90-vmnook.conf) grep -Fq "ExecStart=$bin host vm-lifecycle " "$dropin" || continue ;;
            50-vm-disk-backup.conf) grep -Fq "$bin host vm-disk-backup snapshot --stop-post " "$dropin" || continue ;;
            90-isolation.conf) grep -Fxq '# Managed by install-vmnook-isolation.py' "$dropin" || continue ;;
            10-firewall.conf) grep -Fxq '# Managed by install-model-proxy.py' "$dropin" || continue ;;
        esac
        directory "$state/units/$1.d"
        mv -fT -- "$dropin" "$state/units/$1.d/${dropin##*/}"
    done
    rmdir "$unit_dir" 2>/dev/null || :
}

saved_storage() {
    regular "$state/storage" || fail 'No saved VMNook storage configuration.'
    read -r kind source < "$state/storage"
}

pause_unit() {
    if systemctl is-active --quiet "$1"; then
        paused="$paused $1"
    fi
    systemctl stop "$1"
}

withdraw_exports() (
    current=$1
    backup=$2
    regular "$current" && grep -Fxq '# BEGIN managed member storage exports' "$current" || exit 0
    trap 'rm -f -- "$backup.clean" "$backup.new"' EXIT
    awk '
        $0 == "# BEGIN managed member storage exports" {
            if (inside) exit 1
            inside = 1
            next
        }
        $0 == "# END managed member storage exports" {
            if (!inside) exit 1
            inside = 0
            next
        }
        !inside { print }
        END { if (inside) exit 1 }
    ' "$current" > "$backup.clean" || fail "Unbalanced managed exports in $current."
    if [ ! -f "$backup" ]; then
        cp -p -- "$current" "$backup.new"
        mv -fT -- "$backup.new" "$backup"
    fi
    if [ "$current" = "$exports" ] && [ ! -s "$backup.clean" ]; then
        rm -- "$current"
    else
        if [ "$current" = "$exports" ]; then
            printf '%s\n' '# BEGIN managed member storage exports' \
                '# END managed member storage exports' >> "$backup.clean"
        fi
        replace "$backup.clean" "$current" "$(stat -c %a -- "$current")"
        chown --reference="$backup" -- "$current"
    fi
)

rollback_uninstall() {
    if [ "$mount_was_active" = yes ] && ! findmnt -rnM "$mount" >/dev/null; then
        systemctl start srv-ssd.mount || printf '%s\n' 'Could not restore the VM storage mount.' >&2
    fi
    if [ -f "$state/previous.exports" ] || [ -f "$state/previous.legacy-exports" ]; then
        if [ -f "$state/previous.exports" ]; then
            mv -fT -- "$state/previous.exports" "$exports" || :
        fi
        if [ -f "$state/previous.legacy-exports" ]; then
            mv -fT -- "$state/previous.legacy-exports" /etc/exports || :
        fi
        exportfs -ra || printf '%s\n' 'Could not restore the active NFS exports.' >&2
    fi
    for unit in $paused; do
        systemctl start "$unit" || :
    done
}

uninstall() {
    saved_storage
    link_slot "$bin"
    directory "$state/units"
    running=
    for file in "$units"/firecracker-*.service; do
        managed_unit "$file" || continue
        unit=${file##*/}
        # The network units are oneshots and can remain active while the VM is off.
        grep -Eq '^ExecStart=.* (launch |serve --vm )' "$file" || continue
        if guest_active "$unit"; then
            running="$running ${unit#firecracker-}"
        fi
    done
    if [ -n "$running" ]; then
        printf 'Running guests will be asked to suspend safely:%s\n' "$(printf '%s' "$running" | sed 's/\.service//g')"
    fi
    ask 'Uninstall VMNook and retain guest data? [y/N] '
    case "$answer" in y|Y|yes|YES) ;; *) fail 'Uninstall cancelled.' ;; esac

    paused=
    mount_was_active=no
    trap rollback_uninstall EXIT
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    gateway_instances=
    if managed_unit "$units/harness-gateway@.service"; then
        loaded=$(systemctl list-units --all --no-legend --plain 'harness-gateway@*.service')
        installed=$(systemctl list-unit-files --no-legend --plain 'harness-gateway@*.service')
        for instance in $(printf '%s\n' "$loaded" "$installed" | awk 'NF {print $1}' | sort -u); do
            [ "$instance" != harness-gateway@.service ] || continue
            [ "$(systemctl show -p FragmentPath --value "$instance")" = "$units/harness-gateway@.service" ] ||
                continue
            gateway_instances="$gateway_instances $instance"
            pause_unit "$instance"
        done
    fi
    if managed_unit "$units/vm-lifecycle.service"; then
        pause_unit vm-lifecycle.service
    fi
    if managed_unit "$units/vmnook-gateway-portal.service"; then
        pause_unit vmnook-gateway-portal.service
    fi
    for file in "$units"/vmnook-*.timer "$units"/backup-to-synology.timer; do
        managed_unit "$file" || continue
        pause_unit "${file##*/}"
    done
    for file in "$units"/firecracker-*.service; do
        managed_unit "$file" || continue
        unit=${file##*/}
        grep -Eq '^ExecStart=.* (launch |serve --vm )' "$file" || continue
        if guest_active "$unit"; then
            guest=${unit#firecracker-}
            "$bin" suspend "${guest%.service}" ||
                fail "Could not safely suspend ${guest%.service}. Resolve its workload and retry."
        fi
    done
    wait_stop_backups
    for file in "$units"/firecracker-*.service "$units"/vmnook-*.service "$units"/backup-to-synology*.service; do
        managed_unit "$file" || continue
        if grep -Eq '^ExecStart=.* (launch |serve --vm )' "$file"; then
            if guest_active "${file##*/}"; then
                fail "Guest still active in ${file##*/}. Stop it safely and retry."
            fi
        else
            pause_unit "${file##*/}"
        fi
    done

    withdraw_exports "$exports" "$state/previous.exports"
    withdraw_exports /etc/exports "$state/previous.legacy-exports"
    if [ -f "$state/previous.exports" ] || [ -f "$state/previous.legacy-exports" ]; then
        exportfs -ra
    fi
    owns_mount=no
    if [ -f "$state/mount.unit" ] && cmp -s "$state/mount.unit" "$mount_unit"; then
        owns_mount=yes
        if findmnt -rnM "$mount" >/dev/null; then
            verify_storage || fail "An unrelated filesystem is mounted at $mount."
            mount_was_active=yes
            umount -- "$mount" || fail "Could not unmount $mount. Close processes using it and retry."
        fi
    fi

    # Keep rollback available if local admin cleanup fails. Never wake adm here.
    if [ -f /etc/vmnook/admin/config.json ] && [ -x "$bin" ]; then
        "$bin" admin disable --uninstall ||
            fail 'Could not disable VMNook admin. Resolve it and retry uninstall.'
    fi

    # Keep unit files and enablement intact until the storage can be detached.
    trap - EXIT
    rm -f -- "$state/previous.exports" "$state/previous.legacy-exports"
    for instance in $gateway_instances; do
        case " $paused " in *" $instance "*) touch "$state/units/$instance.active" ;; esac
        enabled=$(systemctl is-enabled "$instance" 2>/dev/null || :)
        case "$enabled" in
            enabled|enabled-runtime)
                touch "$state/units/$instance.$enabled"
                systemctl disable "$instance"
                ;;
        esac
    done

    for file in "$units"/vmnook-*.timer "$units"/backup-to-synology.timer \
        "$units"/harness-gateway@.service "$units"/vm-lifecycle.service \
        "$units"/firecracker-*.service "$units"/vmnook-*.service "$units"/backup-to-synology*.service; do
        managed_unit "$file" || continue
        unit=${file##*/}
        case "$(systemctl is-enabled "$unit" 2>/dev/null || :)" in
            enabled|enabled-runtime)
                case "$unit" in
                    firecracker-*.service|vm-lifecycle.service) ;;
                    *) touch "$state/units/$unit.enabled" ;;
                esac
                systemctl disable "$unit"
                ;;
        esac
        stash_dropins "$unit"
        mv -fT -- "$file" "$state/units/$unit"
    done
    if [ "$owns_mount" = yes ]; then
        systemctl disable srv-ssd.mount
        rm -- "$mount_unit"
    fi
    systemctl daemon-reload
    for command in "$fallback" "$bin"; do
        if [ "$(readlink -- "$command" || :)" = "$lib/vmnook" ]; then
            rm -- "$command"
        fi
    done
    rm -f -- "$lib/vmnook" "$lib/firecracker" "$lib/install.sh" "$lib/LICENSE" \
        "$lib/vmnook-alerts.json.example" "$lib/vmnook-model-proxy.json.example"
    if [ -d "$lib/firecracker-notices" ] && [ ! -L "$lib/firecracker-notices" ]; then
        rm -f -- "$lib/firecracker-notices/LICENSE" "$lib/firecracker-notices/NOTICE" "$lib/firecracker-notices/THIRD-PARTY"
        rmdir "$lib/firecracker-notices" 2>/dev/null || :
    fi
    rmdir "$lib" 2>/dev/null || :
    rm -- "$state/owns-lib"
    printf 'VMNook removed. Saved settings and units: /etc/vm-lifecycle.json, /etc/vm-lifecycle, /etc/harness-gateway and %s\n' "$state"
    if [ -d /etc/vmnook-model-proxy-managed ]; then
        printf '%s\n' 'Saved managed model proxy settings and keys: /etc/vmnook-model-proxy-managed'
    fi
    case "$kind" in
        bind) printf 'Disks, shared files, backups and kernels: %s/{vms,storage,backups,template}\n' "$source" ;;
        *) printf 'Disks, shared files, backups and kernels: ext4 UUID=%s (VMNook path %s/{vms,storage,backups,template})\n' "$source" "$mount" ;;
    esac
}

check_snapshot_firecracker() {
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import json
import os
from pathlib import Path
import re
import stat
import sys

vms, firecracker, digest, previous_tag = sys.argv[1:]
recovery = f"Reinstall release {previous_tag}." if previous_tag else "Use the original release."

def read_metadata(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"unsafe metadata: {path}")
        return json.loads(file.read(1 << 20))

for vm in Path(vms).iterdir():
    lifecycle = vm / ".lifecycle"
    if vm.is_symlink() or lifecycle.is_symlink() or not lifecycle.is_dir():
        continue
    try:
        try:
            state = read_metadata(lifecycle / "registry.json")
        except FileNotFoundError:
            continue
        name = state.get("snapshot")
        if name is None and state.get("phase") != "suspended":
            continue
        if not isinstance(name, str) or not re.fullmatch(r"snapshot-[0-9a-f]{32}", name):
            raise ValueError("invalid active snapshot name")
        generation = lifecycle / name
        if generation.is_symlink():
            raise ValueError("unsafe active snapshot directory")
        manifest = read_metadata(generation / "manifest.json")
        if manifest["inputs"].get(firecracker) != {"sha256": digest}:
            sys.exit(f"VMNook: {vm.name} has an active snapshot that needs its original Firecracker. {recovery}")
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        sys.exit(f"VMNook: cannot verify the retained snapshot for {vm.name}: {error}. {recovery}")
PY
}

if [ "$(id -u)" -ne 0 ]; then
    [ "$mode" = install ] || fail 'Run vmnook uninstall.'
    set --
    if [ -n "$bundle_dir" ]; then set -- --bundle-dir "$bundle_dir"; fi
    if [ "$with_admin" = yes ]; then set -- "$@" --with-admin; fi
    exec /usr/bin/sudo -- /bin/sh "$install_path" --sudo-install "$path_fallback" "$@"
fi
{ exec 3<>/dev/tty; } 2>/dev/null || fail 'Run in an interactive terminal (use ssh -t for a remote command).'
[ -d /run/systemd/system ] && systemctl list-units --no-legend >/dev/null ||
    fail 'A running systemd system manager is required.'
if [ "$mode" = uninstall ]; then
    [ "$install_path" = "$lib/install.sh" ] || fail 'Use the installed vmnook uninstall command.'
    directory "$state"
    exec 9>"$state/lock"
    flock -n 9 || fail 'An install, uninstall, or VM start is in progress.'
    [ -f "$state/owns-lib" ] || fail 'No VMNook package installation record.'
    uninstall
    exit 0
fi

case "$tag" in ''|*[!A-Za-z0-9._-]*|.|..) fail 'Download install.sh from a VMNook release.' ;; esac
. /etc/os-release
case "${ID-}" in debian|ubuntu|raspbian) ;; *) fail 'Use Debian, Ubuntu, or 64-bit Raspberry Pi OS.' ;; esac
arch=$(uname -m)
case "$arch:$(dpkg --print-architecture)" in
    aarch64:arm64|x86_64:amd64) ;;
    *) fail 'Use a 64-bit ARM64 or x86_64 Linux userspace.' ;;
esac
kvm_error='KVM is unavailable. On a VPS, request hardware virtualization with working nested KVM and /dev/kvm, or a bare-metal KVM host. On Raspberry Pi, use a 64-bit KVM-enabled kernel.'
[ -c /dev/kvm ] && { : <>/dev/kvm; } || fail "$kvm_error"

directory "$state"
chmod 0700 "$state"
exec 9>"$state/lock"
flock -n 9 || fail 'An install, uninstall, or VM start is in progress.'
directory /usr/local/bin
directory /usr/local/lib
link_slot "$bin"
if [ "$path_fallback" = yes ]; then link_slot "$fallback"; fi
if [ -e "$lib" ] || [ -L "$lib" ]; then
    regular "$state/owns-lib" || fail "$lib belongs to another installation."
    directory "$lib"
fi
directory "$mount"
directory "$units"
if [ -e "$state/storage" ]; then
    saved_storage
    printf 'Reusing VM storage (%s %s) at %s.\n' "$kind" "$source" "$mount"
elif findmnt -rnM "$mount" >/dev/null; then
    source=$(findmnt -rnM "$mount" -o UUID)
    kind=existing
    [ -n "$source" ] && verify_storage || fail "$mount must be an ext4 mount with a UUID."
    printf 'Using the existing ext4 volume %s at %s.\n' "$source" "$mount"
else
    [ -z "$(ls -A -- "$mount")" ] || fail "$mount contains files. Mount the existing VM storage before installing."
    if [ -e "$mount_unit" ] || [ -L "$mount_unit" ] || findmnt --fstab -rnM "$mount" >/dev/null; then
        fail "Mount the existing configuration for $mount before installing."
    fi
    printf 'VM storage at %s\n  1. Directory on the current system filesystem (default)\n  2. Existing ext4 volume by UUID\n' "$mount"
    ask 'Storage choice [1]: '
    case "$answer" in
        ''|1)
            kind=bind
            ask 'Data directory [/var/lib/vmnook/data]: '
            source=${answer:-/var/lib/vmnook/data}
            case "$source" in /srv/*|/var/lib/*|/opt/*) ;; *) fail 'Choose a directory below /srv, /var/lib, or /opt.' ;; esac
            case "$source" in *[!A-Za-z0-9._/-]*|"$mount"|"$mount"/*) fail 'Invalid data directory.' ;; esac
            [ "$(realpath -m -- "$source")" = "$source" ] || fail 'Use a canonical directory path.'
            directory "$source"
            [ "$(stat -c %d "$source")" = "$(stat -c %d /)" ] ||
                fail 'For a separate ext4 filesystem, choose option 2 and enter its UUID.'
            ;;
        2)
            kind=ext4
            lsblk -o NAME,SIZE,FSTYPE,UUID,MOUNTPOINTS
            ask 'ext4 UUID: '
            case "$answer" in ''|*[!A-Fa-f0-9-]*) fail 'Invalid ext4 UUID.' ;; esac
            device=$(blkid -U "$answer") || fail "Cannot find ext4 UUID $answer. Reconnect the volume."
            [ "$(blkid -p -s TYPE -o value "$device")" = ext4 ] || fail "$device is not ext4."
            source=$(blkid -p -s UUID -o value "$device")
            lsblk -dnro NAME,SIZE,FSTYPE,UUID "$device"
            ask "Mount $device at $mount using the existing filesystem? [y/N] "
            case "$answer" in y|Y|yes|YES) ;; *) fail 'Install cancelled.' ;; esac
            ;;
        *) fail 'Choose 1 or 2.' ;;
    esac
fi

if [ "$kind" = ext4 ]; then
    device=$(blkid -U "$source") && [ -b "$device" ] &&
        [ "$(blkid -p -s UUID -o value "$device")" = "$source" ] &&
        [ "$(blkid -p -s TYPE -o value "$device")" = ext4 ] ||
        fail "Reconnect the ext4 volume UUID=$source before installation."
fi
if [ "$kind" != existing ]; then
    if [ "$kind" = bind ]; then
        directory "$source"
        [ "$(stat -c %d "$source")" = "$(stat -c %d /)" ] || fail "Wrong backing filesystem for $source."
        what=$source
        type=none
        options=bind
    else
        what=/dev/disk/by-uuid/$source
        type=ext4
        options=defaults,noatime
    fi
    if findmnt -rnM "$mount" >/dev/null; then
        verify_storage || fail "An unrelated filesystem is mounted at $mount."
    else
        [ -z "$(ls -A -- "$mount")" ] || fail "$mount contains files and cannot be mounted over."
    fi
    if [ -e "$mount_unit" ] || [ -L "$mount_unit" ]; then
        regular "$mount_unit" && cmp -s "$state/mount.unit" "$mount_unit" ||
            fail "$mount_unit belongs to another configuration."
    elif findmnt --fstab -rnM "$mount" >/dev/null; then
        fail "An existing fstab entry already manages $mount."
    fi
    cat > "$state/mount.unit.new" <<EOF
# Managed by the VMNook release installer
[Unit]
Description=VMNook data storage
JobTimeoutSec=20s

[Mount]
What=$what
Where=$mount
Type=$type
Options=$options

[Install]
WantedBy=local-fs.target
EOF
    mv -fT "$state/mount.unit.new" "$state/mount.unit"
fi
printf '%s %s\n' "$kind" "$source" > "$state/storage.new"
mv -fT "$state/storage.new" "$state/storage"
if [ "$kind" != existing ]; then
    replace "$state/mount.unit" "$mount_unit" 0644
    systemctl daemon-reload
    systemctl enable --now srv-ssd.mount
fi
verify_storage || fail "VM storage is unavailable at $mount ($source)."
case ",$(findmnt -rnM "$mount" -o OPTIONS)," in *,rw,*) ;; *) fail "$mount is read-only." ;; esac
directory "$mount/.vmnook-downloads"
chmod 0700 "$mount/.vmnook-downloads"
directory "$mount/template"
directory "$mount/vms"
directory "$mount/backups"

# Check the actual KVM API before requesting a large release asset.
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl sudo python3 \
    openssh-client openssl iproute2 iptables nftables conntrack nfs-kernel-server \
    util-linux mount e2fsprogs rsync coreutils
python3 - <<'PY' || fail "$kvm_error"
import fcntl
import os

with open("/dev/kvm", "r+b", buffering=0) as kvm:
    if fcntl.ioctl(kvm, 0xAE00) != 12:  # KVM_GET_API_VERSION
        raise RuntimeError("Unsupported KVM API version")
    os.close(fcntl.ioctl(kvm, 0xAE01, 0))  # KVM_CREATE_VM
PY

download() {
    curl -q --proto '=https' --proto-redir '=https' "$@"
}
bundle=vmnook-linux-$arch.tar
release=release-$tag-$arch
url=$repo/$tag
cache=$mount/.vmnook-downloads
manifest=$cache/$release.manifest
part=$cache/$release.tar.part
if [ -n "$bundle_dir" ]; then
    [ -f "$bundle_dir/$bundle.manifest" ] && [ -f "$bundle_dir/$bundle" ] ||
        fail "Expected $bundle and $bundle.manifest in $bundle_dir."
    cp -- "$bundle_dir/$bundle.manifest" "$manifest.new"
else
    download -fsSL --retry 3 "$url/$bundle.manifest" -o "$manifest.new"
fi
mv -fT "$manifest.new" "$manifest"
read -r digest bytes filename extra < "$manifest"
case "$digest" in ''|*[!a-f0-9]*) fail 'Invalid release manifest digest.' ;; esac
case "$bytes" in ''|0*|*[!0-9]*) fail 'Invalid release manifest size.' ;; esac
[ "${#digest}" -eq 64 ] && [ "${#bytes}" -le 10 ] && [ "$filename" = "$bundle" ] &&
    [ -z "$extra" ] || fail 'Invalid release manifest.'
partial=0
if [ -e "$part" ]; then
    regular "$part" || fail "Unsafe download file: $part"
    partial=$(stat -c %s "$part")
    if [ "$partial" -gt "$bytes" ]; then
        rm -- "$part"
        partial=0
    fi
fi
template=$mount/template/$release
build_space=0
if [ ! -e "$template" ] && [ ! -L "$template" ]; then
    build_space=6442450944
    case ",$(findmnt -rnM "$mount" -o OPTIONS)," in
        *,noexec,*) fail "The guest template build needs executable files under $mount." ;;
    esac
fi
spaced_for_vm=0
if ! find "$mount/vms" -mindepth 2 -maxdepth 2 -name vm.json -print -quit | grep -q .; then
    # A full 4 GiB disk plus the factory's 2 GiB reserve.
    spaced_for_vm=6442450944
fi
available=$(df -PB1 "$mount" | awk 'NR == 2 {print $4}')
[ "$available" -ge "$((2 * bytes - partial + spaced_for_vm + build_space + 67108864))" ] ||
    fail "Insufficient free space at $mount. A new guest template needs 6 GiB for the build."
available=$(df -PB1 /usr/local/lib | awk 'NR == 2 {print $4}')
[ "$available" -ge 134217728 ] || fail 'Need 128 MiB free under /usr/local/lib.'
if [ -n "$bundle_dir" ]; then
    [ "$(stat -Lc %s -- "$bundle_dir/$bundle")" = "$bytes" ] ||
        fail 'Local release archive does not match the manifest size.'
    cp -- "$bundle_dir/$bundle" "$part"
elif [ "$partial" -ne "$bytes" ]; then
    if [ "$partial" -eq 0 ]; then
        download -fL --retry 3 "$url/$bundle" -o "$part"
    else
        download -fL --retry 3 --continue-at - "$url/$bundle" -o "$part"
    fi
fi
if [ "$(stat -c %s "$part")" -ne "$bytes" ] ||
    ! printf '%s  %s\n' "$digest" "$part" | sha256sum --strict -c -; then
    rm -- "$part"
    fail 'Release download failed SHA-256 or size verification. Run the installer again.'
fi
verify_storage || fail 'The chosen VM storage is no longer mounted.'
stage=$(mktemp -d "$cache/stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
tar --extract --file "$part" --directory "$stage" --no-same-owner --no-same-permissions
regular "$stage/LICENSE" || fail 'Release archive is missing the VMNook license.'
regular "$stage/vmnook-alerts.json.example" || fail 'Release archive is missing the VMNook alert configuration example.'
regular "$stage/vmnook-model-proxy.json.example" || fail 'Release archive is missing the VMNook model proxy configuration example.'

if [ -x "$lib/vmnook" ] && regular /etc/vm-lifecycle.json; then
    "$stage/vmnook" host install-vmnook-entry --preserve-gateway-state --dry-run >/dev/null
fi

if [ -x "$lib/firecracker" ] && ! cmp -s "$lib/firecracker" "$stage/firecracker"; then
    for file in "$units"/firecracker-*.service; do
        managed_unit "$file" || continue
        grep -Eq '^ExecStart=.* (launch |serve --vm )' "$file" || continue
        if guest_active "${file##*/}"; then
            fail "Stop running guests before replacing Firecracker."
        fi
    done
fi
if [ ! -f /usr/local/bin/firecracker-gicv2-test ]; then
    firecracker_digest=$(sha256sum -- "$stage/firecracker")
    previous=$(cat "$state/template" 2>/dev/null || :)
    previous=${previous#release-}
    check_snapshot_firecracker "$mount/vms" "$lib/firecracker" "${firecracker_digest%% *}" "${previous%-$arch}"
fi

if [ -e "$template" ] || [ -L "$template" ]; then
    directory "$template"
    regular "$template/RELEASE_SHA256" &&
        [ "$(cat "$template/RELEASE_SHA256")" = "$digest" ] &&
        regular "$template/SHA256SUMS" &&
        (cd "$template" && sha256sum --strict -c SHA256SUMS) ||
        fail "Existing template at $template failed verification for this release. Restore the original template before retrying."
    printf 'Reusing verified guest template at %s.\n' "$template"
else
    printf '%s\n' 'Building the Ubuntu guest template on this host. This may take several minutes.'
    # Keep temporary mounts and guest package processes inside the build.
    (
        umask 022
        unshare --mount --pid --fork --kill-child --mount-proc \
            "$stage/vmnook" host build-guest-template "$stage/template" --work-dir "$stage/work"
    ) || fail 'Guest template build failed. Run the installer again to retry.'
    printf '%s\n' "$digest" > "$stage/template/RELEASE_SHA256"
    (
        cd "$stage/template"
        sha256sum RELEASE_SHA256 >> SHA256SUMS
        sha256sum --strict -c SHA256SUMS
        sync RELEASE_SHA256 SHA256SUMS .
    )
    verify_storage || fail 'The chosen VM storage is no longer mounted.'
    mv -T -- "$stage/template" "$template"
    sync "$mount/template"
fi
touch "$state/owns-lib"
directory "$lib"
replace "$stage/LICENSE" "$lib/LICENSE" 0644
replace "$stage/vmnook-alerts.json.example" "$lib/vmnook-alerts.json.example" 0644
replace "$stage/vmnook-model-proxy.json.example" "$lib/vmnook-model-proxy.json.example" 0644
directory "$lib/firecracker-notices"
for file in LICENSE NOTICE THIRD-PARTY; do
    replace "$stage/firecracker-notices/$file" "$lib/firecracker-notices/$file" 0644
done
for file in firecracker vmnook; do
    if ! cmp -s "$stage/$file" "$lib/$file"; then
        replace "$stage/$file" "$lib/$file" 0755
    fi
done
if [ "$install_path" != "$lib/install.sh" ]; then replace "$install_path" "$lib/install.sh" 0644; fi
"$lib/firecracker" --version
"$lib/vmnook" help >/dev/null
if [ ! -L "$bin" ]; then ln -s "$lib/vmnook" "$bin"; fi
if [ "$path_fallback" = yes ] && [ ! -L "$fallback" ]; then ln -s "$lib/vmnook" "$fallback"; fi
printf '%s\n' "$release" > "$state/template.new"
mv -fT "$state/template.new" "$state/template"

if [ ! -e /etc/vm-lifecycle.json ] && [ ! -L /etc/vm-lifecycle.json ]; then
    printf '{"vms":{}}\n' > "$state/config.new"
    replace "$state/config.new" /etc/vm-lifecycle.json 0600
    rm -- "$state/config.new"
fi
regular /etc/vm-lifecycle.json || fail 'Unsafe existing lifecycle configuration.'
if ! getent passwd storage >/dev/null; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin storage
fi
[ "$(id -u storage)" -ne 0 ] && [ "$(id -g storage)" -ne 0 ] || fail 'Unsafe storage account.'
if [ ! -e "$mount/storage" ] && [ ! -L "$mount/storage" ]; then
    install -d -o storage -g "$(id -g storage)" -m 2775 "$mount/storage"
fi
directory /etc/exports.d
if [ -e "$exports" ] || [ -L "$exports" ]; then
    regular "$exports" && grep -Fxq '# BEGIN managed member storage exports' "$exports" ||
        fail "$exports belongs to another configuration."
fi
for file in "$state"/units/*.service "$state"/units/*.timer; do
    managed_unit "$file" || continue
    unit=${file##*/}
    if [ ! -e "$units/$unit" ] && [ ! -L "$units/$unit" ]; then
        replace "$file" "$units/$unit" 0644
    else
        managed_unit "$units/$unit" || fail "$units/$unit belongs to another configuration."
    fi
done
for file in "$state"/units/*.service.d/*.conf; do
    regular "$file" || continue
    relative=${file#"$state/units/"}
    directory "$units/${relative%/*}"
    if [ ! -e "$units/$relative" ] && [ ! -L "$units/$relative" ]; then
        replace "$file" "$units/$relative" 0644
    else
        cmp -s "$file" "$units/$relative" || fail "$units/$relative differs from the saved copy."
    fi
done
systemctl daemon-reload
"$bin" host refresh-installed-storage
systemctl start nfs-kernel-server.service
"$bin" host install-vmnook-entry --preserve-gateway-state
for enabled in "$state"/units/*.enabled; do
    regular "$enabled" || continue
    unit=${enabled##*/}
    case "$unit" in
        harness-gateway@*.service.enabled) systemctl enable "${unit%.enabled}" ;;
        *) systemctl enable --now "${unit%.enabled}" ;;
    esac
done
for enabled in "$state"/units/harness-gateway@*.service.enabled-runtime; do
    regular "$enabled" || continue
    unit=${enabled##*/}
    systemctl enable --runtime "${unit%.enabled-runtime}"
done
for active in "$state"/units/harness-gateway@*.service.active; do
    regular "$active" || continue
    unit=${active##*/}
    systemctl start "${unit%.active}"
done
"$bin" slot status
for file in "$state"/units/*.service "$state"/units/*.timer "$state"/units/*.enabled "$state"/units/*.service.d/*.conf \
    "$state"/units/harness-gateway@*.service.enabled-runtime "$state"/units/harness-gateway@*.service.active; do
    if regular "$file"; then rm -- "$file"; fi
done
rm -- "$part" "$manifest"
exec 9>&-
printf '\nVMNook is ready. Create your first VM:\n\n  vmnook create\n\n'
if [ "$with_admin" = yes ]; then
    if ! "$bin" admin setup <&3 >&3 2>&3; then
        printf '%s\n' 'VMNook: admin setup failed. The base installation is ready; retry with:' \
            '' '  sudo vmnook admin setup' '' >&2
        exit 1
    fi
else
    printf 'To configure the VMNook admin interface, run:\n\n  sudo vmnook admin setup\n\n'
fi
