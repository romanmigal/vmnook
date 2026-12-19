#!/bin/sh
# Run only inside the disposable privileged container from checks.yml.
set -eu

apt-get update -qq
apt-get install -y --no-install-recommends curl python3 sudo >/dev/null
mkdir -p /run/systemd/system /etc/systemd/system /fixtures/releases/v0.1.0 /fixtures/template \
    /fixtures/bundle/firecracker-notices /usr/local/bin
sed -e 's/@VMNOOK_TAG@/v0.1.0/' \
    -e 's|^repo=.*|repo=file:///fixtures/releases|' \
    -e 's|/dev/kvm|/dev/vmnook-test-kvm|g' /source/scripts/install.sh > /fixtures/install.sh
# Require the production HTTPS policy before substituting the local fixture transport.
cat >/usr/local/bin/curl <<'EOF'
#!/bin/sh
set -eu
[ "$1 $2 $3 $4 $5" = "-q --proto =https --proto-redir =https" ]
shift 5
exec /usr/bin/curl -q --proto '=file' "$@"
EOF
chmod +x /usr/local/bin/curl
# The tiny bind-mount fixture shares the runner's root disk. Give it a
# predictable 16 GiB and keep real df for the small ext4 volume below.
cat >/usr/local/bin/df <<'EOF'
#!/bin/sh
if [ "$*" = "-PB1 /srv/ssd" ] && [ /srv/ssd -ef /var/lib/vmnook/data ]; then
    printf '%s\n' 'Filesystem 1-blocks Used Available Capacity Mounted on' \
        'fixture 17179869184 0 17179869184 0% /srv/ssd'
    exit 0
fi
exec /usr/bin/df "$@"
EOF
chmod +x /usr/local/bin/df
cat >/usr/local/bin/systemctl <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> /fixtures/systemctl.log
case "$*" in
    'enable --now srv-ssd.mount'|'start srv-ssd.mount')
        if ! findmnt -rnM /srv/ssd >/dev/null; then
            unit=/etc/systemd/system/srv-ssd.mount
            what=$(sed -n 's/^What=//p' "$unit")
            if grep -Fxq 'Options=bind' "$unit"; then
                mount --bind "$what" /srv/ssd
            else
                mount -t ext4 "$what" /srv/ssd
            fi
        fi ;;
    'show -p ActiveState --value firecracker-demo.service')
        if [ -f /fixtures/running ]; then printf 'active\n'; else printf 'inactive\n'; fi ;;
    'list-units --type=service --state=activating,active,deactivating --plain --no-legend run-*.service')
        if [ -f /fixtures/stop-backup ]; then printf 'run-fixture.service loaded active running\n'; fi ;;
    'show -p ExecStart --value run-fixture.service')
        printf '{ argv[]=/usr/local/bin/vmnook host vm-disk-backup snapshot --stop-post demo /srv/ssd/backups ; }\n'
        rm /fixtures/stop-backup
        if [ -f /fixtures/start-during-uninstall ]; then touch /fixtures/running; fi ;;
    'list-units --all --no-legend --plain harness-gateway@*.service')
        printf '%s\n' harness-gateway@always.service harness-gateway@disabled.service harness-gateway@manual.service ;;
    'show -p FragmentPath --value harness-gateway@'*)
        printf '%s\n' /etc/systemd/system/harness-gateway@.service ;;
    'is-enabled harness-gateway@always.service'|'is-enabled vmnook-gateway-portal.service')
        printf 'enabled\n' ;;
    'is-active --quiet harness-gateway@always.service'|'is-active --quiet harness-gateway@disabled.service')
        exit 3 ;;
    is-enabled*) printf 'disabled\n'; exit 1 ;;
esac
EOF
cat >/usr/local/bin/apt-get <<'EOF'
#!/bin/sh
exit 0
EOF
cp /usr/local/bin/apt-get /usr/local/bin/exportfs
chmod 755 /usr/local/bin/systemctl /usr/local/bin/apt-get /usr/local/bin/exportfs

run() {
    printf '%b' "$1" | script -qefc "$2" /dev/null > /fixtures/output 2>&1 || {
        status=$?
        cat /fixtures/output
        return "$status"
    }
}

install='sh /fixtures/install.sh'
if run '' "$install"; then exit 1; fi
grep -Fq 'KVM is unavailable' /fixtures/output
test ! -e /etc/vmnook/package/storage
mknod /dev/vmnook-test-kvm c 1 3
if run '\n\n' "$install"; then exit 1; fi
grep -Fq 'KVM is unavailable' /fixtures/output
test ! -e /usr/local/bin/vmnook

# Skip only the unavailable ioctl for the installer protocol cases below.
cat >/usr/local/bin/python3 <<'EOF'
#!/bin/sh
if [ "$#" -eq 1 ] && [ "$1" = - ]; then exit 0; fi
exec /usr/bin/python3 "$@"
EOF
chmod 755 /usr/local/bin/python3
cat >/fixtures/bundle/vmnook <<'EOF'
#!/bin/sh
set -eu
case "$*" in
    'host build-guest-template '*)
        test "$4" = --work-dir
        test "$5" = "${3%/*}/work"
        test "$$" -eq 1
        printf '%s\n' build >> /fixtures/build.log
        cp -a /fixtures/template "$3"
        test ! -f /fixtures/fail-build ;;
    'host install-vmnook-entry --preserve-gateway-state --dry-run')
        if [ -f /fixtures/pinned-gateway ]; then
            printf '%s\n' 'Gateway overrides the managed Gateway ExecStart' >&2
            exit 1
        fi ;;
    'host install-vmnook-entry --preserve-gateway-state')
        test "$(cat /etc/vm-lifecycle.json)" = '{"vms":{}}'
        printf '# Managed by vmnook host install-vmnook-entry\n' > /etc/systemd/system/vm-lifecycle.service
        cp /etc/systemd/system/vm-lifecycle.service /etc/systemd/system/harness-gateway@.service
        cp /etc/systemd/system/vm-lifecycle.service /etc/systemd/system/vmnook-gateway-portal.service ;;
    'host install-vmnook-entry') exit 1 ;;
    'suspend demo') test ! -f /fixtures/busy; rm /fixtures/running; touch /fixtures/stop-backup ;;
    'admin setup')
        if ! flock -n /etc/vmnook/package/lock -c true; then
            printf 'locked\n' >> /fixtures/admin.log
            exit 1
        fi
        if ! test -t 0 || ! test -t 1 || ! test -t 2; then
            printf 'tty\n' >> /fixtures/admin.log
            exit 1
        fi
        printf 'setup\n' >> /fixtures/admin.log
        if [ -f /fixtures/fail-admin-setup ]; then exit 1; fi
        install -d -m 0700 /etc/vmnook/admin
        printf '{"fixture":true}\n' > /etc/vmnook/admin/config.json
        printf 'keep\n' > /etc/vmnook/admin/data ;;
    'admin disable --uninstall')
        test -f /etc/vmnook/admin/config.json || exit 1
        test -x /usr/local/bin/vmnook || exit 1
        test ! -f /fixtures/fail-admin-disable || exit 1
        printf 'disable\n' >> /fixtures/admin.log ;;
    uninstall) exec sh /usr/local/lib/vmnook/install.sh --uninstall ;;
esac
EOF
cp /usr/local/bin/apt-get /fixtures/bundle/firecracker
cp /source/LICENSE /fixtures/bundle/LICENSE
cp /source/scripts/vmnook-alerts.json.example /fixtures/bundle/vmnook-alerts.json.example
cp /source/scripts/vmnook-model-proxy.json.example /fixtures/bundle/vmnook-model-proxy.json.example
chmod 755 /fixtures/bundle/vmnook /fixtures/bundle/firecracker
for file in template.ext4.gz template.json vmlinux versions.txt; do
    printf '%s\n' "$file" > "/fixtures/template/$file"
done
(cd /fixtures/template && sha256sum template.ext4.gz template.json vmlinux versions.txt > SHA256SUMS)
for file in LICENSE NOTICE THIRD-PARTY; do
    printf '%s\n' "$file" > "/fixtures/bundle/firecracker-notices/$file"
done
bundle=vmnook-linux-$(uname -m).tar
cd /fixtures/releases/v0.1.0
tar -C /fixtures/bundle -cf "$bundle" LICENSE vmnook firecracker firecracker-notices \
    vmnook-alerts.json.example vmnook-model-proxy.json.example
digest=$(sha256sum "$bundle")
printf '%s %s %s\n' "${digest%% *}" "$(stat -c %s "$bundle")" "$bundle" > "$bundle.manifest"
cp "$bundle" "$bundle.good"
printf 'X' | dd of="$bundle" conv=notrunc status=none
if run '' "$install"; then exit 1; fi
grep -Fq 'failed SHA-256 or size verification' /fixtures/output
test ! -e /usr/local/bin/vmnook
test ! -e /fixtures/build.log
mv "$bundle.good" "$bundle"
head -c 1000 "$bundle" > "/srv/ssd/.vmnook-downloads/release-v0.1.0-$(uname -m).tar.part"
run '' "$install"
grep -Fiq 'Resuming transfer' /fixtures/output
grep -Fq 'sudo vmnook admin setup' /fixtures/output
test ! -e /fixtures/admin.log
test -x /usr/local/bin/vmnook
cmp /source/LICENSE /usr/local/lib/vmnook/LICENSE
cmp /source/scripts/vmnook-alerts.json.example /usr/local/lib/vmnook/vmnook-alerts.json.example
test ! -e /etc/vmnook-alerts.json
cmp /source/scripts/vmnook-model-proxy.json.example /usr/local/lib/vmnook/vmnook-model-proxy.json.example
test "$(stat -c %a /usr/local/lib/vmnook/vmnook-model-proxy.json.example)" = 644
test ! -e /etc/vmnook-model-proxy.json
printf '%s\n' '{"listen":"127.0.0.1:18443"}' > /fixtures/owner-model-proxy.json
install -m 0600 /fixtures/owner-model-proxy.json /etc/vmnook-model-proxy.json
install -d -m 0700 /etc/vmnook-model-proxy-managed
install -m 0600 /fixtures/owner-model-proxy.json /etc/vmnook-model-proxy-managed/config.json
printf '%s\n' '{"recipient":"fixture-owner"}' > /fixtures/owner-alerts.json
install -m 0600 /fixtures/owner-alerts.json /etc/vmnook-alerts.json
test "$(stat -Lc '%d:%i' /var/lib/vmnook/data)" = "$(stat -Lc '%d:%i' /srv/ssd)"
release_one=release-v0.1.0-$(uname -m)
release_two=release-v0.2.0-$(uname -m)
test "$(cat /etc/vmnook/package/template)" = "$release_one"
test "$(cat "/srv/ssd/template/$release_one/RELEASE_SHA256")" = "${digest%% *}"
test "$(wc -l < /fixtures/build.log)" -eq 1
printf '%s\n' corruption > "/srv/ssd/template/$release_one/versions.txt"
if run '' "$install"; then exit 1; fi
grep -Fq 'failed verification for this release' /fixtures/output
test "$(wc -l < /fixtures/build.log)" -eq 1
cp /fixtures/template/versions.txt "/srv/ssd/template/$release_one/versions.txt"

printf '# existing fstab comment\n' >> /etc/fstab
cp /etc/fstab /fixtures/fstab
cat >/fixtures/exports.foreign <<'EOF'
# existing NFS shares
/srv/foreign 192.0.2.1(ro)
EOF
cat >/fixtures/exports.managed <<'EOF'
# BEGIN managed member storage exports
/srv/ssd/storage/demo 192.0.2.2(rw)
# END managed member storage exports
EOF
cat /fixtures/exports.foreign /fixtures/exports.managed > /fixtures/exports.before
cp /fixtures/exports.before /etc/exports
cp /fixtures/exports.managed /etc/exports.d/vmnook-release.exports
printf '[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/firecracker-foreign.service
printf 'ExecStart=/usr/local/bin/vmnook host vm-lifecycle launch demo\n' > /etc/systemd/system/firecracker-demo.service
mkdir /srv/ssd/vms/demo
printf 'disk fixture\n' > /srv/ssd/vms/demo/rootfs.ext4
inode=$(stat -c %i /srv/ssd/vms/demo/rootfs.ext4)
touch /fixtures/running /fixtures/busy
if run 'y\n' 'vmnook uninstall'; then exit 1; fi
grep -Fq 'Could not safely suspend demo' /fixtures/output
test -e /etc/systemd/system/firecracker-demo.service
grep -Fxq 'start vm-lifecycle.service' /fixtures/systemctl.log
rm /fixtures/busy

touch /fixtures/start-during-uninstall
if run 'y\n' 'vmnook uninstall'; then exit 1; fi
grep -Fq 'Guest still active in firecracker-demo.service' /fixtures/output
test -e /etc/systemd/system/firecracker-demo.service
if grep -Fxq 'stop firecracker-demo.service' /fixtures/systemctl.log; then exit 1; fi
rm /fixtures/start-during-uninstall

(cd /srv/ssd && exec sleep 120) &
busy_pid=$!
for attempt in $(seq 1 50); do
    [ "$(readlink "/proc/$busy_pid/cwd")" != /srv/ssd ] || break
    sleep 0.1
done
test "$(readlink "/proc/$busy_pid/cwd")" = /srv/ssd
if run 'y\n' 'vmnook uninstall'; then exit 1; fi
grep -Fq 'target is busy' /fixtures/output
test -e /etc/systemd/system/firecracker-demo.service
test -e /etc/systemd/system/vm-lifecycle.service
test -e /etc/systemd/system/srv-ssd.mount
test -x /usr/local/bin/vmnook
findmnt -rnM /srv/ssd
cmp /etc/exports /fixtures/exports.before
cmp /etc/exports.d/vmnook-release.exports /fixtures/exports.managed
kill "$busy_pid"
wait "$busy_pid" || :

touch /fixtures/running
run 'y\n' 'vmnook uninstall'
grep -Fq 'Waiting for VM disk backups to finish' /fixtures/output
grep -Fq 'Saved managed model proxy settings and keys: /etc/vmnook-model-proxy-managed' /fixtures/output
cmp /fixtures/owner-model-proxy.json /etc/vmnook-model-proxy-managed/config.json
test ! -e /usr/local/bin/vmnook
test ! -e /usr/local/lib/vmnook/LICENSE
test ! -e /usr/local/lib/vmnook/vmnook-alerts.json.example
cmp /fixtures/owner-alerts.json /etc/vmnook-alerts.json
test ! -e /usr/local/lib/vmnook/vmnook-model-proxy.json.example
cmp /fixtures/owner-model-proxy.json /etc/vmnook-model-proxy.json
test ! -e /etc/systemd/system/srv-ssd.mount
test ! -e /etc/systemd/system/firecracker-demo.service
test -e /etc/systemd/system/firecracker-foreign.service
test "$(stat -c %i /var/lib/vmnook/data/vms/demo/rootfs.ext4)" = "$inode"
cmp /etc/fstab /fixtures/fstab
cmp /etc/exports /fixtures/exports.foreign
test ! -e /etc/exports.d/vmnook-release.exports
test ! -e /fixtures/admin.log

mount=/var/lib/vmnook/data
generation=snapshot-0123456789abcdef0123456789abcdef
registry="$mount/vms/demo/.lifecycle"
mkdir -p "$registry/$generation"
firecracker_digest=$(sha256sum /fixtures/bundle/firecracker)
printf '{"phase":"suspended","snapshot":"%s"}\n' "$generation" > "$registry/registry.json"
printf '{"inputs":{"/usr/local/lib/vmnook/firecracker":{"sha256":"%s"}}}\n' "${firecracker_digest%% *}" > "$registry/$generation/manifest.json"
mkdir /fixtures/releases/v0.2.0
sed 's/v0\.1\.0/v0.2.0/' /fixtures/install.sh > /fixtures/install-next.sh
printf '# Changed Firecracker\n' >> /fixtures/bundle/firecracker
printf '# Changed VMNook\n' >> /fixtures/bundle/vmnook
tar -C /fixtures/bundle -cf "/fixtures/releases/v0.2.0/$bundle" LICENSE vmnook firecracker firecracker-notices \
    vmnook-alerts.json.example vmnook-model-proxy.json.example
(
    cd /fixtures/releases/v0.2.0
    digest=$(sha256sum "$bundle")
    printf '%s %s %s\n' "${digest%% *}" "$(stat -c %s "$bundle")" "$bundle" > "$bundle.manifest"
)
if run '' 'sh /fixtures/install-next.sh'; then exit 1; fi
grep -Fq 'active snapshot that needs its original Firecracker. Reinstall release v0.1.0.' /fixtures/output
test ! -e /usr/local/bin/vmnook
test ! -e "$mount/template/$release_two"
test "$(wc -l < /fixtures/build.log)" -eq 1

: > /fixtures/systemctl.log
mv /fixtures/releases/v0.1.0 '/fixtures/draft assets'
install_draft="$install --bundle-dir '/fixtures/draft assets'"
draft_bundle="/fixtures/draft assets/$bundle"
cp "$draft_bundle" "$draft_bundle.good"
printf 'X' | dd of="$draft_bundle" conv=notrunc status=none
if run '' "$install_draft"; then exit 1; fi
grep -Fq 'failed SHA-256 or size verification' /fixtures/output
test ! -e /usr/local/bin/vmnook
mv "$draft_bundle.good" "$draft_bundle"
run '' "$install_draft"
grep -Fq 'Reusing verified guest template' /fixtures/output
test "$(wc -l < /fixtures/build.log)" -eq 1
mv '/fixtures/draft assets' /fixtures/releases/v0.1.0
test "$(stat -c %i /srv/ssd/vms/demo/rootfs.ext4)" = "$inode"
test -e /etc/systemd/system/firecracker-demo.service
test ! -e /etc/vmnook/package/units/firecracker-demo.service
grep -Fxq 'enable harness-gateway@always.service' /fixtures/systemctl.log
grep -Fxq 'start harness-gateway@manual.service' /fixtures/systemctl.log
grep -Fxq 'enable --now vmnook-gateway-portal.service' /fixtures/systemctl.log
if grep -Eq '^(start|enable --now) harness-gateway@always\.service$|^(start|enable( --now)?) harness-gateway@disabled\.service$|^enable( --now)? harness-gateway@manual\.service$' /fixtures/systemctl.log; then
    exit 1
fi
printf '{"phase":"stopped","snapshot":null}\n' > "$registry/registry.json"
cp /usr/local/lib/vmnook/vmnook /fixtures/previous-vmnook
touch /fixtures/pinned-gateway
if run '' 'sh /fixtures/install-next.sh'; then exit 1; fi
grep -Fq 'Gateway overrides the managed Gateway ExecStart' /fixtures/output
cmp /usr/local/lib/vmnook/vmnook /fixtures/previous-vmnook
test ! -e "$mount/template/$release_two"
rm /fixtures/pinned-gateway
touch /fixtures/fail-build
if run '' 'sh /fixtures/install-next.sh'; then exit 1; fi
grep -Fq 'Guest template build failed' /fixtures/output
test ! -e "$mount/template/$release_two"
test "$(cat /etc/vmnook/package/template)" = "$release_one"
test "$(sha256sum /usr/local/lib/vmnook/firecracker | cut -d ' ' -f1)" = "${firecracker_digest%% *}"
test -z "$(find "$mount/.vmnook-downloads" -maxdepth 1 -name 'stage.*' -print -quit)"
rm /fixtures/fail-build
run '' 'sh /fixtures/install-next.sh'
test -d "$mount/template/$release_one"
test "$(cat /etc/vmnook/package/template)" = "$release_two"
test "$(wc -l < /fixtures/build.log)" -eq 3
cmp /usr/local/lib/vmnook/firecracker /fixtures/bundle/firecracker
cmp /source/scripts/vmnook-alerts.json.example /usr/local/lib/vmnook/vmnook-alerts.json.example
cmp /fixtures/owner-alerts.json /etc/vmnook-alerts.json
cmp /source/scripts/vmnook-model-proxy.json.example /usr/local/lib/vmnook/vmnook-model-proxy.json.example
cmp /fixtures/owner-model-proxy.json /etc/vmnook-model-proxy.json
run 'y\n' 'vmnook uninstall'
test ! -e /fixtures/admin.log

/usr/sbin/useradd -m -s /bin/sh installer-fixture
printf 'installer-fixture ALL=(ALL:ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/installer-fixture
chmod 440 /etc/sudoers.d/installer-fixture
cp -a /fixtures/releases/v0.2.0 /fixtures/admin-bundle
mv /fixtures/releases/v0.2.0 /fixtures/releases/hidden-v0.2.0
run '' "runuser -u installer-fixture -- sh -c 'sh /fixtures/install-next.sh --bundle-dir /fixtures/admin-bundle --with-admin'"
mv /fixtures/releases/hidden-v0.2.0 /fixtures/releases/v0.2.0
test -x /usr/local/bin/vmnook
grep -Fxq 'setup' /fixtures/admin.log
test "$(cat /etc/vmnook/admin/config.json)" = '{"fixture":true}'
test "$(cat /etc/vmnook/admin/data)" = keep

: > /fixtures/admin.log
touch /fixtures/fail-admin-setup
if run '' 'sh /fixtures/install-next.sh --with-admin --bundle-dir /fixtures/releases/v0.2.0'; then exit 1; fi
grep -Fq 'admin setup failed' /fixtures/output
grep -Fq 'sudo vmnook admin setup' /fixtures/output
grep -Fxq 'setup' /fixtures/admin.log
test -x /usr/local/bin/vmnook
rm /fixtures/fail-admin-setup
run '' 'vmnook admin setup'
grep -Fxq 'setup' /fixtures/admin.log

: > /fixtures/admin.log
touch /fixtures/fail-admin-disable
if run 'y\n' 'vmnook uninstall'; then exit 1; fi
grep -Fq 'Could not disable VMNook admin' /fixtures/output
test -x /usr/local/bin/vmnook
test -f /etc/systemd/system/vm-lifecycle.service
test -f /etc/systemd/system/srv-ssd.mount
findmnt -rnM /srv/ssd >/dev/null
test ! -s /fixtures/admin.log
rm /fixtures/fail-admin-disable
run 'y\n' 'vmnook uninstall'
grep -Fxq 'disable' /fixtures/admin.log
test "$(cat /etc/vmnook/admin/config.json)" = '{"fixture":true}'
test "$(cat /etc/vmnook/admin/data)" = keep
test ! -e /usr/local/bin/vmnook
test ! -e /usr/local/lib/vmnook

mv /etc/vmnook/package /fixtures/bind-state
truncate -s 256M /fixtures/ssd
mkfs.ext4 -qF /fixtures/ssd
device=$(losetup --find --show /fixtures/ssd)
trap 'umount /srv/ssd 2>/dev/null || :; losetup -d "$device" 2>/dev/null || :' EXIT
uuid=$(blkid -s UUID -o value "$device")
mkdir -p /dev/disk/by-uuid
ln -s "$device" "/dev/disk/by-uuid/$uuid"
# The small ext4 disk is sufficient to verify the mount but fails the space check.
if run "2\n$uuid\ny\n" "$install"; then exit 1; fi
grep -Fq 'Insufficient free space at /srv/ssd' /fixtures/output
test "$(findmnt -rnM /srv/ssd -o UUID)" = "$uuid"
umount /srv/ssd
losetup -d "$device"
if run '' "$install"; then exit 1; fi
grep -Fq 'Reconnect the ext4 volume' /fixtures/output
test -z "$(ls -A /srv/ssd)"
cmp /etc/fstab /fixtures/fstab
printf '%s\n' 'Installer protocol passed: KVM refusal, checksums, resume, local build and reuse, failed upgrade, busy VM and mount, exports, snapshots, Gateway state and detached ext4.'
