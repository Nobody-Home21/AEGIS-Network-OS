#!/bin/sh
set -eu
target="$1"
[ -d "$target" ] && [ "$(readlink -f "$target")" != / ] || {
    echo 'A dedicated Buildroot target directory is required.' >&2
    exit 1
}
# Prevent vendor startup scripts from creating a second configuration owner.
rm -f "$target/etc/init.d/S40network" "$target/etc/init.d/S80dnsmasq" "$target/etc/init.d/S35nftables" "$target/etc/init.d/S40nftables" "$target/etc/init.d/S99suricata"
# AEGIS /init loads its modules and applies its sysctls directly. It does
# not dispatch rcS, cron or the BusyBox seed script. The UTM supervisor
# starts Redis when configured. Keep package binaries and remove only the
# reviewed vendor entry points, including both Redis numbering variants.
for service in S01seedrng S01syslog-ng S02sysctl S11modules S41dhcpcd S49chronyd S50crond S50frr S50redis S50sshd S60conntrackd S60keepalived S60redis S97squid S90clamav; do
    rm -f "$target/etc/init.d/$service"
done
# The stock skeleton aliases /var/log to world-writable /tmp. Supervisors open
# fixed privileged log paths, so their parent must be a real protected directory.
if [ -L "$target/var/log" ]; then
    [ "$(readlink "$target/var/log")" = ../tmp ] || {
        echo 'Unexpected source-image log symlink; refusing to follow it.' >&2
        exit 1
    }
    rm "$target/var/log"
fi
install -d -m 0755 "$target/var/log"
install -d "$target/var/lib/aegis" "$target/etc/aegis" "$target/boot/grub"
install -d "$target/etc/netns"
chmod 0711 "$target/var/lib/aegis"
printf '%s\n' AEGIS-DEDICATED-APPLIANCE > "$target/etc/aegis/appliance"
# Both image profiles resolve appliance names through the managed loopback
# resolver. Buildroot's stock link points at a file its network script used to
# create; that script is deliberately removed above to keep one network owner.
if [ -L "$target/etc/resolv.conf" ]; then
    [ "$(readlink "$target/etc/resolv.conf")" = ../run/resolv.conf ] || {
        echo 'Unexpected resolver symlink in source image.' >&2
        exit 1
    }
    rm "$target/etc/resolv.conf"
fi
printf 'nameserver 127.0.0.1\n' > "$target/etc/resolv.conf"
chmod 0644 "$target/etc/resolv.conf"
[ -f "$target/etc/inittab" ] || { echo 'AEGIS requires the BusyBox init table.' >&2; exit 1; }
sed '\|^::respawn:/usr/sbin/aegis-network-monitor$|d' "$target/etc/inittab" > "$target/etc/inittab.aegis"
printf '%s\n' '::respawn:/usr/sbin/aegis-network-monitor' >> "$target/etc/inittab.aegis"
mv "$target/etc/inittab.aegis" "$target/etc/inittab"
chmod 0644 "$target/etc/inittab"
printf '%s\n' 'AEGIS network monitor is supervised by BusyBox init.' > "$target/etc/aegis/network-monitor-init"
# The source image uses the same unattended installer/early boot and A/B layout
# as the executable engineering profile, with source-built target tools.
board=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project=$(CDPATH= cd -- "$board/../../../.." && pwd)
install -d "$target/usr/share/aegis-installer"
install -m 0755 "$project/appliance/validation/init" "$target/init"
[ -f "$target/usr/bin/aegis" ] && [ ! -L "$target/usr/bin/aegis" ] || {
    echo 'AEGIS controller must be an ordinary source-image executable.' >&2
    exit 1
}
chmod 0755 "$target/usr" "$target/usr/bin" "$target/usr/bin/aegis"
# Squid's package sysconfdir differs from the engineering profile. The typed
# compiler names one canonical ordinary support file in both images. Preserve
# the source package's original table and copy its exact bytes; fakeroot sets
# root ownership when the target archive is produced.
if [ -x "$target/usr/sbin/squid" ]; then
    python3 "$board/normalize-squid-support.py" --target "$target"
fi
# OpenSSH's build-profile helper directories differ from Debian's engineering
# package. Keep their native paths and provide explicit cross-profile aliases.
# Host-based client authentication is disabled; its set-ID helper is unneeded.
if [ -x "$target/usr/sbin/sshd" ]; then
    install -d -m 0755 "$target/usr/lib/openssh"
    for helper in sshd-session sshd-auth sftp-server; do
        [ -f "$target/usr/libexec/$helper" ] && [ ! -L "$target/usr/libexec/$helper" ] || exit 1
        if [ -L "$target/usr/lib/openssh/$helper" ]; then
            [ "$(readlink "$target/usr/lib/openssh/$helper")" = "../../libexec/$helper" ] || exit 1
        else
            [ ! -e "$target/usr/lib/openssh/$helper" ] || exit 1
            ln -s "../../libexec/$helper" "$target/usr/lib/openssh/$helper"
        fi
    done
    rm -f "$target/usr/libexec/ssh-keysign"
fi
install -m 0644 "$project/appliance/validation/iso-storage.py" "$target/usr/share/aegis-installer/iso-storage.py"
install -m 0755 "$project/appliance/validation/install.sh" "$target/usr/sbin/aegis-auto-install"
# Clearly labelled harmless fixtures exercise the exact built kernel/sensor.
install -m 0755 "$project/appliance/validation/selftest.sh" "$target/usr/sbin/aegis-guest-selftest"
install -m 0755 "$project/appliance/validation/worker-selftest.sh" "$target/usr/sbin/aegis-worker-selftest"
install -d "$target/tests"
[ ! -L "$target/tests" ] && [ ! -L "$target/tests/policy-fixtures" ] || {
    echo 'Unexpected source-image test fixture symlink.' >&2
    exit 1
}
rm -rf "$target/tests/policy-fixtures"
install -d "$target/tests/policy-fixtures"
cp -R "$project/tests/policy-fixtures/." "$target/tests/policy-fixtures/"
install -m 0644 "$project/appliance/validation/selftest.rules" "$target/tests/selftest.rules"
install -m 0644 "$project/appliance/validation/suricata.yaml" "$target/tests/suricata.yaml"
install -m 0644 "$board/grub-ab.cfg" "$target/usr/share/aegis-installer/grub-ab.cfg"
install -m 0644 "$BINARIES_DIR/efi-part/EFI/BOOT/bootx64.efi" "$target/usr/share/aegis-installer/bootx64.efi"
printf '%s\n' 'AEGIS source-built Buildroot appliance.' > "$target/etc/aegis/image-kind"
cat > "$target/etc/inittab" <<'EOF'
tty1::respawn:/sbin/getty -f /run/aegis/console.issue 0 tty1 linux
::respawn:/usr/sbin/aegis-network-monitor
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/umount -a -r
EOF
# Runtime mounts are provided by /init before any service or credential is read.
# Serial login services are absent from the complete table above.
chmod +x "$target/usr/sbin/aegis-cli"
chmod +x "$target/etc/init.d/S40aegis" "$target/etc/init.d/S41aegis-console" "$target/etc/init.d/S42aegis-network-monitor" "$target/usr/sbin/aegis-network-monitor" "$target/usr/sbin/aegis-network-dhcp" "$target/usr/share/udhcpc/default.script" "$target/usr/sbin/aegis-setup" "$target/usr/sbin/aegis-supervise" "$target/usr/sbin/aegis-sensor-supervise" "$target/usr/sbin/aegis-console-credentials" "$target/usr/sbin/aegis-console-info" "$target/usr/sbin/passwd" "$target/usr/sbin/aegis-boot-slot" "$target/usr/sbin/aegis-kernel-hardening"
# The requested admin account is the full local appliance administrator. Its
# shared console/web hash is created on writable state by S41, never baked in.
printf '%s\n' 'admin:x:0:0:AEGIS administrator:/root:/bin/sh' > "$target/etc/passwd.aegis"
awk -F: '$1 != "admin" {print}' "$target/etc/passwd" >> "$target/etc/passwd.aegis"
mv "$target/etc/passwd.aegis" "$target/etc/passwd"
chmod 0644 "$target/etc/passwd"
# Failed credential preparation leaves both entry points locked.
awk -F: -v OFS=: '$1 == "root" {$2="!"} $1 != "admin" {print}' "$target/etc/shadow" > "$target/etc/shadow.aegis"
printf '%s\n' 'admin:*:1:0:99999:7:::' >> "$target/etc/shadow.aegis"
mv "$target/etc/shadow.aegis" "$target/etc/shadow"
chmod 0600 "$target/etc/shadow"
# BusyBox's source skeleton calls GID 65534 "nobody"; the shared service and
# packet fixtures deliberately use the standard nogroup alias for dnsmasq.
if grep -q '^nogroup:' "$target/etc/group"; then
    grep -Eq '^nogroup:[^:]*:65534:' "$target/etc/group" || {
        echo 'nogroup must identify the dedicated unprivileged GID 65534.' >&2
        exit 1
    }
else
    printf '%s\n' 'nogroup:x:65534:' >> "$target/etc/group"
fi
chmod 0644 "$target/etc/group"
# The isolated validator runs as UID 65533 before Suricata reads its public
# support databases. Upstream installation may preserve a restrictive build
# umask. Normalize only these static, non-secret files, including Suricata 8's
# implicit threshold-file path. Image ownership is set to root by fakeroot.
if [ -x "$target/usr/bin/suricata" ]; then
    [ -d "$target/etc/suricata" ] && [ ! -L "$target/etc" ] && [ ! -L "$target/etc/suricata" ] || {
        echo 'Suricata support files require a real source-image directory.' >&2
        exit 1
    }
    for name in classification.config reference.config threshold.config; do
        support="$target/etc/suricata/$name"
        [ -f "$support" ] && [ ! -L "$support" ] || {
            echo "Suricata support file is missing or not a regular file: $name" >&2
            exit 1
        }
        chmod 0644 "$support"
    done
fi
