#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# Build a new filesystem from a verified Bookworm package transaction. Keep
# glibc for vendor PKCS#11 modules, without a package manager, interpreters for
# package scripts, locale conversion plugins or smart-card desktop services.
set -eu
export LC_ALL=C
root=/rootfs
case "$(dpkg --print-architecture)" in
    amd64) multi=x86_64-linux-gnu; loader=/lib64/ld-linux-x86-64.so.2 ;;
    arm64) multi=aarch64-linux-gnu; loader=/lib/ld-linux-aarch64.so.1 ;;
    *) echo 'unsupported HSM runtime architecture' >&2; exit 1 ;;
esac

# Keep the Debian source version as well as the installed binary version.
# OpenSC is rebuilt from that same patched source without desktop notifications.
package() {
    name=$1
    version=$(dpkg-query -W -f='${Version}' "$name")
    source=$(dpkg-query -W -f='${source:Package} (${source:Version})' "$name")
    arch=$(dpkg-query -W -f='${Architecture}' "$name")
    case "$name" in
        opensc|opensc-pkcs11) version="$version+trstctl1" ;;
    esac
    printf 'Package: %s\nStatus: install ok installed\nArchitecture: %s\nSource: %s\nVersion: %s\n\n' \
        "$name" "$arch" "$source" "$version" >> "$root/var/lib/dpkg/status"
    copyright=/usr/share/doc/$name/copyright
    install -Dm644 "$copyright" "$root$copyright"
}

# Copy the file under its ABI name, dereferencing any link in the build stage.
library() {
    for lib do
        install -Dm755 "/usr/lib/$multi/$lib" "$root/usr/lib/$multi/$lib"
    done
}

mkdir -p "$root"/var/lib/dpkg "$root"/usr/bin "$root"/usr/share "$root"/etc "$root"/run
ln -s usr/lib "$root"/lib
ln -s usr/bin "$root"/bin
install -d -m 1777 "$root"/tmp
install -Dm644 /usr/lib/os-release "$root"/usr/lib/os-release
ln -s ../usr/lib/os-release "$root"/etc/os-release
cp -a /usr/share/common-licenses "$root"/usr/share/
cp /etc/debian_version /etc/passwd /etc/group /etc/nsswitch.conf "$root"/etc/
for p in base-files libc6 libgcc-s1 libstdc++6 libssl3 libsofthsm2 softhsm2-common; do package "$p"; done
library "${loader##*/}" libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libresolv.so.2 \
    libnss_dns.so.2 libnss_files.so.2 libgcc_s.so.1 libstdc++.so.6 libcrypto.so.3 libssl.so.3 \
    softhsm/libsofthsm2.so
mkdir -p "$root${loader%/*}" "$root"/usr/lib/softhsm
ln -s "/usr/lib/$multi/${loader##*/}" "$root$loader"
ln -s "../$multi/softhsm/libsofthsm2.so" "$root"/usr/lib/softhsm/libsofthsm2.so
install -Dm644 /usr/share/softhsm/softhsm2.conf "$root"/etc/softhsm/softhsm2.conf
install -Dm644 /usr/share/p11-kit/modules/softhsm2.module "$root"/usr/share/p11-kit/modules/softhsm2.module
install -d -m 0700 -o 65532 -g 65532 "$root"/run/trstctl "$root"/var/lib/softhsm/tokens
ln -s /run "$root"/var/run

# BuildKit's user-mode emulator starts a child through /proc/self/exe.
# The isolated filesystem has no procfs. Supply the same emulator there
# just for the checks, in directories created by this build.
emulator=/dev/.buildkit_qemu_emulator
if [ -x "$emulator" ]; then
    mkdir "$root/proc" "$root/proc/self"
    install -m755 "$emulator" "$root/proc/self/exe"
fi

case "$1" in
    signer-hsm)
        install -d -m 0700 -o 65532 -g 65532 "$root"/data/signer
        ;;
    agent-pkcs11)
        for p in softhsm2 opensc opensc-pkcs11 libpcsclite1 zlib1g dash coreutils grep libselinux1 libpcre2-8-0; do package "$p"; done
        install -d -m 0700 -o 65532 -g 65532 "$root"/var/lib/trstctl-agent
        library libpcsclite.so.1 libz.so.1 libselinux.so.1 libpcre2-8.so.0
        for cmd in dash id grep ls mkdir softhsm2-util; do
            install -m755 "/usr/bin/$cmd" "$root/usr/bin/$cmd"
        done
        ln -s dash "$root"/usr/bin/sh
        install -Dm644 /etc/opensc/opensc.conf "$root"/etc/opensc/opensc.conf
        install -Dm644 /usr/share/p11-kit/modules/opensc-pkcs11.module "$root"/usr/share/p11-kit/modules/opensc-pkcs11.module
        install -m755 /tmp/opensc/usr/bin/pkcs11-tool "$root"/usr/bin/
        mkdir -p "$root/usr/lib/$multi/pkcs11"
        for lib in libopensc.so.8 libsmm-local.so.8 opensc-pkcs11.so onepin-opensc-pkcs11.so; do
            install -m755 "/tmp/opensc/usr/lib/$multi/$lib" "$root/usr/lib/$multi/$lib"
        done
        for lib in opensc-pkcs11.so onepin-opensc-pkcs11.so; do
            ln -s "../$lib" "$root/usr/lib/$multi/pkcs11/$lib"
            chroot "$root" "$loader" --list "/usr/lib/$multi/$lib"
        done
        chroot "$root" /usr/bin/softhsm2-util --version
        chroot "$root" /usr/bin/pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --list-slots
        ;;
    *) exit 1 ;;
esac
chroot "$root" "$loader" --list /usr/lib/softhsm/libsofthsm2.so

if [ -x "$emulator" ]; then
    rm "$root/proc/self/exe"
    rmdir "$root/proc/self" "$root/proc"
fi
test ! -e "$root/proc"

# Bookworm records the complete source packages. Check which parts actually
# ship. No glibc converter directory, external locales or MiniZip may enter
# either image (CVE-2026-146838 and CVE-2023-45853).
find "$root" \( -iname gconv -o -name locale -o -name locale-archive -o -iname 'yi_US*' \
    -o -iname 'CP125[58]*' -o -iname '*minizip*' \) -print > /tmp/unexpected-runtime-files
if [ -s /tmp/unexpected-runtime-files ]; then
    cat /tmp/unexpected-runtime-files >&2
    exit 1
fi
if [ -f "$root/usr/lib/$multi/libz.so.1" ]; then
    # Verify the shipped zlib has its public API and no MiniZip entry point.
    grep -aFq 'zlibVersion' "$root/usr/lib/$multi/libz.so.1"
    if grep -aFq 'zipOpenNewFileInZip4_64' "$root/usr/lib/$multi/libz.so.1"; then
        echo "unexpected MiniZip code in the runtime zlib" >&2
        exit 1
    fi
fi
