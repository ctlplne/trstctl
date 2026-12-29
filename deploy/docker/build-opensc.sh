#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
# Run offline in the agent's opensc-build stage, on the target architecture.
set -eu
export LC_ALL=C

sha256sum -c --strict - <<'SUMS'
76f2ac02b702ef0ab7b520ff199e4cc3709d56022e6d436bc1c55f3d1e36102a  opensc_0.23.0-0.3+deb12u2.dsc
a08b475834e3c3b0efd9bfc46adfcc3440d3975c2fb3ab2ef29342b879d41370  opensc_0.23.0.orig.tar.gz
ac259b36979e9d8cb5677c79865116a759f473fd7cbd97548d7828b358a95a5a  opensc_0.23.0-0.3+deb12u2.debian.tar.xz
SUMS

# The Debian source package applies its security patches during extraction.
dpkg-source -x opensc_0.23.0-0.3+deb12u2.dsc source
cd source
test "$(dpkg-parsechangelog -S Version)" = 0.23.0-0.3+deb12u2
triplet=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
SOURCE_DATE_EPOCH=$(dpkg-parsechangelog -S Timestamp)
export SOURCE_DATE_EPOCH
export DEB_BUILD_MAINT_OPTIONS=hardening=+all
export DEB_CFLAGS_MAINT_APPEND='-Wno-error=deprecated-declarations -Wno-error=maybe-uninitialized'
flags=$(dpkg-buildflags --export=sh)
eval "$flags"
autoreconf --install --force
./configure --prefix=/usr --sysconfdir=/etc --libdir="/usr/lib/$triplet" \
    --enable-pcsc --enable-openssl --enable-zlib --enable-sm --enable-dnie-ui \
    --disable-notify --disable-readline --disable-man --disable-static
make -j2
make install DESTDIR=/work/installed

# Preserve Debian's SONAMEs and the provider path that operators configure.
out=/out/opensc/usr
lib="$out/lib/$triplet"
install -d "$lib" "$out/bin"
install /work/installed/usr/bin/pkcs11-tool "$out/bin/"
cd "/work/installed/usr/lib/$triplet"
cp -a libopensc.so.8* libsmm-local.so.8* opensc-pkcs11.so onepin-opensc-pkcs11.so "$lib/"

export LD_LIBRARY_PATH="$lib"
for file in "$out/bin/pkcs11-tool" "$lib/libopensc.so.8" "$lib/libsmm-local.so.8" "$lib/"*pkcs11.so; do
    strip --strip-unneeded "$(readlink -f "$file")"
    dependencies=$(ldd "$file")
    if printf '%s\n' "$dependencies" | grep -Eq 'not found|lib(glib|gio|gobject|readline|sqlite3|tinfo)'; then
        echo "unexpected OpenSC dependencies in $file" >&2
        exit 1
    fi
done
ldd "$lib/libopensc.so.8" | grep 'libcrypto.so.3 '
ldd "$lib/libopensc.so.8" | grep 'libz.so.1 '
# This isolated builder has no PC/SC reader. OpenSC 0.23 prints its identity
# after C_Initialize, then returns 1 on the empty slot list. Require both
# messages so a missing provider or initialization failure cannot pass.
status=0
"$out/bin/pkcs11-tool" --module "$lib/opensc-pkcs11.so" --show-info >/work/info 2>/work/slots || status=$?
test "$status" = 1
grep -E '^Manufacturer +OpenSC Project' /work/info
grep -E '^Library +OpenSC smartcard framework \(ver 0\.23\)' /work/info
test "$(cat /work/slots)" = 'No slots.'
