// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"strings"
	"testing"
)

// Keep the command-line and token interfaces without shipping the desktop
// notification stack. The build also checks the actual shared objects.
func TestOpenSCBuildInputs(t *testing.T) {
	df := readArtifact(t, "Dockerfile.agent-pkcs11")
	_, after, ok := strings.Cut(df, "FROM ${BUILD_IMAGE} AS opensc-build\n")
	stage, _, end := strings.Cut(after, "\nFROM ")
	if !ok || !end {
		t.Fatal("missing isolated OpenSC builder")
	}
	for _, want := range []string{
		"deb-src [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261201T000000Z bookworm main",
		"source --download-only opensc=0.23.0-0.3+deb12u2",
		"libpcsclite-dev=1.9.9-2", "libssl-dev=3.0.22-1~deb12u2", "zlib1g-dev=1:1.2.13.dfsg-1+deb12u1",
		"RUN --network=none sh /tmp/build-opensc.sh",
	} {
		if !strings.Contains(stage, want) {
			t.Errorf("missing pinned OpenSC input or isolated build %q", want)
		}
	}
	for _, unsafe := range []string{"trusted=yes", "--allow-unauthenticated", "--allow-insecure-repositories"} {
		if strings.Contains(stage, unsafe) {
			t.Errorf("OpenSC builder must authenticate its inputs, found %q", unsafe)
		}
	}
	if !strings.Contains(df, "COPY --from=opensc-build /out/opensc/ /tmp/opensc/") {
		t.Fatal("agent packaging bypasses the OpenSC rebuild")
	}
	script := readArtifact(t, "build-opensc.sh")
	for _, want := range []string{
		"76f2ac02b702ef0ab7b520ff199e4cc3709d56022e6d436bc1c55f3d1e36102a  opensc_0.23.0-0.3+deb12u2.dsc",
		"a08b475834e3c3b0efd9bfc46adfcc3440d3975c2fb3ab2ef29342b879d41370  opensc_0.23.0.orig.tar.gz",
		"ac259b36979e9d8cb5677c79865116a759f473fd7cbd97548d7828b358a95a5a  opensc_0.23.0-0.3+deb12u2.debian.tar.xz",
		"--enable-pcsc", "--enable-openssl", "--enable-zlib", "--enable-sm",
		"--disable-notify", "--disable-readline",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing OpenSC source pin or configuration %q", want)
		}
	}
	verify := strings.Index(script, "sha256sum -c")
	extract := strings.Index(script, "dpkg-source -x opensc_0.23.0-0.3+deb12u2.dsc")
	if verify < 0 || extract <= verify || extract >= strings.Index(script, "./configure") {
		t.Fatal("verify the source before unpacking it and apply the Debian patches before building")
	}
}
