// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"strings"
	"testing"
)

// A new final layer cannot undo the packages in a general-purpose parent.
// Keep the complete apt transaction at build time and copy only the runtime.
func TestHSMImagesShipReducedRuntimeWithPackageEvidence(t *testing.T) {
	for _, name := range []string{"signer-hsm", "agent-pkcs11"} {
		t.Run(name, func(t *testing.T) {
			df := readArtifact(t, "Dockerfile."+name)
			build, final, ok := strings.Cut(df, "\nFROM scratch AS runtime\n")
			if !ok || strings.Contains(final, "\nFROM ") || strings.Contains(final, "\nRUN ") {
				t.Fatal("expected a clean final filesystem containing only runtime files")
			}
			for _, check := range []string{
				"FROM ${BASE_IMAGE} AS packages", "apt-closure." + name + ".txt",
				"diff /tmp/apt-expected /tmp/apt-installed", "sh /tmp/hsm-runtime.sh " + name,
				"sh /tmp/os-packages.sh \"${VERSION}\" /rootfs /rootfs/usr/share/licenses/trstctl/OS_PACKAGES.txt",
			} {
				if !strings.Contains(build, check) {
					t.Errorf("missing pinned runtime input or inventory step %q", check)
				}
			}
			for _, check := range []string{
				"COPY --from=packages /rootfs/ /", "COPY --from=trust /out/trust/ca-certificates.crt",
				"COPY --from=build /out/licenses /usr/share/licenses/trstctl", "USER 65532:65532",
			} {
				if !strings.Contains(final, check) {
					t.Errorf("missing runtime instruction %q", check)
				}
			}
		})
	}
}

// The vulnerability reports cover whole source packages. The runtime must
// continue to exclude glibc's CP1255/CP1258 converters and MiniZip.
func TestHSMRuntimeChecksPackageContents(t *testing.T) {
	script := readArtifact(t, "hsm-runtime.sh")
	for _, check := range []string{
		"/etc/debian_version", "/var/lib/dpkg/status",
		"gconv", "locale-archive", "yi_US*", "CP125[58]*", "*minizip*",
		"zipOpenNewFileInZip4_64", "exit 1",
	} {
		if !strings.Contains(script, check) {
			t.Errorf("missing runtime package check %q", check)
		}
	}
}

// BuildKit's guest exec needs /proc/self/exe inside the new root. Keep every
// loader and tool check between setup and removal of that build-only file.
func TestHSMRuntimeChecksUnderBuildKitEmulation(t *testing.T) {
	script := readArtifact(t, "hsm-runtime.sh")
	before, rest, ok := strings.Cut(script, `install -m755 "$emulator" "$root/proc/self/exe"`)
	if !ok || !strings.Contains(before, "emulator=/dev/.buildkit_qemu_emulator") || strings.Contains(before, "chroot ") {
		t.Fatal("stage BuildKit's emulator before the first isolated tool runs")
	}
	checks, after, ok := strings.Cut(rest, `rm "$root/proc/self/exe"`)
	if !ok || strings.Contains(after, "chroot ") || !strings.Contains(after, `rmdir "$root/proc/self" "$root/proc"`) {
		t.Fatal("remove the temporary emulator and its directories after all checks")
	}
	for _, check := range []string{
		`chroot "$root" "$loader" --list "/usr/lib/$multi/$lib"`,
		`chroot "$root" /usr/bin/softhsm2-util --version`,
		`chroot "$root" /usr/bin/pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --list-slots`,
		`chroot "$root" "$loader" --list /usr/lib/softhsm/libsofthsm2.so`,
	} {
		if !strings.Contains(checks, check) {
			t.Errorf("missing isolated check %q", check)
		}
	}
}
