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
