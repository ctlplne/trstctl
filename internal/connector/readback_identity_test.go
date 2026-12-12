// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"strings"
	"testing"
)

func TestReadbackRequiresComparableCertificateIdentities(t *testing.T) {
	full := strings.Repeat("a1", 32)
	for _, test := range []struct {
		name, expected, observed string
		bound                    bool
		want                     ReadbackVerdict
	}{
		{"complete leaf matches", full, full, true, ReadbackServing},
		{"shipped object name matches", full, full[:objectNameFingerprintLen], true, ReadbackServing},
		{"matching object detached", full, full[:objectNameFingerprintLen], false, ReadbackInstalledNotBound},
		{"other full certificate", full, strings.Repeat("cc", 32), true, ReadbackDiverged},
		{"missing deployment identity", "", full, true, ReadbackUnknown},
		{"incomplete deployment identity", full[:10], full, true, ReadbackUnknown},
		{"incomplete device identity", full, full[:10], true, ReadbackUnknown},
		{"malformed full device identity", full, strings.Repeat("z", 64), true, ReadbackUnknown},
		{"unrecognized length", full, full + "a1", true, ReadbackUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			installed := Installed{ObjectName: "listener", Fingerprint: test.observed, Bound: test.bound}
			if got := ClassifyReadback(installed, test.expected); got != test.want {
				t.Errorf("classified certificate evidence as %s, want %s", got, test.want)
			}
		})
	}
}
