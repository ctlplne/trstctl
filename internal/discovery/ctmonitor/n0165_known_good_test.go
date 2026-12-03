// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto/ctlog"
)

// N0165: a final certificate must not be matched by issuer text and serial.
func TestN0165FinalCertificatesMatchByFingerprintOnly(t *testing.T) {
	e := ctlog.Entry{FingerprintSHA256: "ff", Issuer: "CN=Some CA", SerialHex: "01"}
	if fp, iss, ser := knownGoodKeys(e); fp != "ff" || iss != "" || ser != "" {
		t.Fatalf("final certificate keys = %q %q %q, want the fingerprint only", fp, iss, ser)
	}
	e.Precert = true
	if fp, iss, ser := knownGoodKeys(e); fp != "ff" || iss != "CN=Some CA" || ser != "01" {
		t.Fatalf("precertificate keys = %q %q %q, want fingerprint, issuer and serial", fp, iss, ser)
	}
}
