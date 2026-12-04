// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"testing"
	"time"
)

// M0037: a CMS signer chain is verified at the current time, not at the
// signer-chosen signingTime, so an expired signer certificate is refused.
func TestM0037CMSSignerExpiryIsEnforced(t *testing.T) {
	p7, root, err := SignCMS([]byte("document"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCMSSignature(p7, [][]byte{root}); err != nil {
		t.Fatalf("a current signer was refused: %v", err)
	}
	orig := cmsVerifyNow
	cmsVerifyNow = func() time.Time { return time.Now().Add(3 * time.Hour) } // the cert lived one hour
	defer func() { cmsVerifyNow = orig }()
	if _, err := VerifyCMSSignature(p7, [][]byte{root}); err == nil {
		t.Fatal("an expired signer certificate was accepted")
	}
}
