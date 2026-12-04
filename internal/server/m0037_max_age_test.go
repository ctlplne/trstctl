// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest/awsiid"
	"trstctl.com/trstctl/internal/attest/azureimds"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// TestM0037TrustSourceMaxAgeReachesAttestors proves a trust source's
// max_age_seconds is the age limit of the AWS and Azure attestors built from it.
func TestM0037TrustSourceMaxAgeReachesAttestors(t *testing.T) {
	_, root, err := crypto.SignCMS([]byte(`{"instanceId":"i-1","accountId":"123456789012"}`))
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
	src := func(method string, maxAge int) store.WorkloadAttesterTrustSource {
		return store.WorkloadAttesterTrustSource{ID: "s1", Method: method, RootCertsPEM: []string{rootPEM},
			AllowedAccounts: []string{"123456789012"}, MaxAgeSeconds: maxAge}
	}
	a, err := attestorFromTrustSource(src("aws_iid", 3600))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.(*awsiid.Attestor).MaxAge; got != time.Hour {
		t.Fatalf("aws MaxAge = %s, want 1h", got)
	}
	z, err := attestorFromTrustSource(src("azure_imds", 7200))
	if err != nil {
		t.Fatal(err)
	}
	if got := z.(*azureimds.Attestor).MaxAge; got != 2*time.Hour {
		t.Fatalf("azure MaxAge = %s, want 2h", got)
	}
	n, err := attestorFromTrustSource(src("aws_iid", 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := n.(*awsiid.Attestor).MaxAge; got != 0 {
		t.Fatalf("unset MaxAge = %s, want 0", got)
	}
}
