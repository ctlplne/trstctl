// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// C0140: one erasure per tenant, a bounded number across tenants.
func TestPrivacyErasureAdmissionC0140(t *testing.T) {
	var p privacyErasureAdmission
	releaseA, ok := p.admit("a", "k1")
	if !ok {
		t.Fatal("first erasure refused")
	}
	if _, ok := p.admit("a", "k2"); ok {
		t.Fatal("a tenant ran two erasures at once")
	}
	// A retry of the running request is the same erasure and takes no new
	// place; a third copy is refused.
	retry, ok := p.admit("a", "k1")
	if !ok {
		t.Fatal("a retry of the running erasure was refused")
	}
	if _, ok := p.admit("a", "k1"); ok {
		t.Fatal("a third copy of one erasure was admitted")
	}
	retry()
	if _, ok := p.admit("a", "k2"); ok {
		t.Fatal("the tenant's place was freed while its erasure still ran")
	}
	var releases []func()
	for _, tenant := range []string{"b", "c"} {
		release, ok := p.admit(tenant, "k")
		if !ok {
			t.Fatalf("tenant %s refused under the deployment limit", tenant)
		}
		releases = append(releases, release)
	}
	if _, ok := p.admit("d", "k"); ok {
		t.Fatalf("more than %d erasures admitted", privacyErasureDeploymentLimit)
	}
	releaseA()
	releaseA()
	if release, ok := p.admit("d", "k"); !ok {
		t.Fatal("a freed place was not reusable")
	} else {
		release()
	}
	if release, ok := p.admit("a", "k3"); !ok {
		t.Fatal("the tenant could not erase again after its erasure ended")
	} else {
		release()
	}
	for _, release := range releases {
		release()
	}
}
