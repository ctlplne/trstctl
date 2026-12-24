// SPDX-License-Identifier: BUSL-1.1

package cbom

import "testing"

// An asset that is both out of policy and quantum vulnerable is one asset that needs attention.
func TestProgressCountsEachAssetNeedingAttentionOnce(t *testing.T) {
	findings := []Finding{
		{Class: Classification{OutOfPolicy: true, QuantumVulnerable: true}},
		{Class: Classification{OutOfPolicy: true}},
		{Class: Classification{QuantumVulnerable: true}},
		{},
	}
	p := ProgressFor(findings)
	if p.NeedsAttentionAssets != 3 || p.OutOfPolicyAssets != 2 || p.QuantumVulnerableAssets != 2 {
		t.Fatalf("progress = %+v, want 3 assets needing attention once each", p)
	}
}
