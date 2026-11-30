// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

func TestPrivateEndpointDialOptionsKeepOnlyPrivateRanges(t *testing.T) {
	opts, err := privateEgressSafeClientOptions([]string{"8.8.8.0/24", "10.20.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.AllowPrivateCIDRs) != 1 || opts.AllowPrivateCIDRs[0].String() != "10.20.0.0/16" {
		t.Fatalf("private endpoint dial options = %v, want the private range only", opts.AllowPrivateCIDRs)
	}
}
