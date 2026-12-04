// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"
	"time"
)

type n0108Source struct{}

func (n0108Source) WorkloadJWTKeysFor(context.Context, string) ([]WorkloadJWTKey, bool, error) {
	return nil, false, nil
}
func (n0108Source) RotateWorkloadJWTKey(context.Context, string, time.Duration, time.Duration) ([]WorkloadJWTKey, error) {
	return nil, nil
}
func (n0108Source) WorkloadJWTPublicKeysFor(context.Context, string) ([]WorkloadJWTPublicKey, bool, error) {
	return []WorkloadJWTPublicKey{{KeyID: "spiffe-jwt", PublicKeyDER: []byte("own")}}, true, nil
}

// N0108: trstctl's authority kid namespace is reserved and its own key wins a
// collision in the served set.
func TestN0108ReservedSPIFFEJWTKeyIDs(t *testing.T) {
	for id, want := range map[string]bool{
		"spiffe-jwt": true, "spiffe-jwt-g2": true, "spiffe-jwt-g17": true, " spiffe-jwt ": true,
		"spiffe-jwt-gx": false, "spiffe-jwt-g": false, "spire-key-1": false, "spiffe-jwt-2": false,
	} {
		if got := reservedWorkloadJWTKeyID(id); got != want {
			t.Errorf("reservedWorkloadJWTKeyID(%q) = %v, want %v", id, got, want)
		}
	}
	a := &API{workloadJWTKeys: n0108Source{}}
	exp := time.Now().Add(time.Hour)
	items, err := a.withSPIFFEJWTAuthority(context.Background(), "t", []spiffeUpstreamJWTKeyResponse{
		{KeyID: "spiffe-jwt", PublicKey: []byte("foreign"), ExpiresAt: &exp, PublishedBy: "someone"},
	})
	if err != nil || len(items) != 1 || string(items[0].PublicKey) != "own" || items[0].PublishedBy != SPIFFEJWTAuthorityPublisher {
		t.Fatalf("a published key shadowed trstctl's authority key: %+v err=%v", items, err)
	}
}
