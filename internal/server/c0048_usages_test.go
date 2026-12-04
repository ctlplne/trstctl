// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
)

// TestC0048UsagesNarrowIssuedEKUs proves a request naming one usage is issued
// only that EKU, and a usage the profile does not grant is refused.
func TestC0048UsagesNarrowIssuedEKUs(t *testing.T) {
	got, err := narrowProfileToUsages(crypto.LeafProfile{}, []string{"digital signature", "client auth"})
	if err != nil || !slices.Equal(got.AllowedExtKeyUsage, []string{"clientAuth"}) {
		t.Fatalf("client auth only: %v, %v", got.AllowedExtKeyUsage, err)
	}
	got, err = narrowProfileToUsages(crypto.LeafProfile{}, []string{"key encipherment"})
	if err != nil || len(got.AllowedExtKeyUsage) != 0 {
		t.Fatalf("key-use only must keep the profile: %v, %v", got.AllowedExtKeyUsage, err)
	}
	_, err = narrowProfileToUsages(crypto.LeafProfile{AllowedExtKeyUsage: []string{"serverAuth"}}, []string{"client auth"})
	if !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("a usage outside the profile was allowed: %v", err)
	}
}
