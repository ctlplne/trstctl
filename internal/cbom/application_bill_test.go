// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestApplicationBillKeepsUnknownEvidenceOutOfVerifiedInventory(t *testing.T) {
	b := NewApplicationBill("orders")
	c := store.Certificate{TenantID: "other", ID: "leaf", Fingerprint: strings.Repeat("a", 64), KeyAlgorithm: "unverified-label"}
	if _, err := b.AddLeaf(c); err == nil {
		t.Fatal("accepted a different tenant")
	}
	c.TenantID = "orders"
	for _, tc := range []struct {
		expected string
		der      []byte
	}{
		{"metadata_only", nil},
		{"unverified_leaf", []byte("unreadable leaf")},
	} {
		c.CertificateDER = tc.der
		leaf, err := b.AddLeaf(c)
		if err != nil || leaf.Evidence != tc.expected || leaf.Assessment != nil || leaf.Algorithm != "" || leaf.KeyID != "" {
			t.Fatalf("claimed knowledge of a key without the leaf: %+v, %v", leaf, err)
		}
	}
	meta := CycloneDXMeta{GeneratedAt: time.Now(), SerialUUID: "73f1e52b-faf2-408c-bc0c-30fb6e503c21"}
	for _, invalid := range []string{"", "null", "[1]", "{"} {
		if _, err := b.Document(meta, "orders-app", json.RawMessage(invalid)); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	doc, err := b.Document(meta, "orders-app", json.RawMessage(`{"unknown":["retained_leaf"]}`))
	if err != nil || len(doc.Components) != 0 || len(doc.Compositions) == 0 || doc.Compositions[0].Aggregate == "complete" {
		t.Fatalf("missing evidence became complete: %+v, %v", doc, err)
	}
}
