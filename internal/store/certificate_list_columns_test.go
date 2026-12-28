// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/pem"
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// A list page leaves out the PEM text of a row that holds the DER. It keeps it for a
// row that holds nothing else, because the facts of the leaf are read from it.
func TestCertificateListPageLeavesOutOnlyUnreadBytes(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "list columns"}); err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{"both", "pem", "der", "neither"} {
		leaf, err := mtls.SelfSignedServerCert([]string{kept + ".example.test"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(leaf.TrustPEM)
		c := store.Certificate{TenantID: tenantA, Subject: "CN=" + kept, Fingerprint: crypto.SHA256Hex(block.Bytes),
			Source: "import", CertificateDER: block.Bytes, CertificatePEM: leaf.TrustPEM}
		if kept == "pem" || kept == "neither" {
			c.CertificateDER = nil
		}
		if kept == "der" || kept == "neither" {
			c.CertificatePEM = nil
		}
		if _, err := s.UpsertCertificate(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	full, err := s.SearchOrderedCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 10, nil, nil, "", "subject_asc", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	listed, err := s.SearchCertificateListPage(ctx, tenantA, store.ZeroUUID, nil, 10, nil, nil, "", "subject_asc", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != 4 || len(listed) != 4 {
		t.Fatalf("read %d and %d certificates, want 4", len(full), len(listed))
	}
	for i, want := range full {
		if len(want.CertificateDER) > 0 {
			want.CertificatePEM = nil
		}
		if !reflect.DeepEqual(listed[i], want) {
			t.Errorf("%s: the list page holds\n%+v\nwant\n%+v", want.Subject, listed[i], want)
		}
	}
	if pemOnly := listed[3]; pemOnly.Subject != "CN=pem" || pemOnly.KeyBits != 256 || len(pemOnly.SANs) != 1 {
		t.Errorf("a row that holds only the PEM text lost its facts: %+v", pemOnly)
	}
}
