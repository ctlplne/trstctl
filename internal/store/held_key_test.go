// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// What checks an old certificate is named, not left over: an import and a subordinate that
// this installation signed count, a certificate that only a host or a scan reported does
// not, however many of those carry the name.
func TestOnlyVouchedCertificatesAreTriedAsAnIssuer(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "66720000-0000-4000-8000-0000000000c1"
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	recorded := map[string]string{}
	record := func(n int, source string, imported bool) {
		t.Helper()
		der, err := crypto.SelfSignedCACert(key, "old root", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			t.Fatal(err)
		}
		recorded[info.SHA256Fingerprint] = fmt.Sprintf("%03d", n)
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{ID: fmt.Sprintf("66720000-0000-4000-8000-%012d", n+1), TenantID: tenant,
				Subject: "CN=old root", Fingerprint: info.SHA256Fingerprint, Source: source, Imported: imported, CertificateDER: der})
		}); err != nil {
			t.Fatal(err)
		}
	}
	for n := range 60 {
		record(n, []string{"host-adopted:nginx", "discovery:network", "cloud-aws"}[n%3], false)
	}
	record(100, "import", true)
	record(101, store.CertificateSourceCASigned, false)
	got, err := s.VouchedIssuerCertificates(ctx, tenant, "CN=old root")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, c := range got {
		info, err := certinfo.Inspect(c.Raw)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, recorded[info.SHA256Fingerprint]+" "+c.Source)
	}
	slices.Sort(found)
	if want := []string{"100 " + store.IssuerFromImport, "101 " + store.IssuerFromSubordinate}; !slices.Equal(found, want) {
		t.Fatalf("tried as an issuer: %q, want %q", found, want)
	}
}
