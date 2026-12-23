// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateOrderTiesMissingValuesAndTenantAnchor(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	soon := time.Date(2032, 2, 4, 0, 0, 0, 0, time.UTC)
	later := soon.Add(48 * time.Hour)
	add := func(tenant, serial, subject string, sans []string, deadline *time.Time) string {
		t.Helper()
		row, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, Subject: subject, SANs: sans, Issuer: "CN=local", Serial: serial,
			Fingerprint: crypto.SHA256Hex([]byte("order-" + serial)), Source: "discovery:network", Status: "active", NotAfter: deadline})
		if err != nil {
			t.Fatal(err)
		}
		return row.ID
	}
	a := add(tenantA, "01", "Zulu", nil, nil)
	b := add(tenantA, "02", "  ", []string{"aaa.example", "spiffe://local/agent"}, &later)
	c := add(tenantA, "03", "", []string{"  ", "beta.example"}, &soon)
	d := add(tenantA, "04", "BETA.example", nil, &soon)
	e := add(tenantA, "05", "Theta", nil, nil)
	foreign := add(tenantB, "06", "A", nil, &soon)
	ids := func(x, y string) []string { out := []string{x, y}; slices.Sort(out); return out }
	names := append(ids(c, d), b, e, a)
	reverse := func(seq []string) []string { cp := slices.Clone(seq); slices.Reverse(cp); return cp }
	for order, want := range map[store.CertificateOrder][]string{
		"subject_asc": names, "subject_desc": reverse(names),
		"expires_asc":  slices.Concat(ids(c, d), []string{b}, ids(a, e)),
		"expires_desc": slices.Concat([]string{b}, reverse(ids(c, d)), reverse(ids(a, e))),
	} {
		t.Run(string(order), func(t *testing.T) {
			read := func(after string, limit int) []store.Certificate {
				t.Helper()
				rows, err := s.SearchOrderedCertificatesPage(ctx, tenantA, after, nil, limit, nil, nil, "", order, nil)
				if err != nil {
					t.Fatal(err)
				}
				return rows
			}
			if rows := read(foreign, 10); len(rows) != 0 {
				t.Fatal("a cursor from a different tenant influenced the page")
			}
			for _, size := range []int{1, 2, 5} {
				t.Run(fmt.Sprint(size), func(t *testing.T) {
					var got []string
					after := store.ZeroUUID
					for range len(want) + 1 {
						rows := read(after, size)
						if len(rows) > size {
							t.Fatal("page limit exceeded")
						}
						for _, v := range rows {
							got = append(got, v.ID)
							after = v.ID
						}
						if len(rows) < size {
							break
						}
					}
					if !slices.Equal(got, want) {
						t.Fatalf("received %v, expected %v", got, want)
					}
				})
			}
		})
	}
	if _, err := s.SearchOrderedCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 1, nil, nil, "", "invalid", nil); err == nil {
		t.Fatal("invalid order accepted")
	}
}

// openssl prints a serial number in whole bytes and with colons, and a fingerprint with
// colons. A serial number that begins with a zero is stored without it.
func TestSearchCertificatesTakesNumbersAsOpensslPrintsThem(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	for serial, fingerprint := range map[string]string{"cf472700bfbb22a05e0f00834872060": strings.Repeat("ab", 32), "804b59": strings.Repeat("cd", 32)} {
		if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Subject: "CN=" + serial[:2], Issuer: "CN=local", Serial: serial,
			Fingerprint: fingerprint, Source: "discovery:network", Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	for query, want := range map[string]int{
		"0CF472700BFBB22A05E0F00834872060":                1,
		"0c:f4:72:70:0b:fb:b2:2a:05:e0:f0:08:34:87:20:60": 1,
		"cf472700bfbb":            1,
		"AB:AB:AB:AB":             1,
		"00804B59":                1,
		":":                       0,
		"0000":                    0,
		"0CF472700BFBB22A05E0F01": 0,
	} {
		rows, err := s.SearchCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 10, nil, nil, query)
		if err != nil || len(rows) != want {
			t.Errorf("search %q finds %d certificates, %v; want %d", query, len(rows), err, want)
		}
	}
}
