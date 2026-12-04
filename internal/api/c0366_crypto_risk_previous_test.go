// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/cryptorisk"
)

// TestC0366PreviousReportDropsCertificatesForCallerWithoutCertsRead proves a
// caller who cannot read certificates is not shown certificate keys as resolved.
func TestC0366PreviousReportDropsCertificatesForCallerWithoutCertsRead(t *testing.T) {
	previous := &cryptorisk.Report{Items: []cryptorisk.Item{
		{Key: "certificate:11111111-1111-4111-8111-111111111111", Kind: "certificate"},
		{Key: "asset:a", Kind: "tls-endpoint"},
	}}
	got := withoutCertificateItems(previous)
	if len(got.Items) != 1 || got.Items[0].Key != "asset:a" {
		t.Fatalf("items = %+v", got.Items)
	}
	if len(previous.Items) != 2 {
		t.Fatal("the stored previous report was modified")
	}
	if withoutCertificateItems(nil) != nil {
		t.Fatal("nil previous must stay nil")
	}
	// The comparison no longer lists the certificate as resolved.
	report := cryptorisk.Build(cryptorisk.Inputs{TenantID: "t", Previous: got})
	for _, k := range report.Changes.Resolved {
		if k == previous.Items[0].Key {
			t.Fatalf("certificate key listed as resolved: %v", report.Changes.Resolved)
		}
	}
}
