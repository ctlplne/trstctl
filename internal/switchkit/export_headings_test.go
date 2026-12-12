// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

func TestCertificateReportHeadings(t *testing.T) {
	fp := fingerprintOf(1)
	for _, tc := range []struct {
		name, header, record, outcome, issuer, serial, unmapped string
	}{
		{"DigiCert required columns", "Common name,Serial number,Seat ID,Thumbprint (SHA256)", "api.example.test,12:34,source-seat," + fp, OutcomeMappedWithGaps, "", "1234", "Seat ID"},
		{"SCM issued", "Common Name,SHA256 Hash,Serial Number,Issuer,Status,Requester", "api.example.test," + fp + ",12:34,Test CA,Issued,submitter@example.test", OutcomeMappedWithGaps, "Test CA", "1234", "Requester"},
		{"Venafi revoked", "Fingerprint,Revocation Status,Issuing CA", fp + ",Revoked,Test CA", OutcomeWithheld, "Test CA", "", ""},
		{"Venafi SHA1", "Fingerprint,Issuing CA", strings.Repeat("a", 40) + ",Test CA", OutcomeUnparseable, "", "", ""},
		{"legacy SHA1", "SHA1 Hash,Subject Alt Name", strings.Repeat("a", 40) + ",api.example.test", OutcomeUnparseable, "", "", "SHA1 Hash"},
		{"AppViewX with public digest", "SHA256 Thumbprint,Issuer Common Name,Valid To (GMT),Serial Number", fp + ",Test CA,2099-01-01 00:00:00,12:34", OutcomeMappedWithGaps, "Test CA", "1234", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := Parse([]byte("\uFEFF"+tc.header+"\n"+tc.record+"\n"), nil)
			if err != nil {
				t.Fatal(err)
			}
			rep := Map(rows, nil, now)
			row := rep.Items[0]
			if row.Outcome != tc.outcome || row.Serial != tc.serial || row.Issuer != tc.issuer || strings.Join(row.UnmappedColumns, ",") != tc.unmapped {
				t.Fatalf("outcome=%q issuer=%q serial=%q unmapped=%v", row.Outcome, row.Issuer, row.Serial, row.UnmappedColumns)
			}
			if row.Outcome != OutcomeUnparseable && row.Fingerprint != fp {
				t.Fatalf("fingerprint=%q", row.Fingerprint)
			}
			if len(rep.Owners) != 0 || row.SourceRoute != nil {
				t.Fatal("a report column supplied management authority")
			}
		})
	}
}

func TestPublicCertificateMustMatchReportFingerprint(t *testing.T) {
	srv, err := tlsprobe.NewServingTestServer("existing.example.test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	info, err := certinfo.Inspect(srv.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{fingerprintOf(3), "invalid", ":"} {
		data, err := json.Marshal([]map[string]string{{"certificate_pem": string(srv.LeafPEM), "fingerprint_sha256": fp, "owner_email": "ops@example.test"}})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := Parse(data, nil)
		if err != nil {
			t.Fatal(err)
		}
		report := Map(rows, nil, info.NotBefore.Add(time.Minute))
		if report.Items[0].Outcome != OutcomeUnparseable || !strings.Contains(report.Items[0].Reason, "fingerprint") || len(report.Owners) != 0 {
			t.Fatalf("two certificate identities produced outcome %q and %d proposed owners", report.Items[0].Outcome, len(report.Owners))
		}
	}
}
