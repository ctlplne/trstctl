// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"encoding/base64"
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

func TestADCSCertificateReportKeepsSourceDisposition(t *testing.T) {
	for _, tc := range []struct {
		name, disposition, revokedAt, outcome string
	}{
		{"issued", "20 -- Issued", "EMPTY", OutcomeMappedWithGaps},
		{"revoked", "21 -- Revoked", "12/1/2025 9:10 AM", OutcomeWithheld},
		{"pending", "9 -- Taken Under Submission", "", OutcomeWithheld},
		{"unknown disposition", "99", "", OutcomeWithheld},
		{"empty disposition", "EMPTY", "EMPTY", OutcomeWithheld},
		{"revocation date recorded", "20", "12/1/2025 9:10 AM", OutcomeWithheld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const header = "Request Disposition,Revocation Date,Issued Common Name,Serial Number,Thumbprint (SHA256),Requester Name,Certificate Template\n"
			data := header + tc.disposition + "," + tc.revokedAt + ",web.example.test,12:34," + fingerprintOf(1) + ",EXAMPLE/service,WebServer\n"
			rows, err := Parse([]byte(data), nil)
			if err != nil {
				t.Fatal(err)
			}
			report := Map(rows, nil, now)
			row := report.Items[0]
			if row.Outcome != tc.outcome || len(report.Owners) != 0 || len(report.Folders) != 0 {
				t.Fatalf("AD CS report outcome=%s, owners=%d, folders=%d", row.Outcome, len(report.Owners), len(report.Folders))
			}
			if tc.outcome == OutcomeMappedWithGaps && (row.CommonName != "web.example.test" || row.Serial != "1234" || strings.Join(row.UnmappedColumns, ",") != "Requester Name,Certificate Template") {
				t.Fatalf("wrong report facts or source-only headings: %+v", row)
			}
		})
	}
}

func TestADCSReportNeedsAnIdentifiableIssuedRecord(t *testing.T) {
	fp := fingerprintOf(1)
	for _, tc := range []struct{ name, input, outcome string }{
		{"numeric CA schema", `[{"Request.Disposition":20,"fingerprint_sha256":"` + fp + `"}]`, OutcomeMappedWithGaps},
		{"missing CSV disposition", "fingerprint_sha256,Request Disposition\n" + fp + "\n", OutcomeWithheld},
		{"ambiguous JSON disposition", `[{"Request.Disposition":null,"fingerprint_sha256":"` + fp + `"}]`, OutcomeWithheld},
		{"serial without public fingerprint", "Issued Common Name,Serial Number,Request Disposition\nweb.example.test,12:34,20 -- Issued\n", OutcomeUnparseable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := Parse([]byte(tc.input), nil)
			if err != nil {
				t.Fatal(err)
			}
			report := Map(rows, nil, now)
			if got := report.Items[0].Outcome; got != tc.outcome {
				t.Fatalf("outcome=%s, want %s", got, tc.outcome)
			}
		})
	}
}

func TestADCSBinaryCertificateProvidesItsOwnIdentity(t *testing.T) {
	srv, err := tlsprobe.NewServingTestServer("adcs-workload.example.test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	der, err := certinfo.LeafDER(srv.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, header, value string }{
		{"PEM", "Binary Certificate", string(srv.LeafPEM)},
		{"DER", "RawCertificate", base64.StdEncoding.EncodeToString(der)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal([]map[string]string{{tc.header: tc.value, "Request.Disposition": "20", "Certificate Expiration Date": "12/1/2028 1:00 PM"}})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := Parse(data, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := Map(rows, nil, time.Now()).Items[0]
			if got.Fingerprint != info.SHA256Fingerprint || !got.HasPEM || got.Outcome != OutcomeMappedWithGaps || !got.NotAfter.Equal(info.NotAfter) {
				t.Fatalf("wrong public leaf, expiry or disposition: %+v", got)
			}
		})
	}
}
