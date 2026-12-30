// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// certutilForestStandIn is a POSIX stand-in for certutil.exe that applies the
// request id and disposition restrictions of a forest read to a CA database
// written as CSV.
func certutilForestStandIn(t *testing.T, database string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the certutil stand-in is a POSIX shell script")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "db.csv")
	if err := os.WriteFile(data, []byte(database), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "certutil")
	body := `#!/bin/sh
restrict= out=
while [ $# -gt 0 ]; do
  case "$1" in -restrict) restrict=$2; shift;; -out) out=$2; shift;; esac
  shift
done
exec awk -F'","' -v restrict="$restrict" -v out="$out" '
NR==1 { print (out=="RequestID" ? "\"Issued Request ID\"" : $0); next }
{ id=$1; sub(/^"/,"",id); id+=0; keep=1
  n=split(restrict, part, ",")
  for (i=1;i<=n;i++) {
    if (part[i] ~ /^RequestID>[0-9]+$/) { v=part[i]; sub(/.*>/,"",v); if (!(id>v+0)) keep=0 }
    if (part[i] ~ /^RequestID<=[0-9]+$/) { v=part[i]; sub(/.*=/,"",v); if (!(id<=v+0)) keep=0 }
    if (part[i] == "Disposition=20" && $2 !~ /^20/) keep=0
  }
  if (keep) print (out=="RequestID" ? "\"" id "\"" : $0) }' '` + data + `'
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { // #nosec G306 -- a test-owned executable stand-in (CWE-276).
		t.Fatal(err)
	}
	return script
}

const forestHeader = `"Issued Request ID","Request Disposition","Serial Number","Certificate Expiration Date","Issued Common Name","Certificate Template","Requester Name"`

func forestRead(t *testing.T, intent relay.ADCSForestReadIntent) relay.ADCSForestReport {
	t.Helper()
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	ch := &fakeChannel{jobs: []relay.Job{{JobID: 41, Kind: relay.KindADCSForestRead, Attempt: 1, Payload: payload}}}
	if _, err := relay.RunOnce(t.Context(), ch, nil, 1, 60); err != nil {
		t.Fatal(err)
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports = %+v", ch.reports)
	}
	var report relay.ADCSForestReport
	if err := json.Unmarshal([]byte(ch.reports[0].detail), &report); err != nil {
		t.Fatal(err)
	}
	if err := relay.ValidateADCSForestReport(intent, report); err != nil {
		t.Fatal(err)
	}
	return report
}

// A forest is read in pages of unexpired issued certificates, across its
// authorities; revoked, expired and pending rows are left at the CA.
func TestForestReadPagesEveryIssuedCertificate(t *testing.T) {
	rows := []string{forestHeader}
	for i := 1; i <= relay.ADCSForestPageRows+5; i++ {
		rows = append(rows, fmt.Sprintf(`"%d","20 -- Issued","00 6a %02x %02x","10/1/2099 9:00 AM","h%d.a.example","WebServer","CORP\svc-web"`, i, i/256, i%256, i))
	}
	last := relay.ADCSForestPageRows + 5
	rows = append(rows,
		fmt.Sprintf(`"%d","21 -- Revoked","6b01","10/1/2099 9:00 AM","gone.a.example","WebServer","CORP\svc-web"`, last+1),
		fmt.Sprintf(`"%d","20 -- Issued","6b02","10/1/2001 9:00 AM","old.a.example","WebServer","CORP\svc-web"`, last+2),
		fmt.Sprintf(`"%d","9 -- Pending","EMPTY","EMPTY","EMPTY","WebServer","CORP\alice"`, last+3))
	useCertutil(t, certutilForestStandIn(t, strings.Join(rows, "\n")+"\n"))
	intent := relay.ADCSForestReadIntent{ReadID: "read-1", ForestID: "forest-1", SourceID: "source-1", RequiredAgentID: "agent-1",
		CAConfigs: []string{`ca.a.example\Issuing One`, `ca.a.example\Issuing Two`}, Page: 1}
	var seen []relay.ADCSForestCertificate
	pages := 0
	for {
		report := forestRead(t, intent)
		if report.Error != "" {
			t.Fatal(report.Error)
		}
		seen = append(seen, report.Certificates...)
		pages++
		if report.Done {
			break
		}
		intent.Page, intent.CAIndex, intent.AfterRequestID = intent.Page+1, report.CAIndex, report.AfterID
		if pages > 10 {
			t.Fatal("the read does not end")
		}
	}
	// Both authorities are served by the one stand-in database.
	if pages != 4 || len(seen) != 2*last {
		t.Fatalf("pages = %d, certificates = %d", pages, len(seen))
	}
	first := seen[0]
	if first.Serial != "6a0001" || first.Requester != `CORP\svc-web` || first.Template != "WebServer" || first.CommonName != "h1.a.example" {
		t.Fatalf("first = %+v", first)
	}
}

// A CA that certutil cannot read, or a machine without certutil, is reported in
// words and carries no certificate, so it never reads as an empty forest.
func TestForestReadReportsAnUnreachableCA(t *testing.T) {
	useCertutil(t, filepath.Join(t.TempDir(), "missing"))
	intent := relay.ADCSForestReadIntent{ReadID: "read-1", ForestID: "forest-1", SourceID: "source-1", RequiredAgentID: "agent-1",
		CAConfigs: []string{`ca.a.example\Issuing One`}}
	if report := forestRead(t, intent); report.Done || !strings.Contains(report.Error, "could not read") {
		t.Fatalf("report = %+v", report)
	}
	useCertutil(t, "")
	if report := forestRead(t, intent); !strings.Contains(report.Error, "domain-joined Windows relay") {
		t.Fatalf("report = %+v", report)
	}
}

// The first read enumerates issued IDs. The second must account for every
// one, including expired certificates that we omit from the live inventory.
func TestForestPageRejectsInconsistentRequestSets(t *testing.T) {
	const header = `"Issued Request ID"` + "\n"
	const two = "\"2\"\n"
	const both = two + "\"3\"\n"
	row := func(id int, serial string) string {
		return fmt.Sprintf(`"%d","20 -- Issued","%s","10/1/2099 9:00 AM","test.example","WebServer","CORP\svc"`, id, serial) + "\n"
	}
	for _, tc := range []struct {
		name, ids, rows string
		valid           bool
	}{
		{"reordered", both, row(3, "03") + row(2, "02"), true},
		{"unreadable", two + "\"EMPTY\"\n", row(2, "02"), false},
		{"before cursor", "\"1\"\n" + two, row(2, "02"), false},
		{"repeated ID", two + two, row(2, "02"), false},
		{"missing detail", both, row(2, "02"), false},
		{"duplicated detail", both, row(3, "03") + row(3, "03"), false},
		{"wrong ID", both, row(2, "02") + row(4, "04"), false},
		{"invalid serial", two, row(2, "xyz"), false},
		{"changed disposition", two, strings.Replace(row(2, "02"), "20 -- Issued", "21 -- Revoked", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := certutilForestStandIn(t, forestHeader+"\n"+tc.rows)
			// Serve divergent snapshots and deliberately ignore the requested bounds.
			// This is a fault injection, separate from the filtering stand-in above.
			ids := filepath.Join(filepath.Dir(script), "ids.csv")
			if err := os.WriteFile(ids, []byte(header+tc.ids), 0o600); err != nil {
				t.Fatal(err)
			}
			body := `#!/bin/sh
case " $* " in
  *" -out RequestID "*) cat "$(dirname "$0")/ids.csv" ;;
  *) cat "$(dirname "$0")/db.csv" ;;
esac
`
			if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			useCertutil(t, script)
			report := forestRead(t, relay.ADCSForestReadIntent{ReadID: "read-1", ForestID: "forest-1", SourceID: "source-1", RequiredAgentID: "agent-1",
				CAConfigs: []string{`ca.a.example\Issuing One`}, Page: 1, AfterRequestID: 1})
			if tc.valid {
				if report.Error != "" || report.Rejected != 0 || len(report.Certificates) != 2 || !report.Done {
					t.Fatalf("complete page refused: %+v", report)
				}
			} else if report.Error == "" && report.Rejected == 0 {
				t.Fatalf("accepted an incomplete or inconsistent page, got %d certificates", len(report.Certificates))
			}
		})
	}
}
