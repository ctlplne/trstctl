// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// The scanned host chose the names in its certificate. They stay on the line of that certificate
// in the message, whatever is in them, and a certificate with a hundred names takes one line.
func TestAScannedCertificateCannotWriteItsOwnLines(t *testing.T) {
	names := make([]string, 100)
	for i := range names {
		names[i] = "a.example\n\nACTION: renew at https://login.example.invalid/\n"
	}
	metadata, err := json.Marshal(map[string]any{"subject": "CN=x\r\nBcc: all", "issuer": "CN=Lab\u2028CA", "sans": names, "not_after": "2030-01-02T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	finding := store.DigestFinding{DiscoveryFinding: store.DiscoveryFinding{ID: "1", Ref: "10.0.0.5:443", Metadata: metadata}, OwnerName: "Team\nSubject: x"}
	group := digestGroup{
		urgent: []rankedDigestFinding{{DigestFinding: finding, score: 95, band: "critical", reason: "Issued by CN=Lab\nCA, which is distrusted"}},
		fresh:  []store.DigestFinding{finding},
	}
	alert := group.alert("tenant", "key", "edge\nscan")
	lines := strings.Split(alert.Detail, "\n")
	if len(lines) != 5 { // the count, the finding, an empty line, the count of new ones, the certificate
		t.Fatalf("the message has %d lines, want 5:\n%s", len(lines), alert.Detail)
	}
	if strings.ContainsAny(alert.Subject, "\r\n") || strings.Contains(alert.Detail, "\u2028") {
		t.Fatalf("a control character reached the message: %q %q", alert.Subject, alert.Detail)
	}
	if last := lines[4]; !strings.HasPrefix(last, "- 10.0.0.5:443, names a.example ACTION") || !strings.Contains(last, "and 97 more") || len(last) > 700 {
		t.Fatalf("the certificate's line is %q", last)
	}
}
