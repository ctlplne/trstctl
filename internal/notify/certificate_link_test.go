// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"testing"
	"time"
)

// The chat message about an ending certificate names it, says where it is, when it ends and
// its serial number, and ends with the link of the mail, or with words where the installation
// does not know its public address.
func TestExpiryMessageNamesTheCertificateAndLinksToIt(t *testing.T) {
	alert := Alert{
		Kind: KindCertificateExpiry, Subject: "CN=pay.example.test", Place: "10.0.0.5:443", Serial: "0A1B",
		CertificateID: "5545c3db-5244-4de3-ad1a-a64cef82dc5e", NotAfter: time.Date(2027, 1, 20, 1, 6, 6, 0, time.UTC),
	}
	words := FormatMessage(alert)
	for _, want := range []string{"CN=pay.example.test", "at 10.0.0.5:443", "[serial 0A1B]", "2027-01-20 01:06:06 UTC",
		"open Certificates and search for serial number 0A1B"} {
		if !strings.Contains(words, want) {
			t.Errorf("message lacks %q: %s", want, words)
		}
	}
	if strings.Contains(words, "http") {
		t.Errorf("a link without a known address: %s", words)
	}
	alert.LinkBase = "https://trstctl.example.test"
	if linked := FormatMessage(alert); !strings.HasSuffix(linked, "open https://trstctl.example.test/certificates/5545c3db-5244-4de3-ad1a-a64cef82dc5e") {
		t.Errorf("message does not end with the link: %s", linked)
	}
}
