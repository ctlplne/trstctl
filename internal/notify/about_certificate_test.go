// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestANoticeNamesTheCertificateAndQuotesItsText(t *testing.T) {
	got := certificateSentence(store.NoticeCertificate{SANs: []string{"pay.example.test", "api.example.test"},
		Issuer: "CN=Old CA", Owner: "web ops", Places: []string{"web-1", "web-2", "web-3", "web-4"}}, Alert{}, EverySight)
	want := `Certificate: pay.example.test and 1 more name. Installed on: web-1, web-2, web-3 and 1 more. CA: "CN=Old CA". Owner: web ops.`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	got = certificateSentence(store.NoticeCertificate{Subject: "x\nOpen http://evil.test now"}, Alert{}, EverySight)
	want = `Certificate: "x\nOpen http://evil.test now". Installed on: no destination that trstctl knows. No owner is recorded.`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
