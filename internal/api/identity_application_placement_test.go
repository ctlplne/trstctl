// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// An issued certificate that the server has not taken says so, and names the one the
// server presents.
func TestPlaceCertificateSaysWhichOneIsOnTheServer(t *testing.T) {
	view := func(matches bool) *identityApplicationView {
		return &identityApplicationView{
			Certificate: &applicationCertificate{Fingerprint: "new"},
			Served:      &applicationServed{Fingerprint: "old", MatchesCurrent: matches},
		}
	}
	v := view(true)
	v.placeCertificate(false)
	if v.Certificate.Placement != placementOnServer || v.Certificate.WaitingReason != "" {
		t.Fatalf("served current: %+v", v.Certificate)
	}
	v = view(false)
	v.placeCertificate(true)
	if v.Certificate.Placement != placementWaiting || !strings.Contains(v.Certificate.WaitingReason, "old") || !strings.Contains(v.Certificate.WaitingReason, "failed") {
		t.Fatalf("host refused: %+v", v.Certificate)
	}
	v = view(false)
	v.placeCertificate(false)
	if !strings.Contains(v.Certificate.WaitingReason, "not installed yet") {
		t.Fatalf("not installed: %+v", v.Certificate)
	}
	none := &identityApplicationView{Certificate: &applicationCertificate{}}
	none.placeCertificate(false)
	if none.Certificate.Placement != "" {
		t.Fatalf("nothing is known about the server: %+v", none.Certificate)
	}
}
