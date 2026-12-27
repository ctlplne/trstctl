// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// One message for an act says how many certificates it took back; the message about a CA
// says to replace what it issued and to take its anchor off the hosts.
func TestCompromiseTeamNoticeTextForManyCertificatesAndForACA(t *testing.T) {
	at := time.Date(2026, 12, 20, 0, 7, 0, 0, time.UTC)
	many := compromiseTeamNotice("tenant", "key", store.CompromiseAct{Reason: "keyCompromise", At: at, Certificates: 6, Example: "api.example.test"})
	if many.Subject != "6 certificates" || !strings.Contains(many.Detail, "6 certificates, among them api.example.test, were revoked") ||
		!strings.Contains(many.Detail, "/certificates?status=revoked") {
		t.Fatalf("grouped notice: %+v", many)
	}
	authority := compromiseTeamNotice("tenant", "key", store.CompromiseAct{Reason: "ca_compromise", At: at, Example: "Issuing CA 1", AuthorityID: "ca-1"})
	if authority.Subject != "Issuing CA 1" || !strings.Contains(authority.Detail, "The CA Issuing CA 1 was revoked") ||
		!strings.Contains(authority.Detail, "graph trust-stores ca-1") || !strings.Contains(authority.Detail, "Replace every certificate it issued") {
		t.Fatalf("CA notice: %+v", authority)
	}
}
