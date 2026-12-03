// SPDX-License-Identifier: BUSL-1.1

package evaluate

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// TestN0128OCSPAnswerMustBeAboutTheQueriedSerialAndCurrent: a signed answer about
// another serial, a stale answer, or a future-dated answer is rejected.
func TestN0128OCSPAnswerMustBeAboutTheQueriedSerialAndCurrent(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	good := crypto.OCSPStatusInfo{Status: "revoked", Serial: "abc123", ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
	if err := checkOCSPAnswerAbout(good, "ABC123", now); err != nil {
		t.Fatalf("matching answer rejected: %v", err)
	}
	for name, mutate := range map[string]func(*crypto.OCSPStatusInfo){
		"other serial":  func(s *crypto.OCSPStatusInfo) { s.Serial = "def456" },
		"no thisUpdate": func(s *crypto.OCSPStatusInfo) { s.ThisUpdate = time.Time{} },
		"future":        func(s *crypto.OCSPStatusInfo) { s.ThisUpdate = now.Add(time.Hour) },
		"stale":         func(s *crypto.OCSPStatusInfo) { s.NextUpdate = now.Add(-time.Hour) },
	} {
		bad := good
		mutate(&bad)
		if err := checkOCSPAnswerAbout(bad, "abc123", now); err == nil {
			t.Errorf("%s: answer accepted", name)
		}
	}
}
