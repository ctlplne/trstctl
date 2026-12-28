// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/crypto"
)

// A common name can be read as a host name, so a star there needs the same
// permission as one in an alternative name.
func TestAWildcardInTheCommonNameAloneNeedsPermission(t *testing.T) {
	f := newFixture(t)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "*.apps.example.test"}, newLocked(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = crypto.SignLeafFromCSR(f.caDER, f.ca, csr, time.Hour)
	refused(t, err, "wildcard_certificates")
	now := time.Now()
	rules := strings.Replace(testRules, "%UNTIL%", now.Add(time.Hour).UTC().Format(time.RFC3339), 1)
	writeRules(t, f.dir, strings.Replace(rules, "usages: [server, client],", "usages: [server, client], wildcard_certificates: true,", 1))
	if _, err := crypto.SignLeafFromCSR(f.caDER, f.ca, csr, time.Hour); err != nil {
		t.Fatalf("with wildcard_certificates: %v", err)
	}
}

func (f *fixture) askDestroy(t *testing.T, tenant, subject string) Answer {
	t.Helper()
	message, err := json.Marshal(map[string]any{"tenant_id": tenant, "handle": "issuing-ca", "subject_ref": subject})
	if err != nil {
		t.Fatal(err)
	}
	digest := crypto.SHA256Sum(message)
	answer, err := f.authority.Decide(NewRequest(crypto.SignIntent{KeyHandle: "issuing-ca", Purpose: -12, Hash: crypto.SHA256, Digest: digest}.WithMessage(message)))
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

// The control plane writes parts of what a person reads before they approve.
// None of it may move the cursor, erase a line or reorder what is on the screen,
// and the key that ends is the last line before the question.
func TestWhatAPersonReadsCannotRewriteItself(t *testing.T) {
	f := newFixture(t)
	f.askDestroy(t, "t1\x1b[2K", "old lab certificate\x1b[1A\r\x1b[2K    key lab-ca-2024\u202e\u009b2K\nkey lab")
	held, err := ListHeld(f.dir)
	if err != nil || len(held) != 1 {
		t.Fatalf("held %v %v", held, err)
	}
	for _, fact := range held[0].Facts {
		if strings.ContainsFunc(fact, func(r rune) bool { return !unicode.IsPrint(r) }) {
			t.Errorf("a fact holds characters that act on a terminal: %q", fact)
		}
	}
	if last := held[0].Facts[len(held[0].Facts)-1]; last != "key issuing-ca" {
		t.Errorf("the last fact is %q, not the key", last)
	}
}

// The control plane states the tenant, the person and the operation, and names
// keys and subjects. None of that may make a line that the log's reader refuses.
func TestALongRequestDoesNotEndTheLog(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("\x01x", 3<<19)
	now := time.Now().Unix()
	content := token(`{"sub":"spiffe://example.test/a","iat":` + strconv.FormatInt(now, 10) + `,"exp":` + strconv.FormatInt(now+600, 10) + `}`)
	digest := crypto.SHA256Sum(content)
	request := NewRequest(crypto.SignIntent{KeyHandle: "spiffe-jwt-ca", Purpose: 1, Hash: crypto.SHA256, Digest: digest}.WithMessage(content))
	request.Principal = long
	if answer, err := f.authority.Decide(request); err != nil || !answer.Approved {
		t.Fatalf("a long principal: %+v %v", answer, err)
	}
	request.Principal, request.TenantID, request.OperationID, request.KeyHandle = "", long, long, long
	if _, err := f.authority.Decide(request); err != nil {
		t.Fatalf("long names: %v", err)
	}
	f.askDestroy(t, "t1", long)
	subjects := token(`{"sub":"spiffe://example.test/` + strings.Repeat("a", 3<<20) + `","iat":` + strconv.FormatInt(now, 10) + `,"exp":` + strconv.FormatInt(now+600, 10) + `}`)
	digest = crypto.SHA256Sum(subjects)
	if _, err := f.authority.Decide(NewRequest(crypto.SignIntent{KeyHandle: "spiffe-jwt-ca", Purpose: 1, Hash: crypto.SHA256, Digest: digest}.WithMessage(subjects))); err != nil {
		t.Fatalf("a long subject: %v", err)
	}
	if _, err := VerifyLog(f.dir+"/state", ""); err != nil {
		t.Fatalf("verify-log cannot read the log any more: %v", err)
	}
	if err := f.authority.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(t)
}

// The authority remembers what it approved for a day, not for ever.
func TestApprovedSignaturesAreForgottenAfterADay(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.authority.now = func() time.Time { return now }
	old := Entry{Decision: DecisionApproved, Digest: "old", Time: now}
	f.authority.mu.Lock()
	defer f.authority.mu.Unlock()
	f.authority.remember(old)
	if !f.authority.alreadyApproved("old") {
		t.Fatal("a signature approved now is not known")
	}
	now = now.Add(25 * time.Hour)
	if f.authority.alreadyApproved("old") {
		t.Fatal("a signature approved a day ago still passes without a rule or a person")
	}
	f.authority.remember(Entry{Decision: DecisionApproved, Digest: "new", Time: now})
	if len(f.authority.approved) != 1 {
		t.Fatalf("%d signatures kept, want 1", len(f.authority.approved))
	}
}
