// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/enrollmentdiag"
)

type caaAnswer struct {
	records []CAARecord
	err     error
}

func (a caaAnswer) LookupCAA(context.Context, string) ([]CAARecord, error) { return a.records, a.err }

// A refusal by the CAA records is RFC 8555's "caa"; records that could not be
// read are not.
func TestCAARefusalIsTheCAAError(t *testing.T) {
	refusal := CAAChecker{IssuerDomain: "trstctl.example", Resolver: caaAnswer{records: []CAARecord{{Tag: "issue", Value: "other.example"}}}}.
		Check(context.Background(), "shop.example", false)
	unread := CAAChecker{IssuerDomain: "trstctl.example", Resolver: caaAnswer{err: errors.New("SERVFAIL")}}.
		Check(context.Background(), "shop.example", false)
	if !errors.Is(refusal, ErrCAAForbids) || errors.Is(unread, ErrCAAForbids) {
		t.Fatalf("refusal = %v, unread = %v", refusal, unread)
	}
	for _, c := range []struct {
		err  error
		want string
	}{{refusal, "urn:ietf:params:acme:error:caa"}, {unread, "urn:ietf:params:acme:error:unauthorized"}} {
		w := httptest.NewRecorder()
		(&Server{}).writeValidationRefusal(w, httptest.NewRequest(http.MethodPost, "/acme/chall/1", nil), c.err)
		if !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("problem = %s, want %s", w.Body.String(), c.want)
		}
	}
}

// A record the client publishes is named as the client's, with the alias
// target of a delegated name.
func TestDiagnosisSaysWhoseRecordIsMissing(t *testing.T) {
	failure := &enrollmentdiag.ClientRecordFailure{Record: "_acme-challenge.deleg.example", Target: "deleg.val.example", Err: errors.New("no TXT")}
	d := enrollmentdiag.ClassifyACME(enrollmentdiag.StepValidation, "dns", failure)
	text := d.Summary + " " + d.Remediation
	for _, want := range []string{"client", "_acme-challenge.deleg.example", "deleg.val.example", "trstctl did not"} {
		if !strings.Contains(text, want) {
			t.Fatalf("diagnosis %q does not say %q", text, want)
		}
	}
	if strings.Contains(text, "this system published") {
		t.Fatalf("diagnosis claims publication: %q", text)
	}
}
