// SPDX-License-Identifier: BUSL-1.1

package scep_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/scep"
)

// A challenge nobody issued comes from anyone, so it leaves one shared row with
// no device identity. A challenge that verified and was then reused or had
// expired names its transaction and device. Each refusal says which it was.
func TestSCEPChallengeRefusalRowsSayWhichChallengeWasRefused(t *testing.T) {
	cases := []struct {
		label       string
		err         error
		wantSummary string
		wantShared  bool
	}{
		{"unknown", errors.New("challenge signature rejected"), "not one this tenant issued", true},
		{"reused", &scep.ChallengeError{Kind: scep.ChallengeReused, Err: errors.New("replay")}, "already used", false},
		{"expired", &scep.ChallengeError{Kind: scep.ChallengeExpired, Err: errors.New("expired")}, "expired", false},
	}
	for _, c := range cases {
		ca := newRSACA(t)
		var got []enrollmentdiag.Diagnosis
		srv := scep.New(scep.Config{
			Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
			RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
			ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return c.err },
			FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) {
				got = append(got, diagnosis)
			},
		})
		clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "SERIAL-DIAGNOSTIC"})
		reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-diagnostic")
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://scep.example.test:9443/scep?operation=PKIOperation", bytes.NewReader(reqDER))
		req.Host = "scep.example.test:9443"
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: SCEP refusal status = %d, want 403", c.label, rec.Code)
		}
		if len(got) != 1 || got[0].Cause != enrollmentdiag.CauseChallengeRejected || !strings.Contains(got[0].Summary, c.wantSummary) {
			t.Fatalf("%s: diagnoses = %+v, want one challenge row saying %q", c.label, got, c.wantSummary)
		}
		shared := got[0].OperationRef == "scep:challenge" && got[0].IdentityRef == ""
		if shared != c.wantShared {
			t.Fatalf("%s: row evidence = %+v, shared row = %v, want %v", c.label, got[0], shared, c.wantShared)
		}
	}
}

// Unknown challenges leave a few records a minute, not one per request, however
// many addresses they come from.
func TestSCEPUnknownChallengesAreRecordedAtABoundedRate(t *testing.T) {
	ca := newRSACA(t)
	rows := 0
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return errors.New("unknown") },
		FailureDiagnosis:   func(context.Context, enrollmentdiag.Diagnosis) { rows++ },
	})
	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "SERIAL-FLOOD"})
	for i := 0; i < 30; i++ {
		reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, fmt.Sprintf("txn-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "https://scep.example.test/scep?operation=PKIOperation", bytes.NewReader(reqDER))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:4000", i+1)
		srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	if rows != 20 {
		t.Fatalf("30 unknown challenges from 30 addresses left %d rows, want 20", rows)
	}
}

// While the signer is away nothing is decided about an enrollment. The device used to be
// told that it was refused (403), and the audit log named a denial.
func TestSCEPTellsADeviceToRetryWhileTheSignerIsAway(t *testing.T) {
	ca := newRSACA(t)
	var got []enrollmentdiag.Diagnosis
	srv := scep.New(scep.Config{
		Enroller: enrollerFunc(func(context.Context, []byte, string, string, string) ([]byte, error) {
			return nil, fmt.Errorf("enroll: %w", crypto.ErrSignerUnavailable)
		}),
		CAChainDER: [][]byte{ca.certDER}, RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) { got = append(got, diagnosis) },
	})
	clientCert, clientKey, csrDER := newClient(t)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-signer-away")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://scep.example.test/scep?operation=PKIOperation", bytes.NewReader(reqDER)))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("status=%d retry-after=%q body=%s, want 503 and 5", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	if len(got) != 1 || got[0].Cause != enrollmentdiag.CauseSignerUnavailable || !got[0].Actionable() {
		t.Fatalf("diagnoses = %+v, want one that names the signer", got)
	}
}

// A name the profile does not allow is placed at its cause, not left as an
// unplaced failure while the audit log holds the exact reason.
func TestSCEPNameOutsideTheProfileIsPlacedAtItsCause(t *testing.T) {
	ca := newRSACA(t)
	var got []enrollmentdiag.Diagnosis
	srv := scep.New(scep.Config{
		Enroller: enrollerFunc(func(context.Context, []byte, string, string, string) ([]byte, error) {
			return nil, profile.RefusedNames(errors.New("name is outside the allowed suffixes"))
		}),
		CAChainDER: [][]byte{ca.certDER}, RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		RefusalCause:     func(err error) enrollmentdiag.Cause { return enrollmentdiag.CauseNameNotPermitted },
		FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) { got = append(got, diagnosis) },
	})
	clientCert, clientKey, csrDER := newClient(t)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-name")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://scep.example.test/scep?operation=PKIOperation", bytes.NewReader(reqDER)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if len(got) != 1 || got[0].Cause != enrollmentdiag.CauseNameNotPermitted || !got[0].Actionable() {
		t.Fatalf("diagnoses = %+v, want one name_not_permitted row", got)
	}
}

// A message that cannot be read leaves nothing, so nobody can fill the history without being known.
func TestSCEPUnreadableMessageLeavesNoFailureRow(t *testing.T) {
	ca := newRSACA(t)
	var got []enrollmentdiag.Diagnosis
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) { got = append(got, diagnosis) },
	})
	garbage := httptest.NewRequest(http.MethodPost, "https://scep.example.test/scep?operation=PKIOperation", strings.NewReader("not a pkiMessage"))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, garbage)
	if rec.Code != http.StatusBadRequest || len(got) != 0 {
		t.Fatalf("unreadable message: status %d, rows %+v; want 400 and no row", rec.Code, got)
	}
}
