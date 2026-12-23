// SPDX-License-Identifier: BUSL-1.1

package est_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/protocols/est"
)

// HTTP/2 supplies its own body object even for an empty POST. Check the
// actual transport so the console's connection probe stays out of device
// failure counts without hiding an unauthenticated enrollment request.
func TestESTHTTP2ChallengeDistinguishesEmptyProbeFromEnrollment(t *testing.T) {
	const challenge = `Bearer realm="est", scope="certs:issue"`
	for _, tc := range []struct {
		name         string
		body         io.Reader
		wantFailures int
	}{
		{"empty probe", nil, 0},
		{"known length", strings.NewReader("unauthenticated request"), 1},
		{"streamed request", io.NopCloser(strings.NewReader("unauthenticated request")), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var failures atomic.Int32
			handler := est.New(est.Config{
				Auth: aud72ChallengeAuthenticator{result: est.AuthenticationResult{
					StatusCode: http.StatusUnauthorized, Challenge: challenge, DenialCause: enrollmentdiag.CauseESTKeyRequired,
				}},
				FailureDiagnosis: func(context.Context, enrollmentdiag.Diagnosis) { failures.Add(1) },
			})
			server := httptest.NewUnstartedServer(handler)
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			response, err := server.Client().Post(server.URL+"/.well-known/est/simpleenroll", "application/pkcs10", tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if response.ProtoMajor != 2 || response.StatusCode != http.StatusUnauthorized || response.Header.Get("WWW-Authenticate") != challenge {
				t.Fatalf("expected an HTTP/2 Bearer challenge, got %s %s with %q", response.Proto, response.Status, response.Header.Get("WWW-Authenticate"))
			}
			if got := int(failures.Load()); got != tc.wantFailures {
				t.Fatalf("recorded %d device failures, want %d", got, tc.wantFailures)
			}
		})
	}
}

type refusingEnroller struct{}

func (refusingEnroller) Enroll(context.Context, []byte, string, string, string) ([]byte, error) {
	return nil, errors.New("request was denied by the certificate template ACL")
}

// AUD-49: a production refusal is useful only when the stored diagnosis names
// the exact operation, requested identity, and endpoint an operator must fix.
// A package-level classifier test cannot prove that the live refusal boundary
// supplies those facts, so drive the actual EST handler.
func TestESTRefusalEmitsTypedDiagnosticWithExactEvidence(t *testing.T) {
	csr := deviceCSR(t)
	var got []enrollmentdiag.Diagnosis
	srv := est.New(est.Config{
		Enroller: refusingEnroller{}, Auth: allowAuth{}, ProfileName: "iot",
		FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) {
			got = append(got, diagnosis)
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://est.example.test:8443/.well-known/est/simpleenroll", b64Body(csr))
	req.Host = "est.example.test:8443"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("EST refusal status = %d, want 403", rec.Code)
	}
	if len(got) != 1 {
		t.Fatalf("EST refusal emitted %d diagnostics, want 1", len(got))
	}
	diagnosis := got[0]
	digest := crypto.SHA256Hex(csr)
	if diagnosis.Protocol != enrollmentdiag.ProtocolEST || diagnosis.Cause != enrollmentdiag.CauseTemplateACLDenied {
		t.Fatalf("diagnosis = %+v, want typed EST template refusal", diagnosis)
	}
	if diagnosis.OperationRef != "est-enroll:"+digest || diagnosis.IdentityRef != "dns:device-1.iot.test" {
		t.Fatalf("operation/identity refs = %q/%q, want exact idempotent request refs",
			diagnosis.OperationRef, diagnosis.IdentityRef)
	}
	if diagnosis.EndpointRef != "est.example.test:8443" || diagnosis.VerificationAddress != "" ||
		diagnosis.VerificationServerName != "" || diagnosis.VerificationKind != "" {
		t.Fatalf("endpoint evidence = %+v, want exact refused EST endpoint without a guessed deployment target", diagnosis)
	}
}

type timedOutEnroller struct{}

func (timedOutEnroller) Enroll(context.Context, []byte, string, string, string) ([]byte, error) {
	return nil, context.DeadlineExceeded
}

// An enrollment that ran out of time is not a refusal: the client must be told
// to retry (503), not that the enrollment was refused (403), and the failure
// must not be classed as a denial.
func TestESTDeadlineIsRetryableNotRefused(t *testing.T) {
	csr := deviceCSR(t)
	srv := est.New(est.Config{Enroller: timedOutEnroller{}, Auth: allowAuth{}, ProfileName: "iot"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://est.example.test/.well-known/est/simpleenroll", b64Body(csr))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("deadline status=%d retry-after=%q, want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
}

type signerlessEnroller struct{}

func (signerlessEnroller) Enroll(context.Context, []byte, string, string, string) ([]byte, error) {
	return nil, fmt.Errorf("enroll: %w", crypto.ErrSignerUnavailable)
}

// While the signer is away nothing is decided about an enrollment. The device used to be
// told that it was refused (403), and the audit log named a denial.
func TestESTTellsADeviceToRetryWhileTheSignerIsAway(t *testing.T) {
	var got []enrollmentdiag.Diagnosis
	srv := est.New(est.Config{Enroller: signerlessEnroller{}, Auth: allowAuth{}, ProfileName: "iot",
		FailureDiagnosis: func(_ context.Context, diagnosis enrollmentdiag.Diagnosis) { got = append(got, diagnosis) }})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://est.example.test/.well-known/est/simpleenroll", b64Body(deviceCSR(t))))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("status=%d retry-after=%q, want 503 and 5", rec.Code, rec.Header().Get("Retry-After"))
	}
	if len(got) != 1 || got[0].Cause != enrollmentdiag.CauseSignerUnavailable || !got[0].Actionable() {
		t.Fatalf("diagnoses = %+v, want one that names the signer", got)
	}
}
