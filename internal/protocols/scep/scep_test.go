// SPDX-License-Identifier: BUSL-1.1

package scep_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/mdmevidence"
	"trstctl.com/trstctl/internal/protocols/scep"
)

// caFixture is an RSA CA used as both the issuer and the SCEP RA (CMS) key.
type caFixture struct {
	certDER  []byte
	keyPKCS8 []byte
	signer   *crypto.LockedSigner
}

func newRSACA(t *testing.T) caFixture {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	der, err := crypto.SelfSignedCACert(signer, "SCEP Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := signer.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	return caFixture{certDER: der, keyPKCS8: key, signer: signer}
}

type realEnroller struct{ ca caFixture }

func (e realEnroller) Enroll(_ context.Context, csrDER []byte, _, _, _ string) ([]byte, error) {
	return crypto.SignLeafFromCSR(e.ca.certDER, e.ca.signer, csrDER, time.Hour)
}

type profileRecordingEnroller struct {
	realEnroller
	profile *string
}

func (e profileRecordingEnroller) Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) ([]byte, error) {
	*e.profile = profileName
	return e.realEnroller.Enroll(ctx, csrDER, profileName, protocol, idempotencyKey)
}

// scepClient builds a self-signed cert + CSR for a fresh RSA key (the device side).
func newClient(t *testing.T) (certDER, keyPKCS8, csrDER []byte) {
	t.Helper()
	return newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "device-1"})
}

func newClientWithTemplate(t *testing.T, tmpl crypto.CertificateRequestTemplate) (certDER, keyPKCS8, csrDER []byte) {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	if tmpl.CommonName == "" {
		tmpl.CommonName = "device-1"
	}
	certDER, err = crypto.SelfSignedCACert(signer, tmpl.CommonName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPKCS8, err = signer.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err = crypto.CreateCertificateRequest(tmpl, signer)
	if err != nil {
		t.Fatal(err)
	}
	return certDER, keyPKCS8, csrDER
}

// TestSCEPEnrollRoundTrip drives a full RFC 8894 PKIOperation: the client envelopes and
// signs a PKCSReq, the server decrypts it, issues under the profile, and returns a CertRep
// the client decrypts back to its certificate.
func TestSCEPEnrollRoundTrip(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	clientCert, clientKey, csrDER := newClient(t)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-1")
	if err != nil {
		t.Fatalf("build SCEP request: %v", err)
	}

	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PKIOperation status %d", resp.StatusCode)
	}
	replyDER, _ := io.ReadAll(resp.Body)

	issued, err := crypto.ParseSCEPResponse(replyDER, clientCert, clientKey)
	if err != nil {
		t.Fatalf("parse SCEP CertRep: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(issued, ca.certDER); err != nil {
		t.Errorf("issued certificate is not signed by the CA: %v", err)
	}
}

func TestSCEPRenewalRequiresAdmissionBeforeIssuance(t *testing.T) {
	ca := newRSACA(t)
	defer clear(ca.keyPKCS8)
	_, key, csr := newClient(t)
	defer clear(key)
	leaf, err := crypto.SignLeafFromCSR(ca.certDER, ca.signer, csr, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, nextKey, nextCSR := newClient(t)
	defer clear(nextKey)
	message, err := crypto.BuildSCEPRenewalRequest(nextCSR, leaf, key, ca.certDER, "renewal-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		admit func(context.Context, string, *crypto.SCEPRequest) (context.Context, error)
	}{
		{"missing", nil},
		{"credential", func(context.Context, string, *crypto.SCEPRequest) (context.Context, error) {
			return nil, scep.ErrRenewalSignerRejected
		}},
		{"empty", func(context.Context, string, *crypto.SCEPRequest) (context.Context, error) { return nil, nil }},
		{"refused", func(context.Context, string, *crypto.SCEPRequest) (context.Context, error) {
			return nil, errors.New("sensitive enrollment details")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuedProfile := ""
			var diagnoses []enrollmentdiag.Diagnosis
			srv := scep.New(scep.Config{
				Enroller:   profileRecordingEnroller{realEnroller: realEnroller{ca: ca}, profile: &issuedProfile},
				CAChainDER: [][]byte{ca.certDER}, RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
				ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return nil },
				AdmitRenewal:       tc.admit,
				FailureDiagnosis:   func(_ context.Context, d enrollmentdiag.Diagnosis) { diagnoses = append(diagnoses, d) },
			})
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(message)))
			if rec.Code != http.StatusForbidden || issuedProfile != "" || bytes.Contains(rec.Body.Bytes(), []byte("sensitive enrollment details")) {
				t.Fatalf("renewal failed open or disclosed the reason: HTTP %d, issued=%v", rec.Code, issuedProfile != "")
			}
			want := enrollmentdiag.CauseUnknown
			if tc.name == "credential" {
				want = enrollmentdiag.CauseClientCertRejected
			}
			if len(diagnoses) != 1 || diagnoses[0].Step != enrollmentdiag.StepAuthorize || diagnoses[0].Cause != want {
				t.Fatalf("renewal refusal must be attributed to authorization, got %v", diagnoses)
			}
		})
	}
}

func TestSCEPVerifiedChallengeSelectsEnrollmentProfile(t *testing.T) {
	ca := newRSACA(t)
	var selected string
	srv := scep.New(scep.Config{
		Enroller:   profileRecordingEnroller{realEnroller: realEnroller{ca: ca}, profile: &selected},
		CAChainDER: [][]byte{ca.certDER}, RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8,
		ProfileName: "acme-only-default",
		ChallengeProfileValidator: func(_ context.Context, req scep.ChallengeRequest) (string, error) {
			if req.Challenge != "signed-mdm-challenge" {
				return "", errors.New("untrusted challenge")
			}
			return "scep-intune-mobile-7d", nil
		},
	})
	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "device-profile-1", ChallengePassword: []byte("signed-mdm-challenge")})
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-profile-1")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(reqDER))
	resp := httptest.NewRecorder()
	srv.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("PKIOperation status %d: %s", resp.Code, resp.Body.String())
	}
	if selected != "scep-intune-mobile-7d" {
		t.Fatalf("enroller profile = %q, want policy profile", selected)
	}
}

const scepAuditTenant = "caaa8044-835c-41f7-bda6-2a2fc746e099"

var scepDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(scepDatabases.Run(m)) }

// AUD-50: a device trace is evidence, not a reconstruction from whichever
// mutable inventory row happens to have the same serial. The served SCEP path
// therefore has to emit the join keys and the separate request/issuance facts
// itself. This is deliberately a real PKIOperation: a helper appending a fixture
// would prove the consumer while leaving the production writer unreachable.
func TestSCEPEmitsCorrelatableImmutableAttemptEvidence(t *testing.T) {
	log := scepDatabases.TenantLog(t, scepAuditTenant)
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		Log: log,
	})
	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "SERIAL-007"})
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-evidence-7")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(reqDER))
	srv.ServeHTTP(rec, req.WithContext(scep.WithTenant(req.Context(), scepAuditTenant)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PKIOperation status = %d, want 200", rec.Code)
	}

	seen := map[string]scep.AttemptEvidence{}
	if err := log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID != scepAuditTenant || (ev.Type != scep.EventRequestObserved && ev.Type != scep.EventIssuanceObserved) {
			return nil
		}
		var evidence scep.AttemptEvidence
		if err := json.Unmarshal(ev.Data, &evidence); err != nil {
			return err
		}
		seen[ev.Type] = evidence
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request, ok := seen[scep.EventRequestObserved]
	if !ok || request.TransactionID != "txn-evidence-7" || request.DeviceSerial != "SERIAL-007" || request.Outcome != "ok" {
		t.Fatalf("request evidence = %+v, present=%v; want exact transaction/device request fact", request, ok)
	}
	if request.EnrollmentAuthorized {
		t.Fatal("request without a challenge claimed verified enrollment authority")
	}
	issued, ok := seen[scep.EventIssuanceObserved]
	if !ok || issued.TransactionID != request.TransactionID || issued.DeviceSerial != request.DeviceSerial ||
		issued.Outcome != "ok" || issued.CertificateSerial == "" || issued.CertificateFingerprint == "" || issued.CertificateNotAfter.IsZero() {
		t.Fatalf("issuance evidence = %+v, present=%v; want minted-certificate identity and expiry", issued, ok)
	}
	trace, found, err := mdmevidence.Latest(t.Context(), log, scepAuditTenant, 0, request.DeviceSerial)
	if err != nil || !found || trace.Request == nil || trace.Issuance == nil ||
		trace.TransactionID != request.TransactionID || trace.CertificateSerial != issued.CertificateSerial ||
		trace.CertificateFingerprint != issued.CertificateFingerprint || !trace.CertificateNotAfter.Equal(issued.CertificateNotAfter) {
		t.Fatalf("device trace differs from the served issuance: trace=%+v found=%t err=%v", trace, found, err)
	}
}

// A refused challenge leaves its audit decision, and no device attempt: the
// sender proved nothing about the device it names.
func TestSCEPChallengeRefusalRecordsTheDecisionButNoDeviceAttempt(t *testing.T) {
	log := scepDatabases.TenantLog(t, scepAuditTenant)
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device", Log: log,
		ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return errors.New("challenge signature rejected") },
	})
	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: "SERIAL-FAILED"})
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-failed-before-issue")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(reqDER))
	srv.ServeHTTP(rec, req.WithContext(scep.WithTenant(req.Context(), scepAuditTenant)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PKIOperation status = %d, want 403", rec.Code)
	}

	var attempts int
	var decisions []string
	if err := log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID != scepAuditTenant {
			return nil
		}
		switch ev.Type {
		case scep.EventRequestObserved, scep.EventIssuanceObserved:
			attempts++
		case "protocol.scep.enroll":
			var audit struct {
				Decision      string `json:"decision"`
				Reason        string `json:"reason"`
				TransactionID string `json:"transaction_id"`
			}
			if err := json.Unmarshal(ev.Data, &audit); err != nil {
				return err
			}
			decisions = append(decisions, audit.Decision+"/"+audit.Reason+"/"+audit.TransactionID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatalf("unverified request wrote %d device attempt events", attempts)
	}
	if len(decisions) != 1 || decisions[0] != "deny/challenge unknown/txn-failed-before-issue" {
		t.Fatalf("audit decisions = %v, want one denial for the unknown challenge", decisions)
	}
}

func TestSCEPDeviceSerialHasFiniteLengthBeforeObservation(t *testing.T) {
	log := scepDatabases.TenantLog(t, scepAuditTenant)
	before, err := log.LastSequence(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("missing tenant registration before enrollment: head=%d err=%v", before, err)
	}
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device", Log: log,
	})
	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{CommonName: strings.Repeat("S", 129)})
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-finite-device")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(reqDER))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req.WithContext(scep.WithTenant(req.Context(), scepAuditTenant)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("long device serial status = %d, want 400", rec.Code)
	}
	if head, err := log.LastSequence(t.Context()); err != nil || head != before {
		t.Fatalf("device serial refusal left source head %d, err=%v", head, err)
	}
}

func TestGetCACertReturnsCA(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{CAChainDER: [][]byte{ca.certDER}, RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	der, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(der, ca.certDER) {
		t.Fatalf("GetCACert did not return the CA cert (status %d, %d bytes)", resp.StatusCode, len(der))
	}
}

func TestGetCACapsAdvertisesPOST(t *testing.T) {
	srv := scep.New(scep.Config{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/scep?operation=GetCACaps")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	caps, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(caps, []byte("POSTPKIOperation")) || !bytes.Contains(caps, []byte("SHA-256")) {
		t.Errorf("GetCACaps missing expected capabilities: %q", caps)
	}
}

// TestSCEPChallengeRejected: with an MDM challenge validator that rejects, enrollment
// fails closed (403) before any issuance — the Intune/JAMF gate (S8.5).
func TestSCEPChallengeRejected(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return errors.New("challenge required") },
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	clientCert, clientKey, csrDER := newClient(t)
	reqDER, _ := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-c1")
	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rejected-challenge enroll status %d, want 403", resp.StatusCode)
	}
}

// TestSCEPChallengeAccepted: with a validator that accepts, enrollment proceeds.
func TestSCEPChallengeAccepted(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		ChallengeValidator: func(context.Context, scep.ChallengeRequest) error { return nil },
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	clientCert, clientKey, csrDER := newClient(t)
	reqDER, _ := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-c2")
	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("accepted-challenge enroll status %d, want 200", resp.StatusCode)
	}
}

func TestSCEPChallengeValidatorGetsTenantCSRAndChallenge(t *testing.T) {
	ca := newRSACA(t)
	var seen scep.ChallengeRequest
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
		ChallengeValidator: func(_ context.Context, req scep.ChallengeRequest) error {
			seen = req
			if req.Challenge == "" {
				return errors.New("challenge required")
			}
			return nil
		},
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r.WithContext(scep.WithTenant(r.Context(), "tenant-a")))
	}))
	defer ts.Close()

	clientCert, clientKey, csrDER := newClientWithTemplate(t, crypto.CertificateRequestTemplate{
		CommonName:        "device-1",
		ChallengePassword: []byte("signed-intune-jws"),
	})
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, ca.certDER, "txn-c3")
	if err != nil {
		t.Fatalf("build SCEP request: %v", err)
	}
	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("accepted-challenge enroll status %d, want 200", resp.StatusCode)
	}
	if seen.TenantID != "tenant-a" || seen.TransactionID != "txn-c3" || seen.Challenge != "signed-intune-jws" || !bytes.Equal(seen.CSRDER, csrDER) {
		t.Fatalf("validator saw %+v; want tenant, transaction, challenge, and CSR DER", seen)
	}
}

func TestMalformedPKIOperationFailsClosed(t *testing.T) {
	ca := newRSACA(t)
	srv := scep.New(scep.Config{
		Enroller: realEnroller{ca: ca}, CAChainDER: [][]byte{ca.certDER},
		RACertDER: ca.certDER, RAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader([]byte("not a pkiMessage")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed PKIOperation status %d, want 400", resp.StatusCode)
	}
}

func TestSCEPMalformedRequestLeavesTenantHistoryUnchanged(t *testing.T) {
	log := scepDatabases.TenantLog(t, scepAuditTenant)
	before, err := log.LastSequence(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("missing tenant registration before enrollment: head=%d err=%v", before, err)
	}
	var diagnoses int
	var refusalStage string
	srv := scep.New(scep.Config{Log: log, FailureDiagnosis: func(context.Context, enrollmentdiag.Diagnosis) {
		diagnoses++
	}, RefusalCount: func(stage string) { refusalStage = stage }})
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader([]byte("invalid request")))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req.WithContext(scep.WithTenant(req.Context(), scepAuditTenant)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed request status = %d, want 400", rec.Code)
	}
	if head, err := log.LastSequence(t.Context()); err != nil || head != before || diagnoses != 0 || refusalStage != "message" {
		t.Fatalf("unverified request changed tenant evidence: head=%d diagnoses=%d stage=%q err=%v", head, diagnoses, refusalStage, err)
	}
}

func TestPKIOperationRejectsOverLimitBody(t *testing.T) {
	srv := scep.New(scep.Config{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(bytes.Repeat([]byte("x"), (1<<18)+1)))
	req.Header.Set("Content-Type", "application/x-pki-message")
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit PKIOperation status %d, want 413", rec.Code)
	}
}

// TestSCEPGETMessageTooLarge proves FUZZ-005: the base64 GET `message` form is
// capped like the POST body. Before the fix the GET path base64-decoded an
// arbitrarily large `message` directly (no cap), so a hostile client could force
// an unbounded decode-buffer allocation that the POST path already rejects. An
// over-cap encoded value is now rejected with 413 BEFORE base64 decode runs.
func TestSCEPGETMessageTooLarge(t *testing.T) {
	srv := scep.New(scep.Config{})

	// base64.StdEncoding.EncodedLen(256 KiB) is the largest legitimate encoded
	// length; one full base64 quantum (4 chars) past it must be rejected. 'A' is a
	// valid base64 symbol, so the value would decode fine if it were not capped —
	// this proves the cap, not a base64 parse error.
	const maxPKIBody = 1 << 18
	over := base64.StdEncoding.EncodedLen(maxPKIBody) + 4
	msg := strings.Repeat("A", over)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/scep?operation=PKIOperation&message="+msg, nil)
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-cap GET message status %d, want 413", rec.Code)
	}
}
