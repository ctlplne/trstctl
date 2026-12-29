// SPDX-License-Identifier: BUSL-1.1

package cmp_test

import (
	"bytes"
	"context"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	cmpsrv "trstctl.com/trstctl/internal/protocols/cmp"
)

type refusalMessage struct {
	Header     asn1.RawValue
	Body       asn1.RawValue
	Protection asn1.BitString  `asn1:"optional,explicit,tag:0"`
	ExtraCerts []asn1.RawValue `asn1:"optional,explicit,tag:1"`
}

type refusalStatus struct {
	Status       int
	StatusString []asn1.RawValue `asn1:"optional"`
	FailInfo     asn1.BitString  `asn1:"optional"`
}

type refusalContent struct {
	Status refusalStatus
	Detail []asn1.RawValue `asn1:"optional"`
}

// withoutExtraCerts removes the protection certificate from a request.
func withoutExtraCerts(t *testing.T, request []byte) []byte {
	t.Helper()
	var msg refusalMessage
	if _, err := asn1.Unmarshal(request, &msg); err != nil {
		t.Fatal(err)
	}
	msg.ExtraCerts = nil
	out, err := asn1.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type refusalFixture struct {
	srv       http.Handler
	diagnoses func() []enrollmentdiag.Diagnosis
}

func newRefusalFixture(t *testing.T, anchor caFixture) refusalFixture {
	t.Helper()
	var mu sync.Mutex
	var got []enrollmentdiag.Diagnosis
	srv := cmpsrv.New(cmpsrv.Config{
		Enroller: realEnroller{ca: anchor}, CACertDER: anchor.certDER, CAKeyPKCS8: anchor.keyPKCS8,
		ProfileName: "device", ClientTrustAnchorsDER: [][]byte{anchor.certDER},
		FailureDiagnosis: func(_ context.Context, d enrollmentdiag.Diagnosis) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, d)
		},
	})
	return refusalFixture{srv: srv, diagnoses: func() []enrollmentdiag.Diagnosis {
		mu.Lock()
		defer mu.Unlock()
		return append([]enrollmentdiag.Diagnosis(nil), got...)
	}}
}

// post sends the request and returns the signed error message it gets back.
func (f refusalFixture) post(t *testing.T, request []byte) (refusalContent, refusalMessage) {
	t.Helper()
	rec := httptest.NewRecorder()
	f.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://cmp.example.test/cmp", bytes.NewReader(request)))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pkixcmp" {
		t.Fatalf("a refusal must be a CMP message: HTTP %d %q", rec.Code, rec.Body.String())
	}
	var msg refusalMessage
	if _, err := asn1.Unmarshal(rec.Body.Bytes(), &msg); err != nil {
		t.Fatalf("the answer is not a PKIMessage: %v", err)
	}
	if msg.Body.Class != asn1.ClassContextSpecific || msg.Body.Tag != 23 || len(msg.Protection.Bytes) == 0 {
		t.Fatalf("answer is not a protected error message: body [%d]", msg.Body.Tag)
	}
	var content refusalContent
	if _, err := asn1.Unmarshal(msg.Body.Bytes, &content); err != nil {
		t.Fatal(err)
	}
	if content.Status.Status != 2 {
		t.Fatalf("status = %d, want rejection", content.Status.Status)
	}
	return content, msg
}

func (f refusalFixture) onlyDiagnosis(t *testing.T) enrollmentdiag.Diagnosis {
	t.Helper()
	got := f.diagnoses()
	if len(got) != 1 {
		t.Fatalf("want one diagnosis, got %d: %+v", len(got), got)
	}
	return got[0]
}

// refused reports whether an HTTP answer to a request is a refusal: a failure
// status, or a CMP message that carries no certificate.
func refused(status int, body []byte) bool {
	if status != http.StatusOK {
		return true
	}
	_, err := crypto.ParseCMPResponse(body)
	return err != nil
}

func failBit(c refusalContent, bit int) bool { return c.Status.FailInfo.At(bit) == 1 }

// A request whose protection certificate is not trusted is answered with a
// signed error message, not a bare HTTP status. The text says no more than the
// HTTP answer did before.
func TestCMPAnswersAnUntrustedProtectionCertificateWithASignedError(t *testing.T) {
	anchor := newRSACA(t)
	f := newRefusalFixture(t, anchor)
	cert, key, csr := newClient(t)

	content, _ := f.post(t, buildRequest(t, cert, key, csr))
	if !failBit(content, 20) {
		t.Fatal("the failure bit signerNotTrusted is not set")
	}
	if !bytes.Contains(content.Status.StatusString[0].Bytes, []byte("protection certificate not authorized")) {
		t.Fatalf("status text = %q", content.Status.StatusString[0].Bytes)
	}
	if d := f.onlyDiagnosis(t); d.Cause != enrollmentdiag.CauseClientCertRejected {
		t.Fatalf("cause = %s", d.Cause)
	}
}

// The message echoes the request's transaction ID, so the client matches it.
func TestCMPRefusalEchoesTheTransactionID(t *testing.T) {
	anchor := newRSACA(t)
	f := newRefusalFixture(t, anchor)
	cert, key, csr := newClient(t)
	request, err := crypto.BuildCMPRequest(csr, cert, key, []byte("refusal-txid-0001"), []byte("refusal-nonce-01"))
	if err != nil {
		t.Fatal(err)
	}
	_, answer := f.post(t, request)
	if !bytes.Contains(answer.Header.FullBytes, []byte("refusal-txid-0001")) {
		t.Fatal("the refusal does not carry the request's transaction ID")
	}
}

// Without its intermediate the certificate is refused, and the operator reads
// that the issuing CA was missing and that -extracerts carries it.
func TestCMPDiagnosesAProtectionCertificateWithoutItsIntermediate(t *testing.T) {
	anchor, issuer := newRSACA(t), newRSACA(t)
	f := newRefusalFixture(t, anchor)
	cert, key := anchoredIdentity(t, issuer, "device-alpha")

	f.post(t, buildRequest(t, cert, key, csrFor(t, "device-alpha")))
	d := f.onlyDiagnosis(t)
	if d.Cause != enrollmentdiag.CauseCMPIntermediate || !bytes.Contains([]byte(d.Remediation), []byte("-extracerts")) {
		t.Fatalf("diagnosis = %+v", d)
	}
}

// A request that carries no certificate at all gets a diagnosis of its own.
func TestCMPDiagnosesARequestWithoutAProtectionCertificate(t *testing.T) {
	anchor := newRSACA(t)
	f := newRefusalFixture(t, anchor)
	cert, key := anchoredIdentity(t, anchor, "device-alpha")

	f.post(t, withoutExtraCerts(t, buildRequest(t, cert, key, csrFor(t, "device-alpha"))))
	d := f.onlyDiagnosis(t)
	if d.Cause != enrollmentdiag.CauseCMPNoProtection || !bytes.Contains([]byte(d.Remediation), []byte("-extracerts")) {
		t.Fatalf("diagnosis = %+v", d)
	}
}

// A trusted certificate that asks for another device's name is refused with the
// same words EST uses, in a signed message.
func TestCMPAnswersAForeignNameWithASignedError(t *testing.T) {
	anchor := newRSACA(t)
	f := newRefusalFixture(t, anchor)
	cert, key := anchoredIdentity(t, anchor, "device-alpha")

	content, _ := f.post(t, buildRequest(t, cert, key, csrFor(t, "device-beta")))
	if !failBit(content, 23) {
		t.Fatal("the failure bit notAuthorized is not set")
	}
	if !bytes.Contains(content.Status.StatusString[0].Bytes, []byte("CSR identity is not bound to the authenticated certificate")) {
		t.Fatalf("status text = %q", content.Status.StatusString[0].Bytes)
	}
	if d := f.onlyDiagnosis(t); d.Cause != enrollmentdiag.CauseNameNotPermitted {
		t.Fatalf("cause = %s", d.Cause)
	}
}
