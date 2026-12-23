// SPDX-License-Identifier: BUSL-1.1

package cmp_test

import (
	"bytes"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"testing"

	cmpsrv "trstctl.com/trstctl/internal/protocols/cmp"
)

// withBodyTag re-tags the body of a PKIMessage, which leaves the header intact.
func withBodyTag(t *testing.T, message []byte, tag int) []byte {
	t.Helper()
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(message, &outer); err != nil {
		t.Fatal(err)
	}
	var parts []asn1.RawValue
	for rest := outer.Bytes; len(rest) > 0; {
		var part asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &part); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, part)
	}
	parts[1] = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: parts[1].Bytes}
	var body []byte
	for _, part := range parts {
		if len(part.FullBytes) == 0 {
			der, err := asn1.Marshal(part)
			if err != nil {
				t.Fatal(err)
			}
			part.FullBytes = der
		}
		body = append(body, part.FullBytes...)
	}
	der, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A client that sends a key update request (or any other body type) gets a CMP
// error message that names what is served, not a bare HTTP 400.
func TestCMPAnswersAnotherBodyTypeWithAnErrorMessageNamingWhatIsServed(t *testing.T) {
	ca := newRSACA(t)
	srv := cmpsrv.New(cmpsrv.Config{
		Enroller: realEnroller{ca: ca}, CACertDER: ca.certDER, CAKeyPKCS8: ca.keyPKCS8,
		ProfileName: "device", ClientTrustAnchorsDER: [][]byte{ca.certDER},
	})
	clientCert, clientKey := anchoredIdentity(t, ca, "device-alpha")
	kur := withBodyTag(t, buildRequest(t, clientCert, clientKey, csrFor(t, "device-alpha")), 7)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://cmp.example.test/cmp", bytes.NewReader(kur)))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pkixcmp" {
		t.Fatalf("status %d, content type %q; want a 200 CMP message", rec.Code, rec.Header().Get("Content-Type"))
	}
	var message struct {
		Header asn1.RawValue
		Body   asn1.RawValue
		Rest   []asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(rec.Body.Bytes(), &message); err != nil {
		t.Fatalf("the answer is not a PKIMessage: %v", err)
	}
	if message.Body.Class != asn1.ClassContextSpecific || message.Body.Tag != 23 {
		t.Fatalf("answer body is [%d], want error [23]", message.Body.Tag)
	}
	for _, want := range []string{"p10cr", "kur", "not served yet"} {
		if !bytes.Contains(message.Body.Bytes, []byte(want)) {
			t.Errorf("error message does not say %q", want)
		}
	}
}
