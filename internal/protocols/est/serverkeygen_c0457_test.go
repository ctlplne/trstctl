// SPDX-License-Identifier: BUSL-1.1

package est_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/protocols/est"
)

// C0457: on the server-keygen path a client Idempotency-Key is namespaced, so a
// header that spells another protocol's key cannot name that enrollment's key.
func TestC0457ServerKeygenClientKeyIsNamespaced(t *testing.T) {
	ca, leafDER, _, envelopedKeyDER := serverKeygenFixture(t)
	keygen := &recordingServerKeygen{result: est.ServerKeygenResult{CertificateDER: leafDER, EnvelopedKeyDER: envelopedKeyDER}}
	s := est.New(est.Config{
		Enroller: realEnroller{ca: ca}, ServerKeygen: keygen, ServerKeygenEnabled: true,
		Auth: allowAuth{}, CAChainDER: [][]byte{ca.certDER}, ProfileName: "iot", Log: openESTEventLog(t),
	})
	req := httptest.NewRequest(http.MethodPost, "/.well-known/est/serverkeygen", b64Body(deviceCSR(t)))
	req = req.WithContext(est.WithTenant(req.Context(), estAuditTenant))
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Idempotency-Key", "scep:txn-1")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d (%s)", rec.Code, rec.Body.String())
	}
	if keygen.gotIdem != "est-client:scep:txn-1" || !strings.HasPrefix(keygen.gotIdem, "est-client:") {
		t.Fatalf("server-keygen idempotency key = %q, want the est-client namespace", keygen.gotIdem)
	}
}
