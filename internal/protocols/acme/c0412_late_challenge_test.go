// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/jose"
)

type countingValidator struct{ calls int }

func (v *countingValidator) Validate(context.Context, string, string, string, string) error {
	v.calls++
	return nil
}

// TestC0412LateSiblingChallengeIsRefused proves answering a second challenge type on an
// authorization that is already valid (or on an order that has left pending) is refused, runs no
// validation and changes no state, so it cannot regress the order or bind a late
// device attestation to it.
func TestC0412LateSiblingChallengeIsRefused(t *testing.T) {
	for _, orderStatus := range []string{statusReady, statusValid} {
		v := &countingValidator{}
		s := New(nil, v)
		s.orders["o1"] = &order{id: "o1", accountURL: "acct", status: orderStatus, authzIDs: []string{"a1"}}
		s.authzs["a1"] = &authorization{id: "a1", orderID: "o1", domain: "example.test", status: statusValid}
		s.challenges["c1"] = &challenge{id: "c1", typ: ChallengeDNS01, authzID: "a1", status: statusPending}
		r := httptest.NewRequest(http.MethodPost, "/acme/chall/c1", nil)
		r.SetPathValue("id", "c1")
		w := httptest.NewRecorder()
		s.acceptChallenge(w, r, nil, &account{url: "acct"})
		if w.Code != http.StatusBadRequest || v.calls != 0 {
			t.Fatalf("order %s: status %d, validator calls %d", orderStatus, w.Code, v.calls)
		}
		if s.orders["o1"].status != orderStatus || s.challenges["c1"].status != statusPending || s.authzs["a1"].status != statusValid {
			t.Fatalf("order %s: state changed to %s/%s/%s", orderStatus, s.orders["o1"].status, s.challenges["c1"].status, s.authzs["a1"].status)
		}
	}
}

// TestC0412KeyChangeInnerMustCarryTheOuterURLAndNoNonce proves a keyChange whose inner
// JWS names another url, or carries a nonce, is refused before any key is read.
func TestC0412KeyChangeInnerMustCarryTheOuterURLAndNoNonce(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, protected := range map[string]string{
		"other url": `{"alg":"ES256","url":"https://ca.test/acme/new-order","jwk":{}}`,
		"nonce":     `{"alg":"ES256","url":"https://ca.test/acme/key-change","nonce":"abc","jwk":{}}`,
	} {
		inner := `{"protected":"` + enc(protected) + `","payload":"` + enc(`{}`) + `","signature":"` + enc("x") + `"}`
		outer := &jose.ACMEMessage{}
		outer.Protected.URL = "https://ca.test/acme/key-change"
		outer.Payload = []byte(inner)
		w := httptest.NewRecorder()
		New(nil, AcceptAll{}).keyChange(w, httptest.NewRequest(http.MethodPost, "/acme/key-change", nil), outer, &account{url: "acct"})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "no nonce") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}
