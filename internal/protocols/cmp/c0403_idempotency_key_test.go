// SPDX-License-Identifier: BUSL-1.1

package cmp_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	cmpsrv "trstctl.com/trstctl/internal/protocols/cmp"
)

// C0403: a reused transactionID must not make two different requests share an
// issuance key, while a retry of the very same request keeps its key.
func TestC0403IssuanceKeyBindsTheRequestNotJustTheTransactionID(t *testing.T) {
	ca := newRSACA(t)
	var keys []string
	srv := cmpsrv.New(cmpsrv.Config{
		Enroller: enrollerFunc(func(_ context.Context, csrDER []byte, _, _, key string) ([]byte, error) {
			keys = append(keys, key)
			return crypto.SignLeafFromCSR(ca.certDER, ca.signer, csrDER, time.Hour)
		}),
		CACertDER: ca.certDER, CAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
	})
	srv.AllowUnauthenticatedClientsForTest()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	txid, _ := crypto.RandomBytes(16)
	nonce, _ := crypto.RandomBytes(16)
	post := func(clientCert, clientKey, csrDER []byte) {
		t.Helper()
		reqDER, err := crypto.BuildCMPRequest(csrDER, clientCert, clientKey, txid, nonce)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(reqDER))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	certA, keyA, csrA := newClient(t)
	certB, keyB, csrB := newClient(t)
	post(certA, keyA, csrA)
	post(certA, keyA, csrA) // retry of the same request
	post(certB, keyB, csrB) // another client, same transactionID
	if len(keys) != 3 {
		t.Fatalf("enroller saw %d calls, want 3", len(keys))
	}
	if keys[0] != keys[1] {
		t.Fatalf("a retry of the same request changed its key: %q vs %q", keys[0], keys[1])
	}
	if keys[0] == keys[2] {
		t.Fatalf("two different requests with one transactionID share the key %q", keys[0])
	}
}

// C0403: an absent or tiny transactionID is refused before any issuance.
func TestC0403RefusesMissingOrShortTransactionID(t *testing.T) {
	ca := newRSACA(t)
	calls := 0
	srv := cmpsrv.New(cmpsrv.Config{
		Enroller: enrollerFunc(func(_ context.Context, csrDER []byte, _, _, _ string) ([]byte, error) {
			calls++
			return crypto.SignLeafFromCSR(ca.certDER, ca.signer, csrDER, time.Hour)
		}),
		CACertDER: ca.certDER, CAKeyPKCS8: ca.keyPKCS8, ProfileName: "device",
	})
	srv.AllowUnauthenticatedClientsForTest()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	certA, keyA, csrA := newClient(t)
	nonce, _ := crypto.RandomBytes(16)
	for _, txid := range [][]byte{nil, []byte("abc")} {
		reqDER, err := crypto.BuildCMPRequest(csrA, certA, keyA, txid, nonce)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(reqDER))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("transactionID %q: status %d, want 400", txid, resp.StatusCode)
		}
	}
	if calls != 0 {
		t.Fatalf("enroller ran %d times for refused requests", calls)
	}
}
