// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateRecordingRequiresExactDERIdentity(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.SelfSignedCACert(key, "recording.example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	s := &store.Store{}
	for _, record := range []store.Certificate{
		{CertificateDER: der, Fingerprint: "different", Serial: info.SerialNumber},
		{CertificateDER: der, Fingerprint: info.SHA256Fingerprint, Serial: "different"},
	} {
		if err := s.ValidateCertificateIssuanceBindingTx(t.Context(), nil, "", record); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatalf("inconsistent identity was accepted: %v", err)
		}
	}
}
