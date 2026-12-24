// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateDownloadRetainsHistoricalLeafAndRejectsConflicts(t *testing.T) {
	issued := time.Date(2021, 5, 9, 0, 0, 0, 0, time.UTC)
	der, err := certtest.TLSLeaf("retired.example.test", issued, issued.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	c := store.Certificate{IssuanceEventID: "recorded", Status: "revoked", CertificateDER: der,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint}
	pem := crypto.EncodeCertificatePEM(der)
	for _, saved := range [][]byte{nil, pem} {
		c.CertificatePEM = saved
		state, got, err := certificateDownload(c)
		if err != nil || state != "leaf_only" || !bytes.Equal(got, pem) {
			t.Fatalf("expired and revoked public leaf was not preserved, state=%q err=%v", state, err)
		}
	}
	for _, tc := range []struct {
		name, state string
		change      func(*store.Certificate)
	}{
		{"observation", "unavailable", func(c *store.Certificate) { c.IssuanceEventID = "" }},
		{"metadata only", "unavailable", func(c *store.Certificate) { c.CertificateDER = nil }},
		{"serial mismatch", "inconsistent", func(c *store.Certificate) { c.Serial = "another-serial" }},
		{"fingerprint mismatch", "inconsistent", func(c *store.Certificate) { c.Fingerprint = "another-fingerprint" }},
		{"damaged chain", "inconsistent", func(c *store.Certificate) { c.CertificatePEM = append(bytes.Clone(pem), []byte("extra data")...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := c
			tc.change(&copy)
			state, got, err := certificateDownload(copy)
			if state != tc.state || err == nil || len(got) != 0 {
				t.Fatalf("state=%q got %d bytes, err=%v", state, len(got), err)
			}
		})
	}
}

// A certificate that an enrollment protocol issued keeps the request that asked for it, not a
// lifecycle event, and its leaf is offered for download all the same.
func TestCertificateDownloadOffersAnEnrollmentLeaf(t *testing.T) {
	issued := time.Date(2026, 12, 24, 5, 0, 0, 0, time.UTC)
	der, err := certtest.TLSLeaf("device.example.test", issued, issued.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	c := store.Certificate{EnrollmentProtocol: "est", IssuanceIdempotencyKey: "protocol-issue:est:abc", Source: "protocol:est",
		CertificateDER: der, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint}
	state, got, err := certificateDownload(c)
	if err != nil || state != "leaf_only" || !bytes.Equal(got, crypto.EncodeCertificatePEM(der)) {
		t.Fatalf("enrollment leaf: state=%q err=%v", state, err)
	}
	c.IssuanceIdempotencyKey = ""
	if state, _, err := certificateDownload(c); err == nil || state != "unavailable" {
		t.Fatalf("a certificate that only claims a protocol must not be offered: state=%q err=%v", state, err)
	}
}
