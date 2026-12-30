// SPDX-License-Identifier: BUSL-1.1

package letsencrypt_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// alwaysValidSolver is for an existing manually configured server that
// skips validation. The CI runner instead requires real DNS queries and
// independent certificate status checks on its private loopback network.
type alwaysValidSolver struct{}

func (alwaysValidSolver) SolvableChallenges() []string { return []string{acmekey.ChallengeDNS01} }

func (alwaysValidSolver) Solve(context.Context, acmekey.ChallengeRequest) (func(context.Context) error, error) {
	return nil, nil
}

// N10 against Pebble 2.10.1, the CI-pinned ACME CA (scripts/ci/acme-issuer-pebble.sh).
// trstctl's account obtains authorizations for every name of a certificate
// another account requested, and the revocation it then sends identifies that
// certificate: Pebble finds it and refuses the account, because Pebble
// implements only the issuing-account rule of RFC 8555 §7.6 (its WFE marks the
// authorized-account rule unimplemented). The issuing account revokes the same bytes.
func TestRevokeWithAuthorizationsAgainstPebbleN10(t *testing.T) {
	directory, caFile := os.Getenv("TRSTCTL_N10_PEBBLE_DIRECTORY"), os.Getenv("TRSTCTL_N10_PEBBLE_CA_FILE")
	if directory == "" || caFile == "" {
		t.Skip("set TRSTCTL_N10_PEBBLE_DIRECTORY and TRSTCTL_N10_PEBBLE_CA_FILE (scripts/ci/acme-issuer-pebble.sh)")
	}
	caPEM, err := os.ReadFile(caFile) // #nosec G304 G703 -- the runner's copy of Pebble's test root (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mtls.HTTPTransport(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	ctx := t.Context()
	var solver acmekey.ChallengeSolver = alwaysValidSolver{}
	var zone *updateZone
	if addr := os.Getenv("TRSTCTL_N10_DNS_ADDR"); addr != "" {
		zone, _ = startPebbleDNS(t, addr)
		solver = pebbleDNS01{zone}
	}
	other, err := newAccountPlugin(t, directory, client, solver)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"rogue.n10.test", "www.rogue.n10.test"}
	issued, err := other.Issue(ctx, ca.IssueRequest{TenantID: "someone-else", CSR: buildCSR(t, names[0], names), DNSNames: names})
	if err != nil {
		t.Fatalf("another account's issuance: %v", err)
	}
	block, _ := pem.Decode(issued.CertificatePEM)
	if block == nil {
		t.Fatal("missing certificate")
	}
	// A repeated lookup for the first account is not proof of a
	// validation query for the second account.
	prior := map[string]int{}
	checkAnswers := func() {
		t.Helper()
		for _, name := range names {
			record := "_acme-challenge." + name + "."
			zone.mu.Lock()
			answers := zone.answered[record]
			zone.mu.Unlock()
			if answers <= prior[record] {
				t.Fatalf("expected another DNS answer at %s, got %d", record, answers)
			}
			prior[record] = answers
			if records, _ := zone.snapshot(record); len(records) != 0 {
				t.Fatalf("the challenge remained at %s", record)
			}
		}
	}
	if zone != nil {
		checkAnswers()
		checkPebbleStatus(t, client, block.Bytes, false)
	}
	trstctl, err := newAccountPlugin(t, directory, client, solver)
	if err != nil {
		t.Fatal(err)
	}
	err = trstctl.RevokeWithAuthorizations(ctx, "tenant-a", block.Bytes, 1)
	if err == nil || !strings.Contains(err.Error(), "does not accept trstctl's account") {
		t.Fatalf("revocation by an authorized account = %v; want Pebble's refusal of the account", err)
	}
	located := false
	for cause := error(err); cause != nil; cause = errors.Unwrap(cause) {
		located = located || strings.Contains(cause.Error(), "is not associated with account")
	}
	if !located {
		t.Fatalf("Pebble did not identify the certificate from its bytes: %v", err)
	}
	if zone != nil {
		checkAnswers()
		checkPebbleStatus(t, client, block.Bytes, false)
	}
	if err := other.Revoke(ctx, ca.RevokeRequest{CertificatePEM: issued.CertificatePEM, ReasonCode: 1}); err != nil {
		t.Fatalf("the issuing account's revocation of the same certificate: %v", err)
	}
	if zone != nil {
		checkPebbleStatus(t, client, block.Bytes, true)
	}
}

// Pebble validates each account's challenge against this ephemeral DNS zone.
type pebbleDNS01 struct{ zone *updateZone }

func (p pebbleDNS01) SolvableChallenges() []string { return []string{acmekey.ChallengeDNS01} }
func (p pebbleDNS01) Solve(_ context.Context, req acmekey.ChallengeRequest) (func(context.Context) error, error) {
	name := "_acme-challenge." + req.Identifier + "."
	p.zone.put(name, crypto.SHA256Base64URL([]byte(req.KeyAuth)))
	return func(context.Context) error { p.zone.remove(name); return nil }, nil
}

// Pebble v2.10.1 management interface, independent of the ACME account.
// https://github.com/letsencrypt/pebble/blob/v2.10.1/README.md#management-interface
func checkPebbleStatus(t *testing.T, client *http.Client, der []byte, revoked bool) {
	t.Helper()
	info, err := certinfo.InspectDER(der)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1:15000/cert-status-by-serial/"+info.SerialNumber, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("Pebble certificate status HTTP %d", res.StatusCode)
	}
	var status struct {
		Certificate, Serial, Status string
		Reason                      int
		RevokedAt                   string
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&status); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(status.Certificate))
	if block == nil || !bytes.Equal(block.Bytes, der) || !strings.EqualFold(status.Serial, info.SerialNumber) {
		t.Fatal("Pebble returned another certificate")
	}
	t.Logf("independent Pebble readback for %s, status %q, reason %d", status.Serial, status.Status, status.Reason)
	if revoked {
		// The management API example uses RFC 3339. The pinned 2.10.1
		// server actually emits Go's UTC time string, including fractions.
		at, err := time.Parse(time.RFC3339Nano, status.RevokedAt)
		if err != nil {
			at, err = time.Parse("2006-01-02 15:04:05 -0700 MST", status.RevokedAt)
		}
		if status.Status != "Revoked" || status.Reason != 1 || err != nil || at.IsZero() {
			t.Fatalf("missing revocation for key compromise, time error %v", err)
		}
	} else if status.Status != "Valid" || status.RevokedAt != "" || status.Reason != 0 {
		t.Fatal("expected the original certificate to remain valid")
	}
}
