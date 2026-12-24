// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// A scan closes the finding of a certificate that trstctl issued to a client only at the one
// address where the certificate was first seen. A copy at a second address, and a certificate
// that was revoked, open the finding again; a foreign certificate is never claimed.
func TestScanClaimsAClientCertificateAtOneAddressOnly(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "claim-scope-segment")
	ctx, now := context.Background(), time.Now().UTC()
	const sourceID = "00000000-0000-4000-8000-0000000c0001"
	runIDs := make([]string, 16)
	for i := range runIDs {
		runIDs[i] = fmt.Sprintf("00000000-0000-4000-8000-0000000c00%02d", 10+i)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: h.tenant, Kind: "network", Name: "claims", Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		for _, run := range runIDs {
			if err := h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: run, TenantID: h.tenant, SourceID: sourceID, Status: "running", RequestedBy: "test", CreatedAt: now}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	next := 0
	leaf := func(name, source, key string) segmentscan.Finding {
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		der, err := crypto.SelfSignedTransportCert(k, name, 48*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.InspectDER(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer, Serial: info.SerialNumber,
			Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm, Source: source, EnrollmentProtocol: "est", IssuanceIdempotencyKey: key,
			NotBefore: &info.NotBefore, NotAfter: &info.NotAfter, CertificateDER: der}); err != nil {
			t.Fatal(err)
		}
		return segmentscan.Finding{Fingerprint: info.SHA256Fingerprint, CertificateDER: der}
	}
	scan := func(finding segmentscan.Finding, address string) {
		finding.Address = address
		run := runIDs[next]
		next++
		intent := segmentscan.Intent{ID: run, SourceID: sourceID, Mode: segmentscan.ModeTLS}
		if err := h.srv.recordRelayDiscoveryFinding(ctx, h.tenant, h.agent, agentRowID(h.tenant, h.agent), fmt.Sprintf("scan-%d", next), intent, finding); err != nil {
			t.Fatal(err)
		}
	}
	read := func(finding segmentscan.Finding, address string) (status, reason string) {
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT triage_status, triage_reason FROM discovery_findings WHERE tenant_id=$1 AND fingerprint=$2 AND ref=$3`,
			h.tenant, finding.Fingerprint, address).Scan(&status, &reason); err != nil {
			t.Fatal(err)
		}
		return
	}

	client := leaf("gateway.example.test", "protocol:est", "protocol-issue:est:gateway")
	scan(client, "203.0.113.9:443")
	if status, _ := read(client, "203.0.113.9:443"); status != string(discovery.TriageManaged) {
		t.Fatalf("the first address of a client's certificate is %q, want managed", status)
	}
	scan(client, "203.0.113.77:443")
	if status, reason := read(client, "203.0.113.77:443"); status != string(discovery.TriageUnmanaged) || !strings.Contains(reason, "also answers at 203.0.113.9:443") {
		t.Fatalf("the second address is %q %q, want an open finding that names the first address", status, reason)
	}
	if status, reason := read(client, "203.0.113.9:443"); status != string(discovery.TriageUnmanaged) || !strings.Contains(reason, "also answers at 203.0.113.77:443") {
		t.Fatalf("the first address is %q %q, want it opened again with the second address named", status, reason)
	}
	scan(client, "203.0.113.9:443")
	if status, _ := read(client, "203.0.113.9:443"); status != string(discovery.TriageUnmanaged) {
		t.Fatalf("a scan closed the first address again: %q", status)
	}

	renewed := leaf("gateway.example.test", "protocol:est", "protocol-issue:est:gateway-2")
	scan(renewed, "203.0.113.50:443")
	if status, _ := read(renewed, "203.0.113.50:443"); status != string(discovery.TriageManaged) {
		t.Fatalf("a renewed certificate at its own address is %q, want managed", status)
	}
	info, err := certinfo.InspectDER(renewed.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.orch.RevokeCertificate(ctx, h.tenant, info.SHA256Fingerprint, info.SerialNumber, "keyCompromise", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	scan(renewed, "203.0.113.50:443")
	if status, _ := read(renewed, "203.0.113.50:443"); status != string(discovery.TriageUnmanaged) {
		t.Fatalf("a revoked certificate is %q after a scan, want an open finding", status)
	}

	// Two servers that share a client's certificate are a person's decision once. The next
	// certificate of the same client is in order at both.
	shared := leaf("pool.example.test", "protocol:est", "protocol-issue:est:pool")
	scan(shared, "203.0.113.21:443")
	scan(shared, "203.0.113.22:443")
	for _, address := range []string{"203.0.113.21:443", "203.0.113.22:443"} {
		var id string
		if err := h.store.SystemPool().QueryRow(ctx, `SELECT id::text FROM discovery_findings WHERE tenant_id=$1 AND fingerprint=$2 AND ref=$3`,
			h.tenant, shared.Fingerprint, address).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.orch.ClaimDiscoveryFinding(events.ContextWithActor(ctx, events.Actor{Subject: "alice"}), h.tenant, id, nil, "Both servers of the pool.", nil); err != nil {
			t.Fatal(err)
		}
	}
	next2 := leaf("pool.example.test", "protocol:est", "protocol-issue:est:pool-2")
	for _, address := range []string{"203.0.113.21:443", "203.0.113.22:443"} {
		scan(next2, address)
		if status, reason := read(next2, address); status != string(discovery.TriageManaged) {
			t.Fatalf("the pool's next certificate at %s is %q %q, want managed", address, status, reason)
		}
	}
	// A copy that a scan meets first is not taken for one of them.
	next3 := leaf("pool.example.test", "protocol:est", "protocol-issue:est:pool-3")
	scan(next3, "203.0.113.99:443")
	for _, address := range []string{"203.0.113.21:443", "203.0.113.22:443"} {
		scan(next3, address)
		if status, reason := read(next3, address); status != string(discovery.TriageManaged) {
			t.Fatalf("the pool's third certificate at %s is %q %q, want managed", address, status, reason)
		}
	}
	if status, reason := read(next3, "203.0.113.99:443"); status != string(discovery.TriageUnmanaged) || !strings.Contains(reason, "also answers at 203.0.113.21:443") {
		t.Fatalf("a copy at an address that nobody accepted is %q %q, want an open finding", status, reason)
	}

	// The certificate's file on its own host is not a second address.
	onHost := leaf("mail.example.test", "protocol:est", "protocol-issue:est:mail")
	if _, err := h.srv.orch.RecordDiscoveryFinding(ctx, h.tenant, store.DiscoveryFinding{RunID: runIDs[0], SourceID: sourceID, Kind: "x509_certificate",
		Ref: "/etc/ssl/mail.crt", Provenance: "filesystem:/etc/ssl/mail.crt", Fingerprint: onHost.Fingerprint, Metadata: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	scan(onHost, "203.0.113.30:443")
	if status, reason := read(onHost, "203.0.113.30:443"); status != string(discovery.TriageManaged) {
		t.Fatalf("a certificate whose file the host's agent also reports is %q %q, want managed", status, reason)
	}

	foreign := leaf("vpn.example.test", "discovery:network", "")
	scan(foreign, "203.0.113.60:443")
	if status, _ := read(foreign, "203.0.113.60:443"); status == string(discovery.TriageManaged) {
		t.Fatal("a certificate that trstctl did not issue was closed as managed")
	}
}
