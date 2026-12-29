// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// C0543, M0067: the host CSR's issuance key used to carry the raw outbox row
// into the tenant-readable certificate.recorded event. A new signing now names
// the job by the tenant's keyed reference; a signing an earlier release began is
// found under its legacy key first, so a retry never mints a second certificate.

type recordedCertificateEvents struct {
	count   int
	schema  int
	payload projections.CertificateRecorded
	data    []byte
}

func certificateEventsFor(t *testing.T, log *events.Log, tenantID, fingerprint string) recordedCertificateEvents {
	t.Helper()
	var out recordedCertificateEvents
	if err := log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID != tenantID || event.Type != projections.EventCertificateRecorded {
			return nil
		}
		var payload projections.CertificateRecorded
		if err := json.Unmarshal(event.Data, &payload); err != nil {
			return err
		}
		if payload.Fingerprint == fingerprint {
			out.count++
			out.schema, out.payload, out.data = event.SchemaVersion, payload, append([]byte(nil), event.Data...)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func agentCSRRowCount(t *testing.T, ctx context.Context, h *roleHarness) int {
	t.Helper()
	var n int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		//trstctl:system-query — test-only read of this tenant's own certificate rows.
		return tx.QueryRow(ctx, `SELECT count(*) FROM certificates WHERE tenant_id = $1
			AND issuance_idempotency_key LIKE 'agentcsr:%'`, h.tenant).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestC0543HostCSRKeyNamesTheJobByReference(t *testing.T) {
	ctx := context.Background()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, agentJobKindEndpointRenew)
	seedRenewalJob(t, ctx, h, "renew:c0543-key", []string{"c0543.example.test"})
	job := claimOneRenewal(t, ctx, h)
	row := agentJobRow(h.tenant, job.JobID)
	key, err := crypto.GenerateHostSubjectKey("c0543.example.test", []string{"c0543.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	resp, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, resp.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	digest := crypto.SHA256Hex(key.CSRDER)[:16]
	want, _ := store.AgentCSRKey(h.tenant, row, 0, digest)
	if cert.IssuanceIdempotencyKey != want || !strings.HasPrefix(want, "agentcsr:v2:") {
		t.Fatalf("stored key = %q, want %q", cert.IssuanceIdempotencyKey, want)
	}
	if !hostCSRKeyMatchesClaim(h.tenant, cert.IssuanceIdempotencyKey, row, job.Attempt) {
		t.Fatal("the claim check does not accept the reference key")
	}
	rowText := strconv.FormatInt(row, 10)
	ev := certificateEventsFor(t, h.log, h.tenant, resp.Fingerprint)
	if ev.count != 1 {
		t.Fatalf("certificate.recorded events = %d, want 1", ev.count)
	}
	if ev.schema != projections.CertificateAgentCSRRefSchemaVersion || ev.payload.IssuanceIdempotencyKey != want {
		t.Fatalf("event schema %d key %q, want %d and %q", ev.schema, ev.payload.IssuanceIdempotencyKey, projections.CertificateAgentCSRRefSchemaVersion, want)
	}
	// The raw row ID appears neither as a key segment of the stored key nor
	// of the event key, and the legacy key text is nowhere in the event bytes.
	for _, text := range []string{cert.IssuanceIdempotencyKey, ev.payload.IssuanceIdempotencyKey} {
		for _, segment := range strings.Split(text, ":") {
			if segment == rowText {
				t.Fatalf("raw row %s is a segment of %q", rowText, text)
			}
		}
	}
	if bytes.Contains(ev.data, []byte(store.AgentCSRLegacyKey(row, 0, digest))) || bytes.Contains(ev.data, []byte("agentcsr:"+rowText+":")) {
		t.Fatal("the legacy key is in the event bytes")
	}
	// Another tenant's key for the same row differs.
	other, _ := store.AgentCSRKey("33333333-3333-4333-8333-333333333333", row, 0, digest)
	if other == want {
		t.Fatal("two tenants have the same key for one row")
	}
	// A retry returns the same certificate and records nothing more.
	again, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil || again.Fingerprint != resp.Fingerprint {
		t.Fatalf("retry = %v, %v; want the same certificate", again, err)
	}
	if got := certificateEventsFor(t, h.log, h.tenant, resp.Fingerprint).count; got != 1 {
		t.Fatalf("a retry recorded %d events, want 1", got)
	}
	if n := agentCSRRowCount(t, ctx, h); n != 1 {
		t.Fatalf("certificate rows under agent CSR keys = %d, want 1", n)
	}
}

// signUnderLegacyKey runs the signing body exactly as the earlier release did,
// with the legacy key. When record is false it stops after the leaf is signed,
// before the certificate is recorded, as a crash there would.
func signUnderLegacyKey(t *testing.T, ctx context.Context, h *roleHarness, job transport.ClaimedJob, csrDER []byte, record bool) (store.Certificate, string) {
	t.Helper()
	d, ok := h.srv.obHandler.(*issuanceDispatcher)
	if !ok {
		t.Fatal("no issuance dispatcher")
	}
	row := agentJobRow(h.tenant, job.JobID)
	payload, _, err := h.store.AgentJobPayload(ctx, h.tenant, row)
	if err != nil {
		t.Fatal(err)
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(payload, &intent); err != nil {
		t.Fatal(err)
	}
	ident, err := h.store.GetIdentity(ctx, h.tenant, intent.IdentityID)
	if err != nil {
		t.Fatal(err)
	}
	legacy := store.AgentCSRLegacyKey(row, 0, crypto.SHA256Hex(csrDER)[:16])
	var minted store.Certificate
	_, err = d.idem.Do(ctx, h.tenant, legacy, func(ctx context.Context) ([]byte, error) {
		ctx = withLeafCommand(ctx, d.idem, h.tenant, legacy)
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
		material, err := d.mintServedLeafFromCSRForSelection(ctx, h.tenant, ident,
			endpointAuthoritySelection{Source: "platform", ID: "trstctl-issuing-ca"}, legacy, csrPEM, custody.OriginHostAgent, intent.Issuance)
		if err != nil {
			return nil, err
		}
		minted = material.Certificate
		if !record {
			return nil, errors.New("crashed after signing, before recording")
		}
		return d.recordAgentCSRMaterial(ctx, h.tenant, h.identity.Identity().CommonName(), legacy, 0, intent, material)
	})
	if record && err != nil {
		t.Fatal(err)
	}
	if !record && err == nil {
		t.Fatal("the interrupted signing did not stop")
	}
	return minted, legacy
}

func TestC0543HostCSRRetryFindsLegacyKeyFirst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record bool
	}{
		{"recorded under the legacy key", true},
		{"signed but not recorded under the legacy key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h := newRoleHarness(t, []string{mtls.AgentRoleHost}, agentJobKindEndpointRenew)
			seedRenewalJob(t, ctx, h, "renew:c0543-legacy", []string{"legacy.example.test"})
			job := claimOneRenewal(t, ctx, h)
			key, err := crypto.GenerateHostSubjectKey("legacy.example.test", []string{"legacy.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			minted, legacy := signUnderLegacyKey(t, ctx, h, job, key.CSRDER, tc.record)
			before := certificateEventsFor(t, h.log, h.tenant, minted.Fingerprint)
			if tc.record && before.count != 1 {
				t.Fatalf("setup recorded %d events", before.count)
			}
			resp, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
			if err != nil {
				t.Fatalf("retry after the upgrade: %v", err)
			}
			if resp.Fingerprint != minted.Fingerprint {
				t.Fatalf("the retry returned %s, not the certificate signed before the upgrade (%s): a second certificate was minted", resp.Fingerprint, minted.Fingerprint)
			}
			if n := agentCSRRowCount(t, ctx, h); n != 1 {
				t.Fatalf("certificate rows under agent CSR keys = %d, want exactly 1", n)
			}
			cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, resp.Fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			if cert.IssuanceIdempotencyKey != legacy {
				t.Fatalf("stored key = %q, want the legacy key %q", cert.IssuanceIdempotencyKey, legacy)
			}
			row := agentJobRow(h.tenant, job.JobID)
			if !hostCSRKeyMatchesClaim(h.tenant, cert.IssuanceIdempotencyKey, row, job.Attempt) {
				t.Fatal("the claim check does not accept the legacy key")
			}
			after := certificateEventsFor(t, h.log, h.tenant, resp.Fingerprint)
			if tc.record && after.count != before.count {
				t.Fatalf("the retry recorded %d more events", after.count-before.count)
			}
			if !tc.record && after.count != 1 {
				t.Fatalf("the interrupted signing's certificate was recorded %d times", after.count)
			}
			// A different CSR on the job is still refused after the upgrade.
			otherKey, err := crypto.GenerateHostSubjectKey("legacy.example.test", []string{"legacy.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			defer otherKey.Destroy()
			if tc.record {
				if _, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: otherKey.CSRDER}); err == nil {
					t.Fatal("a second CSR on the job was signed after the upgrade")
				}
			}
		})
	}
}
