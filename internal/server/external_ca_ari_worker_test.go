// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/ari"
	"trstctl.com/trstctl/internal/store"
)

func TestExternalARIWorkerBindsExactLeafAndReplaysCanonicalOutcome(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	issued, err := testExternalCACertificate(ca.IssueRequest{
		CSR:      serverTestCSR(t, "ari-worker.example.test", nil),
		DNSNames: []string{"ari-worker.example.test"}, TTL: 24 * time.Hour,
	}, "ARI worker test CA")
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(issued.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	der, err := certinfo.LeafDER(issued.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	ariID, err := certinfo.ARICertID(der)
	if err != nil {
		t.Fatal(err)
	}
	externalKey := "ari-worker-upstream-issue"
	externalFact := projections.CertificateRecorded{
		ID: uuid.NewString(), Subject: info.Subject, SANs: info.DNSNames,
		Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
		KeyAlgorithm: info.KeyAlgorithm, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		Source: "external-ca:pebble", CertificateDER: der, CertificatePEM: issued.CertificatePEM,
		IssuanceIdempotencyKey: externalKey, IssuanceRequestBinding: strings.Repeat("a", 64),
	}
	data, err := json.Marshal(externalFact)
	if err != nil {
		t.Fatal(err)
	}
	externalEvent, err := h.log.Append(ctx, events.Event{
		ID:   uuid.NewSHA1(uuid.NameSpaceOID, []byte(h.tenant+"\x00certificate.recorded\x00"+externalKey)).String(),
		Type: projections.EventCertificateRecorded, TenantID: h.tenant, Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	projector := projections.New(h.store)
	if err := projector.Apply(ctx, externalEvent); err != nil {
		t.Fatal(err)
	}
	// The endpoint lifecycle now records the same leaf under mutable source
	// "issued". That second event must not erase the authenticated issuer.
	endpointFact := externalFact
	endpointFact.ID = uuid.NewString()
	endpointFact.Source = "issued"
	endpointFact.IssuanceIdempotencyKey = "issue:transition:ari-worker"
	endpointFact.IssuanceRequestBinding = ""
	data, err = json.Marshal(endpointFact)
	if err != nil {
		t.Fatal(err)
	}
	endpointEvent, err := h.log.Append(ctx, events.Event{
		Type: projections.EventCertificateRecorded, TenantID: h.tenant, Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Apply(ctx, endpointEvent); err != nil {
		t.Fatal(err)
	}
	cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, info.SHA256Fingerprint)
	if err != nil || cert.Source != "issued" || cert.IssuingExternalCAID != "pebble" {
		t.Fatalf("external issuer did not survive endpoint recording: %+v err=%v", cert, err)
	}
	// A CA's ARI window is RFC 3339 (whole seconds in practice), and the store
	// keeps microseconds: a nanosecond time.Now() (Linux) never reads back equal.
	start, end := time.Now().UTC().Add(time.Hour).Truncate(time.Second), time.Now().UTC().Add(2*time.Hour).Truncate(time.Second)
	calls, fail, explanation := 0, false, ""
	h.handler.externalCAs = &externalCARegistry{byID: map[string]externalCAEntry{
		"pebble": {
			meta: api.ExternalCA{ID: "pebble", Type: "letsencrypt"}, tenantID: h.tenant,
			ariFetch: func(context.Context, string) (ari.RenewalInfo, time.Duration, error) {
				calls++
				if fail {
					return ari.RenewalInfo{}, 0, errors.New("private upstream diagnostic must not be retained")
				}
				return ari.RenewalInfo{SuggestedWindow: ari.Window{Start: start, End: end}, ExplanationURL: explanation}, 5 * time.Second, nil
			},
		},
	}}
	server := &Server{store: h.store, log: h.log, proj: projector, externalCAs: h.handler.externalCAs}
	readPosture := func() api.ACMEARICertificatePosture {
		t.Helper()
		posture, _, err := server.ACMEARIPosture(ctx, h.tenant, "", 100, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range posture.Items {
			if item.CertificateID == cert.ID {
				return item
			}
		}
		t.Fatalf("external leaf %s missing from operator posture", cert.ID)
		return api.ACMEARICertificatePosture{}
	}
	initial := readPosture()
	if initial.UpstreamStatus != api.ACMEARIUpstreamNotRequested || initial.WindowSource != api.ACMEARIWindowLocalEstimate ||
		initial.UpstreamAuthorityID != "pebble" || initial.PublicationStatus != api.ACMEARICertificateNotPublished {
		t.Fatalf("initial operator posture conflated estimate with upstream publication: %+v", initial)
	}
	after, _, err := server.ACMEARIPosture(ctx, h.tenant, cert.ID, 100, time.Now().UTC())
	if err != nil {
		t.Fatalf("ARI posture keyset page after exact certificate: %v", err)
	}
	for _, item := range after.Items {
		if item.CertificateID == cert.ID {
			t.Fatal("ARI posture keyset repeated its cursor certificate")
		}
	}
	for _, want := range []int{1, 0} {
		queued, err := server.discoverExternalARICandidates(ctx, time.Now().UTC())
		if err != nil || queued != want {
			t.Fatalf("external ARI discovery queued %d, want %d: %v", queued, want, err)
		}
	}
	readMessage := func(after int64) orchestrator.Message {
		t.Helper()
		var m orchestrator.Message
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT id, destination, payload, idempotency_key,
				required_agent_role FROM outbox WHERE tenant_id=$1 AND destination=$2
				AND id>$3 ORDER BY id LIMIT 1`, h.tenant, store.ACMEUpstreamARIFetchDestination, after).
				Scan(&m.ID, &m.Destination, &m.Payload, &m.IdempotencyKey, &m.RequiredAgentRole)
		}); err != nil {
			t.Fatal(err)
		}
		m.TenantID, m.Attempts = h.tenant, 1
		return m
	}
	first := readMessage(0)
	if first.RequiredAgentRole != "control_plane" {
		t.Fatalf("ARI command role = %q", first.RequiredAgentRole)
	}
	wrong := first
	wrong.Payload = []byte(`{"certificate_id":"` + cert.ID + `","authority_id":"pebble","ari_certificate_id":"` + ariID + `","fingerprint":"wrong"}`)
	if err := h.handler.deliver(ctx, wrong); err == nil || calls != 0 {
		t.Fatalf("misbound command reached upstream: err=%v calls=%d", err, calls)
	}
	if err := h.handler.deliver(ctx, first); err != nil {
		t.Fatal(err)
	}
	ready, err := h.store.GetACMEUpstreamARI(ctx, h.tenant, cert.ID)
	if err != nil || ready.Status != "ready" || ready.WindowStart == nil || !ready.WindowStart.Equal(start) ||
		ready.WindowEnd == nil || !ready.WindowEnd.Equal(end) ||
		ready.NextPollAt.Sub(ready.UpdatedAt) != time.Minute {
		t.Fatalf("CA result was not bounded/projected: %+v err=%v", ready, err)
	}
	operatorReady := readPosture()
	if operatorReady.WindowSource != api.ACMEARIWindowUpstreamCA || operatorReady.UpstreamStatus != api.ACMEARIUpstreamReady ||
		operatorReady.SuggestedWindow == nil || !operatorReady.SuggestedWindow.Start.Equal(start) ||
		operatorReady.UpstreamFetchedAt == nil || operatorReady.UpstreamNextPollAt == nil {
		t.Fatalf("operator did not see fetched CA window and poll state: %+v", operatorReady)
	}
	first.Attempts = 2
	if err := h.handler.deliver(ctx, first); err != nil || calls != 1 {
		t.Fatalf("outbox retry did not replay canonical observation: err=%v calls=%d", err, calls)
	}
	second := readMessage(first.ID)
	fail = true
	if err := h.handler.deliver(ctx, second); err != nil {
		t.Fatal(err)
	}
	failed, err := h.store.GetACMEUpstreamARI(ctx, h.tenant, cert.ID)
	if err != nil || failed.Status != "error" || failed.ErrorClass != "upstream_unavailable" ||
		failed.WindowStart == nil || !failed.WindowStart.Equal(start) ||
		failed.WindowEnd == nil || !failed.WindowEnd.Equal(end) {
		t.Fatalf("upstream outage erased safe window or retained raw diagnostic: %+v err=%v", failed, err)
	}
	operatorFailed := readPosture()
	if operatorFailed.WindowSource != api.ACMEARIWindowUpstreamCA ||
		operatorFailed.UpstreamStatus != api.ACMEARIUpstreamError ||
		operatorFailed.UpstreamErrorClass != "upstream_unavailable" ||
		operatorFailed.SuggestedWindow == nil || !operatorFailed.SuggestedWindow.Start.Equal(start) {
		t.Fatalf("operator outage posture lost last CA window or status: %+v", operatorFailed)
	}
	// Asked now, the CA has moved the window to the past and says why. The
	// waiting poll is replaced, not doubled, and the owner is told.
	fail = false
	h.handler.outbox = orchestrator.NewOutbox(h.store)
	start, end = time.Now().UTC().Add(-2*time.Hour).Truncate(time.Second), time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	explanation = "https://ca.example.test/why-replace"
	for range 2 {
		if err := server.RefreshExternalARI(ctx, h.tenant, cert.ID, "ask-now"); err != nil {
			t.Fatal(err)
		}
	}
	var waiting int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination=$2 AND status='pending' AND id>$3`,
		h.tenant, store.ACMEUpstreamARIFetchDestination, second.ID).Scan(&waiting); err != nil || waiting != 1 {
		t.Fatalf("fetches waiting after asking now = %d %v, want 1", waiting, err)
	}
	asked := readMessage(second.ID)
	if err := h.handler.deliver(ctx, asked); err != nil {
		t.Fatal(err)
	}
	if moved := readPosture(); moved.UpstreamExplanationURL != explanation || !moved.SuggestedWindow.Start.Equal(start) {
		t.Fatalf("posture after asking now: %+v", moved)
	}
	var told int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND idempotency_key LIKE 'ca-replacement:%'`,
		h.tenant).Scan(&told); err != nil || told != 1 {
		t.Fatalf("replacement notices = %d %v, want 1", told, err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.SetCertificateRevokedTx(ctx, tx, h.tenant, cert.Fingerprint, "compromised", time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	if revoked := readPosture(); revoked.CertificateStatus != "revoked" || revoked.UpstreamNextPollAt != nil {
		t.Fatalf("revoked leaf still advertises a scheduled ARI poll: %+v", revoked)
	}
	third := readMessage(asked.ID)
	if err := h.handler.deliver(ctx, third); err != nil || calls != 3 {
		t.Fatalf("revoked leaf initiated another upstream GET: err=%v calls=%d", err, calls)
	}
}
