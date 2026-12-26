// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// indexEntriesPerStep bounds the tenant index entries one measured command may
// read: a few searches and the entries of its own short tail. A replay that steps
// over history reads at least one entry for every certificate before it.
const indexEntriesPerStep = 200

// readCost runs one command and returns the event envelopes it read. It fails
// when the command read more index entries than its own tail explains.
func readCost(t *testing.T, log *events.Log, step string, command func()) uint64 {
	t.Helper()
	envelopes, entries := log.SourceEnvelopesRead(), log.TenantIndexEntriesRead()
	command()
	if read := log.TenantIndexEntriesRead() - entries; read > indexEntriesPerStep {
		t.Errorf("%s read %d tenant index entries, want at most %d", step, read, indexEntriesPerStep)
	}
	return log.SourceEnvelopesRead() - envelopes
}

// The cost of one new certificate and of one revocation, counted as events read
// from the log, must not grow with the certificates already recorded. Set
// TRSTCTL_GROWTH_CERTS for a larger size; the times are then logged beside the
// cost of reading the history from its beginning.
func TestCertificateCommandsReadTheSameAtAnyHistorySize(t *testing.T) {
	sizes := []int{100, 5000}
	if raw := os.Getenv("TRSTCTL_GROWTH_CERTS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			t.Fatal(err)
		}
		sizes = []int{n}
	}
	h := newOperatingServedHarness(t, config.Protocols{})
	d := h.srv.obHandler.(*issuanceDispatcher)
	ctx := t.Context()
	record := func(key string) {
		t.Helper()
		if _, err := d.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
			Subject: "CN=growth", Fingerprint: crypto.SHA256Hex([]byte(key)), Source: "issued",
			IssuanceIdempotencyKey: key,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// One key of each kind the certificate paths ask about: ACME, EST, SCEP and
	// CMP, attested workloads, GitHub, the agent broker and lifecycle issuance.
	lookups := func(suffix string) uint64 {
		t.Helper()
		return readCost(t, h.log, "five issuance lookups", func() {
			for _, prefix := range []string{"protocol-issue:", "attested-proof:v1:", "github-attempt:v1:", "broker-issue:", "issue:"} {
				certs, err := recoverCertificatesByIssuanceKey(ctx, h.store, h.log, h.tenant, prefix+suffix)
				if err != nil || len(certs) != 0 {
					t.Fatalf("new key %s: %d certificates, %v", prefix+suffix, len(certs), err)
				}
			}
		})
	}
	// A recording now and then re-verifies a page of old history, at most once
	// a second; measure one that did not, after one that did.
	oneRecording := func(name string) uint64 {
		t.Helper()
		for attempt := 0; ; attempt++ {
			record(fmt.Sprintf("protocol-issue:%s-warm-%d", name, attempt))
			reverified := d.orch.CertificateHistoryEventsReverified()
			read := readCost(t, h.log, "one recording", func() {
				record(fmt.Sprintf("protocol-issue:%s-measured-%d", name, attempt))
			})
			if d.orch.CertificateHistoryEventsReverified() == reverified {
				return read
			}
			if attempt == 20 {
				t.Fatal("no recording without a re-verification page")
			}
		}
	}
	revocable := func(name string) store.Certificate {
		t.Helper()
		issued, err := testExternalCACertificate(ca.IssueRequest{
			CSR: serverTestCSR(t, name+".example.test", nil), DNSNames: []string{name + ".example.test"}}, "Growth test CA")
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
		key := "external-" + name
		data, err := json.Marshal(projections.CertificateRecorded{
			ID: uuid.NewString(), Subject: info.Subject, Source: "external-ca:growth-ca",
			Fingerprint: info.SHA256Fingerprint, Serial: info.SerialNumber, CertificateDER: der,
			NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
			IssuanceIdempotencyKey: key, IssuanceRequestBinding: strings.Repeat("a", 64),
		})
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(h.tenant+"\x00certificate.recorded\x00"+key)).String()
		if err := d.orch.RecordCertificateEvent(ctx, events.Event{ID: id, TenantID: h.tenant,
			Type: projections.EventCertificateRecorded, Data: data}); err != nil {
			t.Fatal(err)
		}
		cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, info.SHA256Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	type cost struct{ lookup, recording, origin, revocation uint64 }
	var costs []cost
	seeded := 0
	for _, size := range sizes {
		var err error
		victim := revocable(fmt.Sprintf("victim-%d", size))
		for ; seeded < size; seeded++ {
			record(fmt.Sprintf("protocol-issue:seed-%d", seeded))
		}
		var c cost
		c.recording = oneRecording(strconv.Itoa(size))
		started := time.Now()
		c.lookup = lookups(strconv.Itoa(size))
		lookupTime := time.Since(started) / 5

		var origins map[string]certificateRevocationOrigin
		var originTime time.Duration
		c.origin = readCost(t, h.log, "revocation origin", func() {
			started := time.Now()
			origins, err = d.certificateRevocationOrigins(ctx, h.tenant, []store.Certificate{victim})
			originTime = time.Since(started)
		})
		if err != nil || origins[victim.Fingerprint] != (certificateRevocationOrigin{ExternalID: "growth-ca"}) {
			t.Fatalf("origin = %+v, %v", origins, err)
		}
		c.revocation = readCost(t, h.log, "revocation", func() {
			if err := d.orch.RevokeCertificateForCA(ctx, h.tenant, victim.Fingerprint, victim.Serial, "", "superseded", 4, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		})
		costs = append(costs, c)

		if os.Getenv("TRSTCTL_GROWTH_CERTS") != "" {
			started = time.Now()
			if _, err := retainedCertificatesByIssuanceKey(ctx, h.log, h.tenant, "protocol-issue:absent", 1); err != nil {
				t.Fatal(err)
			}
			walkLookup := time.Since(started)
			walking := *d
			walking.store = nil
			started = time.Now()
			if _, err := walking.certificateRevocationOrigins(ctx, h.tenant, []store.Certificate{victim}); err != nil {
				t.Fatal(err)
			}
			t.Logf("%d certificates: issuance lookup %s (whole history %s), revocation origin %s (whole history %s)",
				size, lookupTime, walkLookup, originTime, time.Since(started))
		}
		t.Logf("%d certificates: events read %+v", size, c)
	}
	for i := 1; i < len(costs); i++ {
		if costs[i] != costs[0] {
			t.Fatalf("events read grow with history: %d certificates %+v, %d certificates %+v", sizes[0], costs[0], sizes[i], costs[i])
		}
	}
}

// What other tenants append between two certificates of one tenant must cost
// that tenant nothing: its next certificate is read like its last.
func TestAQuietTenantsCertificateDoesNotReadOtherTenantsEvents(t *testing.T) {
	const others = 5000
	h := newOperatingServedHarness(t, config.Protocols{})
	d := h.srv.obHandler.(*issuanceDispatcher)
	ctx := t.Context()
	busy := uuid.NewString()
	if err := d.orch.RegisterTenant(ctx, busy, "busy neighbor", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	record := func(tenantID, key string) {
		t.Helper()
		if _, err := d.orch.RecordCertificate(ctx, tenantID, store.Certificate{
			Subject: "CN=neighbors", Fingerprint: crypto.SHA256Hex([]byte(tenantID + key)), Source: "issued",
			IssuanceIdempotencyKey: key,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 40 {
		record(h.tenant, fmt.Sprintf("protocol-issue:quiet-%d", i))
	}
	// One certificate of the quiet tenant: the lookup and the recording.
	issue := func(key string) uint64 {
		t.Helper()
		reverified := d.orch.CertificateHistoryEventsReverified()
		read := readCost(t, h.log, "one certificate of the quiet tenant", func() {
			certs, err := recoverCertificatesByIssuanceKey(ctx, h.store, h.log, h.tenant, key)
			if err != nil || len(certs) != 0 {
				t.Fatalf("new key: %d certificates, %v", len(certs), err)
			}
			record(h.tenant, key)
		})
		// A page of old history is re-verified at most once a second; it is the
		// tenant's own and is left out of the comparison.
		return read - (d.orch.CertificateHistoryEventsReverified() - reverified)
	}
	issue("protocol-issue:before-warm")
	alone := issue("protocol-issue:before")
	for i := range others {
		record(busy, fmt.Sprintf("protocol-issue:busy-%d", i))
	}
	after := issue("protocol-issue:after")
	t.Logf("events read for one certificate: %d with no neighbor in between, %d after %d of theirs", alone, after, others)
	// A re-verification page can end one event past what it counts.
	if after > alone+2 {
		t.Fatalf("%d events of another tenant cost this one %d reads instead of %d", others, after, alone)
	}
}

// The two promises of the lookup, before and after older receipts are filled:
// a signed certificate that only reached the log is found and handed out, and
// a lost row is refused rather than signed again.
func TestIssuanceLookupKeepsItsPromisesWhileReceiptsAreFilled(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	d := h.srv.obHandler.(*issuanceDispatcher)
	ctx := t.Context()
	record := func(key string) {
		t.Helper()
		if _, err := d.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
			Subject: "CN=promise", Fingerprint: crypto.SHA256Hex([]byte(key)), Source: "issued",
			IssuanceIdempotencyKey: key,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 20 {
		record(fmt.Sprintf("protocol-issue:promise-%d", i))
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(key string) ([]store.Certificate, uint64, error) {
		before := h.log.SourceEnvelopesRead()
		certs, err := recoverCertificatesByIssuanceKey(ctx, h.store, h.log, h.tenant, key)
		return certs, h.log.SourceEnvelopesRead() - before, err
	}
	// Appended, never projected: the crash between signing and commit.
	appendOnly := func(key string) {
		t.Helper()
		data, err := json.Marshal(projections.CertificateRecorded{ID: uuid.NewString(), Subject: "CN=crash",
			Source: "issued", Fingerprint: crypto.SHA256Hex([]byte(key)), IssuanceIdempotencyKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.log.Append(ctx, events.Event{TenantID: h.tenant, Type: projections.EventCertificateRecorded, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	// Receipts of an older release, or restored from an older snapshot.
	exec(`UPDATE certificate_metadata_receipts SET issuance_key_digest=NULL,evidence_fingerprint=NULL WHERE tenant_id=$1`, h.tenant)
	if _, read, err := lookup("protocol-issue:new-while-unfilled"); err != nil || read < 20 {
		t.Fatalf("unfilled receipts must be answered from the history: read %d, %v", read, err)
	}
	appendOnly("protocol-issue:crashed-while-unfilled")
	if certs, _, err := lookup("protocol-issue:crashed-while-unfilled"); err != nil || len(certs) != 1 {
		t.Fatalf("unprojected certificate while unfilled: %d, %v", len(certs), err)
	}
	if err := h.srv.runCertificateReceiptUpkeepOnce(ctx); err != nil {
		t.Fatal(err)
	}
	coverage, err := h.store.CertificateReceiptCoverage(ctx, h.tenant)
	if err != nil || coverage.Unfilled {
		t.Fatalf("receipts after upkeep = %+v, %v", coverage, err)
	}
	if _, read, err := lookup("protocol-issue:new-after-fill"); err != nil || read > 3 {
		t.Fatalf("a new key read %d events after the fill: %v", read, err)
	}
	appendOnly("protocol-issue:crashed-after-fill")
	if certs, _, err := lookup("protocol-issue:crashed-after-fill"); err != nil || len(certs) != 1 {
		t.Fatalf("unprojected certificate after the fill: %d, %v", len(certs), err)
	}
	exec(`DELETE FROM certificates WHERE tenant_id=$1 AND issuance_idempotency_key=$2`, h.tenant, "protocol-issue:promise-3")
	if certs, read, err := lookup("protocol-issue:promise-3"); !errors.Is(err, store.ErrCertificateRecordingRebuildRequired) || len(certs) != 0 || read != 0 {
		t.Fatalf("lost row after the fill: %d certificates, %d events read, %v", len(certs), read, err)
	}
}
