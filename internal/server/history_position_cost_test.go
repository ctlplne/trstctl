// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	sshca "trstctl.com/trstctl/internal/protocols/ssh"
)

func costTestLog(t *testing.T) *events.Log {
	t.Helper()
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

// The offboarding sweep reads what was issued since its last complete pass, and
// still revokes a certificate issued between two passes, one of a person it has
// not swept yet, and everything after a restart.
func TestOffboardingSweepRemembersHowFarItRead(t *testing.T) {
	log := costTestLog(t)
	ctx := context.Background()
	protocol := &sshProtocol{krl: sshca.NewKRL(), log: log, tenantID: servedTestTenant}
	service := &pamService{log: log, sshProtocol: protocol}
	issue := func(subject string, serial uint64) {
		t.Helper()
		data, err := json.Marshal(memberSSHCertificate{Serial: serial, Type: "user",
			ValidBefore: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{TenantID: servedTestTenant, Type: "ssh.cert.issued",
			Actor: &events.Actor{Subject: subject}, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func(subjects ...string) uint64 {
		t.Helper()
		before := log.SourceEnvelopesRead()
		service.sweepMemberSSHCertificates(ctx, servedTestTenant, subjects, time.Now())
		return log.SourceEnvelopesRead() - before
	}
	revoked := func(serial uint64) {
		t.Helper()
		if !protocol.krl.IsRevoked(serial, "") {
			t.Fatalf("certificate %d of an offboarded person is not revoked", serial)
		}
	}
	for serial := uint64(1); serial <= 40; serial++ {
		issue("carol", serial)
	}
	issue("bob", 100)
	sweep("bob")
	revoked(100)
	if read := sweep("bob"); read > 3 {
		t.Fatalf("a second sweep with nothing new read %d events", read)
	}
	// Rehired, given a certificate, and offboarded again.
	issue("bob", 101)
	if read := sweep("bob"); read > 8 {
		t.Fatalf("a sweep after one certificate read %d events", read)
	}
	revoked(101)
	// Offboarded after the others were swept, with older certificates.
	sweep("bob", "carol")
	revoked(1)
	revoked(40)
	// A restart forgets the positions, not the obligation.
	issue("bob", 102)
	protocol = &sshProtocol{krl: sshca.NewKRL(), log: log, tenantID: servedTestTenant}
	service = &pamService{log: log, sshProtocol: protocol}
	sweep("bob")
	revoked(100)
	revoked(102)
}

// A serial-only recovery finds its mint through the CA ledger row. A row from
// before the ledger kept the event still finds it in the history.
func TestSerialOnlyMintLookupUsesTheLedgerRow(t *testing.T) {
	log := costTestLog(t)
	st := newServerTestStore(t)
	ctx := t.Context()
	s := &Server{store: st, log: log}
	tenant, caID := uuid.NewString(), IssuingCAID()
	mint := func(serial string, bound bool) {
		t.Helper()
		data, err := json.Marshal(projections.CAIssuedCertificate{CAID: caID, Serial: serial, Source: "pkisecret"})
		if err != nil {
			t.Fatal(err)
		}
		event, err := log.Append(ctx, events.Event{TenantID: tenant, Type: projections.EventCAIssuedCertificate, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			if bound {
				return st.RecordIssuedCertEventTx(ctx, tx, event, caID, serial, event.Time)
			}
			return st.RecordIssuedCertTx(ctx, tx, tenant, caID, serial, event.Time)
		}); err != nil {
			t.Fatal(err)
		}
	}
	mint("unbound", false)
	for i := range 40 {
		mint(fmt.Sprintf("serial-%d", i), true)
	}
	find := func(serial string) (bool, uint64) {
		t.Helper()
		before := log.SourceEnvelopesRead()
		_, issued, found, err := s.pkiSecretMintForSerial(ctx, tenant, serial)
		if err != nil || (found && issued.Serial != serial) {
			t.Fatalf("mint of %s = %+v, %v", serial, issued, err)
		}
		return found, log.SourceEnvelopesRead() - before
	}
	// The first identity lookup of a process checks the retained history once.
	find("serial-0")
	if found, read := find("serial-30"); !found || read > 3 {
		t.Fatalf("bound ledger row: found=%v after %d events", found, read)
	}
	if found, _ := find("unbound"); !found {
		t.Fatal("a ledger row without an event lost its mint")
	}
	if found, _ := find("absent"); found {
		t.Fatal("found a mint for a serial never issued")
	}
}
