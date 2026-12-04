// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0455SecondFirstBootEventDoesNotReplaceTheDevice: a first-boot event
// for a device already enrolled with another request changes nothing; the
// same request replayed and a renewal still apply.
func TestC0455SecondFirstBootEventDoesNotReplaceTheDevice(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	const batchID = "c0455c04-55c0-4455-8c04-55c0455c0455"
	now := time.Now().UTC()
	apply := func(csr, serial string, renewal bool, sequence uint64) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyFactoryDeviceEnrolledTx(ctx, tx, tenantA, batchID, "birth-1", csr, serial, "fp-"+serial, []byte(serial), renewal, now, sequence)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := st.ApplyFactoryBatchCreatedTx(ctx, tx, tenantA, store.FactoryBatch{ID: batchID, DelegationID: "delegation-1", Label: "lot",
			Quota: 1, BirthTTLSeconds: 3600, CreatedBy: "operator", CreatedAt: now}, 1); err != nil {
			return err
		}
		return st.ApplyFactoryBirthRecordedTx(ctx, tx, tenantA, store.FactoryBirth{BatchID: batchID, Serial: "birth-1", DeviceName: "sn-1.devices.test",
			Fingerprint: "birth-fp-1", CertificateDER: []byte("birth"), NotAfter: now.Add(time.Hour), RecordedAt: now}, 2)
	}); err != nil {
		t.Fatal(err)
	}
	current := func() store.FactoryBirth {
		t.Helper()
		birth, found, err := st.FactoryBirthBySerial(ctx, tenantA, batchID, "birth-1")
		if err != nil || !found {
			t.Fatalf("read the birth: found %v, err %v", found, err)
		}
		return birth
	}
	apply("csr-first", "op-1", false, 3)
	apply("csr-second", "op-attacker", false, 4)
	if got := current(); !got.Enrolled || got.OperationalSerial != "op-1" || got.CSRSHA256 != "csr-first" {
		t.Fatalf("a second first boot replaced the device's operational certificate: %+v", got)
	}
	apply("csr-first", "op-1", false, 5)
	apply("", "op-2", true, 6)
	if got := current(); got.OperationalSerial != "op-2" || got.Renewals != 1 || got.CSRSHA256 != "csr-first" {
		t.Fatalf("a renewal did not apply: %+v", got)
	}
}

// TestC0455RenewalAppliesOnlyToTheCertificateItReplaced: of two renewals that
// name the same current certificate, only the first applies; an event with no
// previous fingerprint (recorded before it existed) still applies.
func TestC0455RenewalAppliesOnlyToTheCertificateItReplaced(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	const batchID = "c0455c04-55c0-4455-8c04-55c0455c0456"
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := st.ApplyFactoryBatchCreatedTx(ctx, tx, tenantA, store.FactoryBatch{ID: batchID, DelegationID: "delegation-1", Label: "lot",
			Quota: 1, BirthTTLSeconds: 3600, CreatedBy: "operator", CreatedAt: now}, 1); err != nil {
			return err
		}
		return st.ApplyFactoryBirthRecordedTx(ctx, tx, tenantA, store.FactoryBirth{BatchID: batchID, Serial: "birth-1", DeviceName: "sn-1.devices.test",
			Fingerprint: "birth-fp-c0455-renewal", CertificateDER: []byte("birth"), NotAfter: now.Add(time.Hour), RecordedAt: now}, 2)
	}); err != nil {
		t.Fatal(err)
	}
	apply := func(csr, serial string, renewal bool, previous string, sequence uint64) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyFactoryDeviceEnrolledFromTx(ctx, tx, tenantA, batchID, "birth-1", csr, serial, "fp-c0455r-"+serial, []byte(serial), renewal, previous, now, sequence)
		}); err != nil {
			t.Fatal(err)
		}
	}
	serial := func() string {
		b, _, err := st.FactoryBirthBySerial(ctx, tenantA, batchID, "birth-1")
		if err != nil {
			t.Fatal(err)
		}
		return b.OperationalSerial
	}
	apply("csr", "op-1", false, "", 3)
	apply("", "op-2", true, "fp-c0455r-op-1", 4)
	apply("", "op-attacker", true, "fp-c0455r-op-1", 5)
	if got := serial(); got != "op-2" {
		t.Fatalf("a second renewal of the same certificate replaced the device's certificate: %s", got)
	}
	apply("", "op-3", true, "", 6)
	if got := serial(); got != "op-3" {
		t.Fatalf("a renewal event without a previous fingerprint did not apply: %s", got)
	}
}
