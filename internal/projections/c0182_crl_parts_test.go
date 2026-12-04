// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// C0182: a CRL larger than one event is published as ordered parts and the
// read model serves it only when every part has landed.
func TestC0182LargeCRLIsPublishedInPartsAndRebuilds(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: embedded PostgreSQL + NATS")
	}
	ctx := context.Background()
	s := newStore(t)
	log := openLog(t)
	caID := "00000000-0000-0000-0000-00000000ca82"
	now := time.Now().UTC().Truncate(time.Second)
	appendJSONEvent(t, log, projections.EventTenantRegistered, tenantA, map[string]string{"name": "Acme"})

	der := bytes.Repeat([]byte{0x30, 0x82, 0x01, 0x7f}, (2*projections.CRLEventPartBytes+4096)/4)
	publish := func(number int64, body []byte, skip int) {
		t.Helper()
		payloads, err := projections.CRLPublishedPayloads(projections.CRLPublished{
			CAID: caID, Number: number, DER: body,
			ThisUpdate: now, NextUpdate: now.Add(24 * time.Hour), RevokedCount: 3,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(payloads) != 3 {
			t.Fatalf("payloads = %d, want 3 parts", len(payloads))
		}
		for i, payload := range payloads {
			if len(payload) > 1<<20/3 {
				t.Fatalf("part %d is %d bytes, too large to triple inside one event", i+1, len(payload))
			}
			if i+1 == skip {
				continue
			}
			if _, err := log.Append(ctx, events.Event{
				Type: projections.EventCRLPublished, TenantID: tenantA,
				SchemaVersion: projections.CRLPublishedEventSchemaVersion, Data: payload,
			}); err != nil {
				t.Fatalf("append CRL part %d: %v", i+1, err)
			}
		}
	}
	// Number 7 loses its middle part and must never be served; number 8 is whole.
	publish(7, append([]byte{0x01}, der...), 2)
	publish(8, der, 0)

	if err := projections.New(s).Rebuild(ctx, log); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	crl, found, err := s.LatestCRL(ctx, tenantA, caID)
	if err != nil {
		t.Fatalf("LatestCRL: %v", err)
	}
	if !found || crl.Number != 8 || !bytes.Equal(crl.DER, der) {
		t.Fatalf("rebuilt CRL number %d found=%v len=%d, want number 8 with the whole list", crl.Number, found, len(crl.DER))
	}
	var seven, staged int
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ca_crls WHERE tenant_id = $1 AND crl_number = 7`, tenantA).Scan(&seven); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM ca_crl_parts WHERE tenant_id = $1`, tenantA).Scan(&staged)
	}); err != nil {
		t.Fatal(err)
	}
	if seven != 0 || staged != 0 {
		t.Fatalf("incomplete CRL rows = %d, staged parts left = %d; want 0 and 0", seven, staged)
	}
}

// A list that fits one event keeps the single-event shape.
func TestC0182SmallCRLStaysOneEvent(t *testing.T) {
	payloads, err := projections.CRLPublishedPayloads(projections.CRLPublished{CAID: "ca", Number: 1, DER: []byte{0x30, 0x00}})
	if err != nil || len(payloads) != 1 || bytes.Contains(payloads[0], []byte("part_")) {
		t.Fatalf("payloads = %d err = %v, want one event without part fields", len(payloads), err)
	}
}
