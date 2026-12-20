// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestSwitchingRollbackCountPrivacy(t *testing.T) {
	const subject = "reviewer@example.test"
	const kind = projections.EventSwitchingWaveRolledBack
	const version = projections.SwitchingWaveWithdrawalVersion
	legacy := projections.SwitchingWaveRolledBack{WaveID: uuid.NewString(), Reason: "Requested by " + subject, RolledBackBy: subject}
	current := projections.SwitchingWaveRolledBackWithCount{SwitchingWaveRolledBack: legacy, Withdrawn: 2}
	for _, tc := range []struct {
		schema int
		value  any
		valid  bool
	}{
		{1, legacy, true}, {1, current, false}, {version, legacy, false}, {version, current, true},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		err = events.ValidateRegisteredEventPayload(events.Event{Type: kind, SchemaVersion: tc.schema, Data: raw})
		if (err == nil) != tc.valid {
			t.Fatalf("rollback v%d shape %T: %v", tc.schema, tc.value, err)
		}
	}
	raw, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	scrubbed, changed, err := events.PseudonymizeEventDataForSubject(raw, tenantA, subject, kind, version)
	if err != nil || !changed || bytes.Contains(scrubbed, []byte(subject)) {
		t.Fatalf("rollback actor retained: %v", err)
	}
	var after projections.SwitchingWaveRolledBackWithCount
	if err := json.Unmarshal(scrubbed, &after); err != nil || after.WaveID != current.WaveID || after.Withdrawn != 2 {
		t.Fatal("privacy rewrite altered rollback evidence")
	}
}

func TestSwitchingRollbackCountRebuild(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := t.Context()
	p := projections.New(s)
	add := func(event string, version int, payload any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{Type: event, TenantID: tenantA, SchemaVersion: version, Data: raw}); err != nil {
			t.Fatal(err)
		}
	}
	add("tenant.registered", 1, json.RawMessage(tenantRegistered("Renewal audit")))
	type fixture struct {
		id    string
		known bool
		count int
	}
	cases := []fixture{{uuid.NewString(), false, 0}, {uuid.NewString(), true, 0}, {uuid.NewString(), true, 3}}
	for _, tc := range cases {
		impID := uuid.NewString()
		add(projections.EventSwitchingImportStarted, 1, projections.SwitchingFileImportStarted{
			ID: impID, Name: "review", Format: "csv", PreviewDigest: "reviewed", RowsTotal: 1, Counts: map[string]int{"mapped": 1}, GapCounts: map[string]int{}, CreatedBy: "importer",
		})
		add(projections.EventSwitchingWaveCutOver, 1, projections.SwitchingWaveCutOver{
			WaveID: tc.id, ImportID: impID, Name: "move", PreviewDigest: "approved", CreatedBy: "operator",
			Rows: []store.SwitchingWaveRow{{Row: 1, IdentityID: uuid.NewString(), TargetID: uuid.NewString(), ImportedFingerprint: "recognized"}},
		})
		legacy := projections.SwitchingWaveRolledBack{WaveID: tc.id, Reason: "verified rollback", RolledBackBy: "operator"}
		if tc.known {
			add(projections.EventSwitchingWaveRolledBack, projections.SwitchingWaveWithdrawalVersion,
				projections.SwitchingWaveRolledBackWithCount{SwitchingWaveRolledBack: legacy, Withdrawn: tc.count})
		} else {
			add(projections.EventSwitchingWaveRolledBack, 1, legacy)
		}
	}
	check := func() {
		t.Helper()
		for _, tc := range cases {
			wave, err := s.GetSwitchingWave(ctx, tenantA, tc.id)
			if err != nil || wave.Status != "rolled_back" || (wave.Withdrawn != nil) != tc.known || tc.known && *wave.Withdrawn != tc.count {
				t.Fatalf("rollback evidence mismatch for known=%t count=%d: %v", tc.known, tc.count, err)
			}
			if _, err := s.GetSwitchingWave(ctx, tenantB, tc.id); !errors.Is(err, store.ErrSwitchingWaveNotFound) {
				t.Fatalf("another tenant lookup: %v", err)
			}
		}
	}
	if err := p.Project(ctx, log); err != nil {
		t.Fatal(err)
	}
	check()
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	check()
}
