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

	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/store"
)

// C0173: a recording is bounded by its session, not by its gateway's pacing.

func TestRecordingUploadDeadlineAndLimitsC0173(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	session := store.PAMSession{StartedAt: start, ExpiresAt: start.Add(time.Hour)}
	if got := recordingUploadDeadline(session); !got.Equal(start.Add(time.Hour + recordingUploadGrace)) {
		t.Fatalf("deadline of a running session = %s", got)
	}
	revoked := start.Add(10 * time.Minute)
	session.RevocationRequestedAt = &revoked
	if got := recordingUploadDeadline(session); !got.Equal(revoked.Add(recordingUploadGrace)) {
		t.Fatalf("deadline of a revoked session = %s, want the grace after the revocation request", got)
	}
	ended := start.Add(5 * time.Minute)
	session.EndedAt = &ended
	if got := recordingUploadDeadline(session); !got.Equal(ended.Add(recordingUploadGrace)) {
		t.Fatalf("deadline of an ended session = %s, want the grace after its end", got)
	}
	limits := recordingLimitsFor(store.PAMSession{StartedAt: start, ExpiresAt: start.Add(time.Hour)})
	seconds := int64((time.Hour + recordingUploadGrace) / time.Second)
	if limits.bytes != seconds*recordingBytesPerSecond || limits.chunks != int(seconds*recordingChunksPerSecond) {
		t.Fatalf("limits of a one-hour session = %+v", limits)
	}
	if far := recordingLimitsFor(store.PAMSession{StartedAt: start, ExpiresAt: start.Add(1000 * time.Hour)}); far.chunks != recordingChunksCeiling {
		t.Fatalf("chunk ceiling of a very long session = %d, want %d", far.chunks, recordingChunksCeiling)
	}
	full := store.PAMRecording{Chunks: limits.chunks}
	if !recordingFull(full, store.PAMSession{StartedAt: start, ExpiresAt: start.Add(time.Hour)}) {
		t.Fatal("a recording at its chunk ceiling is not reported full")
	}
}

func TestRecordingStopsAtSessionEndAndCeilingC0173(t *testing.T) {
	db := newServerTestStore(t)
	ctx := context.Background()
	tenantID, sessionID, agentID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	start := time.Now().UTC().Truncate(time.Second)
	if err := db.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return db.ApplyPAMSessionStartedTx(ctx, tx, store.PAMSession{TenantID: tenantID, ID: sessionID, TargetType: "postgres",
			TargetID: "pg", Role: "readonly", Status: "active", Subject: "alice", RequestedBy: "alice", Reason: "c0173",
			IdempotencyKey: "c0173-" + sessionID, StartedAt: start, ExpiresAt: start.Add(time.Minute)})
	}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(accessgateway.SessionIntent{SessionID: sessionID, TargetID: "pg", TargetType: accessgateway.TargetPostgres,
		TicketDigest: strings.Repeat("0", 64), ExpiresAt: start.Add(time.Minute), RequiredAgentID: agentID, Record: true,
		CredentialRef: accessgateway.CredentialRef(sessionID)})
	if err != nil {
		t.Fatal(err)
	}
	var intent accessgateway.SessionIntent
	if err := json.Unmarshal(payload, &intent); err != nil {
		t.Fatal(err)
	}
	if err := accessgateway.ValidateSessionIntent(intent); err != nil {
		t.Fatal(err)
	}
	now := start
	service := &pamService{store: db, recordings: &pamRecordings{}, clock: func() time.Time { return now }}

	// An empty chunk that is not the final one adds nothing but rows.
	if _, err := service.storeRecordingChunk(ctx, tenantID, agentID, payload, 1, 0, nil, false); err == nil {
		t.Fatal("an empty non-final chunk was accepted")
	}
	// Past the session's end and the upload grace, nothing is taken: the
	// gateway is told to stop, however long it still holds the job.
	now = start.Add(time.Minute + recordingUploadGrace)
	stopped, err := service.storeRecordingChunk(ctx, tenantID, agentID, payload, 1, 0, []byte("late"), false)
	if err != nil || !stopped {
		t.Fatalf("chunk after the session's upload deadline: stopped=%v err=%v, want stopped", stopped, err)
	}
	var staged int
	if staged, err = db.CountPAMRecordingUploads(ctx, tenantID, sessionID); err != nil || staged != 0 {
		t.Fatalf("staged chunks after refused uploads = %d, %v", staged, err)
	}
}

func TestRecordingStagingRefusesPastCeilingC0173(t *testing.T) {
	db := newServerTestStore(t)
	ctx := context.Background()
	tenantID, sessionID, agentID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	sum := strings.Repeat("a", 64)
	now := time.Now().UTC()
	if err := db.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return db.ApplyPAMRecordingChunkStoredTx(ctx, tx, store.PAMRecordingChunk{TenantID: tenantID, SessionID: sessionID,
			Ord: 0, Attempt: 1, Seq: 0, ObjectRef: "recordings/first", SHA256: sum, SealedSHA256: sum,
			Chain: strings.Repeat("b", 64), Size: 100, StoredAt: now}, agentID, false)
	}); err != nil {
		t.Fatal(err)
	}
	service := &pamService{store: db}
	next := store.PAMRecordingUpload{TenantID: tenantID, SessionID: sessionID, GatewayAgentID: agentID, Ord: 1, Attempt: 1, Seq: 1,
		SHA256: strings.Repeat("c", 64), SealedSHA256: strings.Repeat("d", 64), Chain: strings.Repeat("e", 64), Size: 50,
		Sealed: []byte("sealed"), StagedAt: now}
	place := recordingPlace{ord: 1, chainHead: strings.Repeat("b", 64)}
	if err := service.stageRecordingChunk(ctx, next, place, recordingLimits{chunks: 1, bytes: 1 << 30}); !errors.Is(err, errRecordingClosed) {
		t.Fatalf("chunk past the chunk ceiling: %v, want the recording closed", err)
	}
	if err := service.stageRecordingChunk(ctx, next, place, recordingLimits{chunks: 10, bytes: 149}); !errors.Is(err, errRecordingClosed) {
		t.Fatalf("chunk past the byte ceiling: %v, want the recording closed", err)
	}

	// A chunk projected after the seal is not in the signed manifest and gets
	// no index row; the recording then takes nothing more.
	if err := db.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := db.ApplyPAMRecordingSealedTx(ctx, tx, store.PAMRecording{TenantID: tenantID, SessionID: sessionID, SealedAt: &now,
			ManifestRef: "m", ManifestSHA256: sum, ManifestSignature: "sig"}); err != nil {
			return err
		}
		return db.ApplyPAMRecordingChunkStoredTx(ctx, tx, store.PAMRecordingChunk{TenantID: tenantID, SessionID: sessionID,
			Ord: 1, Attempt: 1, Seq: 1, ObjectRef: "recordings/late", SHA256: sum, SealedSHA256: sum,
			Chain: strings.Repeat("f", 64), Size: 1, StoredAt: now}, agentID, false)
	}); err != nil {
		t.Fatal(err)
	}
	chunks, err := db.ListPAMRecordingChunks(ctx, tenantID, sessionID, 0, 0)
	if err != nil || len(chunks) != 1 {
		t.Fatalf("chunks after a post-seal projection = %d, %v; want the one sealed chunk", len(chunks), err)
	}
	if err := service.stageRecordingChunk(ctx, next, place, recordingLimits{chunks: 10, bytes: 1 << 30}); !errors.Is(err, errRecordingClosed) {
		t.Fatalf("chunk for a sealed recording: %v, want the recording closed", err)
	}
}
