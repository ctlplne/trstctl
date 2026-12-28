// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/accessconsole"
	"trstctl.com/trstctl/internal/accessdesktop"
	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pamholds"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	// recordingMaxChunk bounds one uploaded recording chunk.
	recordingMaxChunk = 1 << 20
	// recordingManifestArtifact is the signer-admitted manifest domain.
	recordingManifestArtifact = jose.ArtifactPAMRecordingManifest
	// Older stored manifests used this domain before signer-side admission.
	recordingManifestLegacyArtifact = "pam-session-recording-manifest"
	// recordingIdleSeal is how long a recording of an ended session may wait
	// for its gateway's final chunk before the control plane seals it.
	recordingIdleSeal = 2 * time.Minute
	// recordingUploadGrace is how long after its session ended a gateway may
	// still flush the recording's tail (C0173).
	recordingUploadGrace = 2 * time.Minute
	// recordingBytesPerSecond and recordingChunksPerSecond size a recording's
	// ceiling from its session's granted lifetime (C0173): a gateway's spool
	// of traffic per second, in 256 KiB chunks plus a quiet session's
	// half-second flushes. recordingChunksCeiling bounds the signed manifest.
	recordingBytesPerSecond  = 4 << 20
	recordingChunksPerSecond = 32
	recordingChunksCeiling   = 1 << 20
)

// pamRecordings stores gateway session recordings (A255): each chunk sealed
// for the tenant into the object store and chained, and a manifest signed by
// the deployment's audit key when the recording closes. It is nil — and
// sessions are not recorded — without an object store, tenant sealing and an
// audit signing key.
type pamRecordings struct {
	objects objectstore.Store
	access  tenantseal.Access
	legacy  seal.KeyWrapper
	signer  *jose.SigningKey
}

// recordingManifest is what a sealed recording's signature covers.
type recordingManifest struct {
	Scope          string                   `json:"scope,omitempty"`
	Kind           string                   `json:"kind"`
	TenantID       string                   `json:"tenant_id"`
	SessionID      string                   `json:"session_id"`
	GatewayAgentID string                   `json:"gateway_agent_id"`
	StartedAt      time.Time                `json:"started_at"`
	LastChunkAt    time.Time                `json:"last_chunk_at"`
	FinalReceived  bool                     `json:"final_received"`
	Chunks         []recordingManifestChunk `json:"chunks"`
	Bytes          int64                    `json:"bytes"`
	ChainHead      string                   `json:"chain_head"`
	SealedAt       time.Time                `json:"sealed_at"`
}

type recordingManifestChunk struct {
	Ord          int    `json:"ord"`
	Attempt      int    `json:"attempt"`
	Seq          int    `json:"seq"`
	ObjectRef    string `json:"object_ref"`
	SHA256       string `json:"sha256"`
	SealedSHA256 string `json:"sealed_sha256"`
	Size         int    `json:"size"`
}

var zeroChain = make([]byte, 32)

// recordingChain extends a recording's chain by one chunk's digest.
func recordingChain(prev string, sum []byte) (string, error) {
	p := zeroChain
	if prev != "" {
		var err error
		if p, err = hex.DecodeString(prev); err != nil || len(p) != 32 {
			return "", errors.New("recording chain head is malformed")
		}
	}
	return hex.EncodeToString(crypto.SHA256Sum(append(append([]byte(nil), p...), sum...))), nil
}

// recordingAAD binds a sealed chunk to its tenant, session, place and
// plaintext digest: a chunk moved, swapped or replaced does not open.
func recordingAAD(tenantID, sessionID string, ord int, sum string) []byte {
	return []byte("trstctl/pam-recording/v1\x00" + tenantID + "\x00" + sessionID + "\x00" + strconv.Itoa(ord) + "\x00" + sum)
}

// UploadSessionRecording takes one chunk of a held session's recording
// (A255) from the gateway holding its job at that attempt.
func (a *agentService) UploadSessionRecording(ctx context.Context, req *transport.UploadSessionRecordingRequest) (*transport.UploadSessionRecordingResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if a.store == nil || a.storeRecordingChunk == nil {
		return nil, status.Error(codes.FailedPrecondition, "session recordings are not stored by this control plane")
	}
	if !agentHasRole(info.Roles, "gateway") {
		return nil, status.Error(codes.PermissionDenied, "session recordings come only from gateway-role agents")
	}
	if req == nil || req.JobID <= 0 || req.Attempt <= 0 || req.Seq < 0 || len(req.Chunk) > recordingMaxChunk {
		return nil, status.Error(codes.InvalidArgument, "job_id, attempt, seq and a chunk of at most 1 MiB are required")
	}
	if scoped, ok := agentJobRequest(info.TenantID, req, func(r *transport.UploadSessionRecordingRequest) *int64 { return &r.JobID }); ok {
		req = scoped
	} else {
		return nil, status.Error(codes.InvalidArgument, "job_id is not one this control plane handed to an agent of this tenant")
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	job, held, err := a.store.GetGatewayJobForRecording(ctx, info.TenantID, agentID, req.JobID, req.Attempt, relay.KindAccessGatewayADDesktopSession, relay.KindAccessGatewayDesktopSession, relay.KindAccessGatewaySession, relay.KindAccessGatewayRulesSession, relay.KindAccessGatewaySSHRulesSession, relay.KindAccessGatewayMySQLRulesSession, relay.KindAccessGatewayRedisRulesSession, relay.KindAccessGatewayMongoRulesSession, relay.KindAccessGatewayClickHouseRulesSession, relay.KindAccessGatewayNetDeviceSession, relay.KindAccessGatewayNetDeviceRulesSession, relay.KindAccessGatewayWebSession)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load job: %v", err)
	}
	if !held || job.RequiredAgentID != agentID {
		return &transport.UploadSessionRecordingResponse{Stopped: true}, nil
	}
	stopped, err := a.storeRecordingChunk(ctx, info.TenantID, agentID, job.Payload, req.Attempt, req.Seq, req.Chunk, req.Final)
	if errors.Is(err, errRecordingBackpressure) {
		// A278: the session has too much waiting for the object store; the
		// gateway keeps the chunk and retries.
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	}
	if err != nil {
		return nil, recordingUploadStatus(err)
	}
	return &transport.UploadSessionRecordingResponse{Accepted: !stopped, Stopped: stopped}, nil
}

// UploadSessionRecording on the bulkhead wrapper dispatches into the
// agent-channel pool.
func (b *bulkheadedAgentService) UploadSessionRecording(ctx context.Context, req *transport.UploadSessionRecordingRequest) (*transport.UploadSessionRecordingResponse, error) {
	return runAgentBulkhead(ctx, b.pool, "upload_session_recording", b.metrics, func(ctx context.Context) (*transport.UploadSessionRecordingResponse, error) {
		return b.next.UploadSessionRecording(ctx, req)
	})
}

// storeRecordingChunk seals and stores one chunk and records it. Chunks of an
// attempt arrive in order from seq 0; a retried chunk is accepted again
// unchanged, a different one in its place is refused. It reports stopped once
// the recording is sealed.
func (s *pamService) storeRecordingChunk(ctx context.Context, tenantID, agentID string, payload []byte, attempt, seq int, chunk []byte, final bool) (bool, error) {
	if s.recordings == nil {
		return true, nil
	}
	var intent accessgateway.SessionIntent
	if err := json.Unmarshal(payload, &intent); err != nil || accessgateway.ValidateSessionIntent(intent) != nil ||
		intent.RequiredAgentID != agentID || !intent.Record {
		return false, recordingRefusal{errors.New("the job is not a recorded gateway session of this agent's")}
	}
	sessionID := intent.SessionID
	// C0173: the job stays this gateway's after a recall or a lapsed claim so
	// it can flush the session's tail, so the session itself bounds the
	// recording: nothing is taken once it is past its end by the upload grace.
	session, err := s.store.GetPAMSession(ctx, tenantID, sessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !s.clock().Before(recordingUploadDeadline(session)) {
		return true, nil
	}
	if len(chunk) == 0 && !final {
		return false, recordingRefusal{errors.New("an empty recording chunk is accepted only as the final one")}
	}
	// A278: the chunk is sealed and staged with its outbox entry; it is
	// stored in the object store after this returns.
	err = s.acceptRecordingChunk(ctx, tenantID, sessionID, agentID, attempt, seq, chunk, final, recordingLimitsFor(session))
	if errors.Is(err, errRecordingClosed) {
		return true, nil
	}
	return false, err
}

// recordingLimits is the most one recording may hold.
type recordingLimits struct {
	chunks int
	bytes  int64
}

// recordingLimitsFor sizes a recording's ceiling from its session's granted
// lifetime: what a gateway can send at the sustained rate, plus the grace.
func recordingLimitsFor(session store.PAMSession) recordingLimits {
	life := session.ExpiresAt.Sub(session.StartedAt) + recordingUploadGrace
	if life < time.Minute {
		life = time.Minute
	}
	seconds := int64(life / time.Second)
	return recordingLimits{chunks: int(min(seconds*recordingChunksPerSecond, recordingChunksCeiling)), bytes: seconds * recordingBytesPerSecond}
}

// recordingUploadDeadline is when a session's recording stops taking chunks:
// the upload grace after the session expired, ended or was asked revoked,
// whichever came first.
func recordingUploadDeadline(session store.PAMSession) time.Time {
	end := session.ExpiresAt
	for _, t := range []*time.Time{session.EndedAt, session.RevocationRequestedAt} {
		if t != nil && t.Before(end) {
			end = *t
		}
	}
	return end.Add(recordingUploadGrace)
}

// recordingFull reports whether a recording reached its session's ceiling.
func recordingFull(rec store.PAMRecording, session store.PAMSession) bool {
	limits := recordingLimitsFor(session)
	return rec.Chunks >= limits.chunks || rec.Bytes+recordingMaxChunk > limits.bytes
}

// sealRecording closes a recording with a manifest signed by the audit key:
// every chunk's place, digests and object, and the chain head.
func (s *pamService) sealRecording(ctx context.Context, tenantID, sessionID string) error {
	if s.recordings == nil {
		return nil
	}
	// A278: chunks still waiting for the object store are part of the
	// recording; the upload that stores the last of them seals it.
	if staged, err := s.store.HasPAMRecordingUploads(ctx, tenantID, sessionID); err != nil || staged {
		return err
	}
	rec, err := s.store.GetPAMRecording(ctx, tenantID, sessionID)
	if err != nil || rec.Status == "sealed" {
		return err
	}
	chunks, err := s.allRecordingChunks(ctx, tenantID, sessionID)
	if err != nil {
		return err
	}
	scope, err := s.recordingScope(ctx, tenantID, sessionID)
	if err != nil {
		return err
	}

	manifest := recordingManifest{Scope: scope, Kind: "trstctl.pam.session.recording.v1", TenantID: tenantID, SessionID: sessionID,
		GatewayAgentID: rec.GatewayAgentID, StartedAt: rec.StartedAt.UTC(), LastChunkAt: rec.LastChunkAt.UTC(),
		FinalReceived: rec.FinalReceived, Bytes: rec.Bytes, ChainHead: rec.ChainHead, SealedAt: s.clock().UTC().Truncate(time.Second)}
	for _, c := range chunks {
		manifest.Chunks = append(manifest.Chunks, recordingManifestChunk{Ord: c.Ord, Attempt: c.Attempt, Seq: c.Seq,
			ObjectRef: c.ObjectRef, SHA256: c.SHA256, SealedSHA256: c.SealedSHA256, Size: c.Size})
	}
	view, err := objectstore.ForTenant(ctx, s.recordings.objects, tenantID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	ref, err := view.Create(ctx, "recordings/"+sessionID+"/manifest.json", bytes.NewReader(body), int64(len(body)), crypto.SHA256Sum(body))
	if errors.Is(err, objectstore.ErrExists) {
		// C0503: an earlier attempt wrote the manifest and did not append the
		// sealed event. Adopt the stored body when it describes exactly this
		// recording, then finish the seal from it.
		var stored bytes.Buffer
		if _, getErr := view.Get(ctx, "recordings/"+sessionID+"/manifest.json", &stored, 16<<20); getErr != nil {
			return getErr
		}
		body, manifest, err = adoptStoredRecordingManifest(stored.Bytes(), manifest)
	}
	if err != nil {
		return err
	}
	signature, err := s.recordings.signer.SignArtifact(recordingManifestArtifact, body)
	if err != nil {
		return fmt.Errorf("sign the recording manifest: %w", err)
	}
	finalReceived := rec.FinalReceived
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("pam-recording-sealed\x00"+tenantID+"\x00"+sessionID)).String()
	return s.appendDeterministic(ctx, tenantID, eventID, projections.EventPAMRecordingSealed, projections.PAMRecordingSealed{
		ID: sessionID, ManifestRef: ref, ManifestSHA256: hex.EncodeToString(crypto.SHA256Sum(body)),
		ManifestSignature: signature, SealedAt: manifest.SealedAt, FinalReceived: &finalReceived})
}

// allRecordingChunks lists every chunk of a recording, a page at a time: the
// store returns at most 10,000 rows a call, and a manifest or a deletion that
// stopped there would not cover the recording (C0173).
func (s *pamService) allRecordingChunks(ctx context.Context, tenantID, sessionID string) ([]store.PAMRecordingChunk, error) {
	var out []store.PAMRecordingChunk
	for {
		page, err := s.store.ListPAMRecordingChunks(ctx, tenantID, sessionID, len(out), 10000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 10000 {
			return out, nil
		}
	}
}

// sealIdleRecordings seals the recordings of ended sessions whose gateway
// sent no final chunk (it lost the control plane or the session was cut off),
// once nothing has arrived for recordingIdleSeal.
func (s *pamService) sealIdleRecordings(ctx context.Context) {
	if s.recordings == nil {
		return
	}
	now := s.clock().UTC()
	open, err := s.store.ListOpenPAMRecordingsSkipping(ctx, now.Add(-recordingIdleSeal), 200, s.sealBackoff.skipping(now))
	if err != nil {
		slog.Warn("PAM idle recording seal: listing open recordings failed", "error", err)
		return
	}
	for _, rec := range open {
		session, err := s.store.GetPAMSession(ctx, rec.TenantID, rec.SessionID)
		if err != nil || session.Status == "active" && s.clock().UTC().Before(session.ExpiresAt) && !recordingFull(rec, session) {
			continue
		}
		// C0503: a seal that fails is logged, with ids only, and the next
		// row still gets its turn.
		if err := s.sealRecording(ctx, rec.TenantID, rec.SessionID); err != nil {
			slog.Warn("PAM idle recording seal failed", "tenant_id", rec.TenantID, "session_id", rec.SessionID, "error", err)
			s.sealBackoff.fail(rec.SessionID, now)
		} else {
			s.sealBackoff.ok(rec.SessionID)
		}
	}
}

// sealBackoffFor is how long the idle worker leaves a recording alone after
// its seal failed, and sealBackoffMax bounds how many it remembers (C0503).
const (
	sealBackoffFor = 10 * time.Minute
	sealBackoffMax = 1000
)

// sealBackoff remembers recordings whose idle seal failed, so the worker
// pages past them instead of retrying the same head of the list every pass.
type sealBackoff struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (b *sealBackoff) fail(sessionID string, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.until == nil {
		b.until = map[string]time.Time{}
	}
	if len(b.until) >= sealBackoffMax {
		for id, t := range b.until {
			if !now.Before(t) {
				delete(b.until, id)
			}
		}
		if len(b.until) >= sealBackoffMax {
			return
		}
	}
	b.until[sessionID] = now.Add(sealBackoffFor)
}

func (b *sealBackoff) ok(sessionID string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	delete(b.until, sessionID)
	b.mu.Unlock()
}

// skipping returns the sessions still backing off and forgets the rest.
func (b *sealBackoff) skipping(now time.Time) []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.until))
	for id, t := range b.until {
		if now.Before(t) {
			out = append(out, id)
		} else {
			delete(b.until, id)
		}
	}
	return out
}

// recordingStoreBusy turns the object store's busy refusal into the retryable
// datastore-busy error the API answers as 503, so a verify or playback
// request that hit the in-flight bound is never reported as a missing chunk
// (N0210). It returns nil for any other error.
func recordingStoreBusy(err error) error {
	if !errors.Is(err, objectstore.ErrBusy) {
		return nil
	}
	return fmt.Errorf("the object store is busy; retry the request: %w", errors.Join(store.ErrDatastoreBusy, err))
}

// RecordingVerification is what verifying a sealed recording found.
type RecordingVerification struct {
	Scope    string   `json:"scope,omitempty"`
	Verified bool     `json:"verified"`
	Chunks   int      `json:"chunks"`
	Problems []string `json:"problems,omitempty"`
}

// verifyRecording checks a sealed recording end to end: the manifest is the
// one the audit key signed, every chunk object is there, unmodified and in
// its place (its seal opens only there), its plaintext matches its digest,
// and the chain over the digests reaches the manifest's head.
func (s *pamService) verifyRecording(ctx context.Context, tenantID, sessionID string) (RecordingVerification, error) {
	if s.recordings == nil {
		return RecordingVerification{}, errors.New("session recordings are not stored by this control plane")
	}
	rec, err := s.store.GetPAMRecording(ctx, tenantID, sessionID)
	if err != nil {
		return RecordingVerification{}, err
	}
	out := RecordingVerification{}
	problem := func(format string, args ...any) { out.Problems = append(out.Problems, fmt.Sprintf(format, args...)) }
	if rec.Status != "sealed" {
		problem("the recording is not sealed yet")
		return out, nil
	}
	view, err := objectstore.ForTenant(ctx, s.recordings.objects, tenantID)
	if err != nil {
		return RecordingVerification{}, err
	}
	var body bytes.Buffer
	if _, err := view.Get(ctx, recordingRel(view, rec.ManifestRef), &body, 64<<20); errors.Is(err, objectstore.ErrDigest) {
		problem("the manifest object differs from the one recorded")
		return out, nil
	} else if busy := recordingStoreBusy(err); busy != nil {
		return RecordingVerification{}, busy
	} else if err != nil {
		problem("the manifest object cannot be read")
		return out, nil
	}
	if hex.EncodeToString(crypto.SHA256Sum(body.Bytes())) != rec.ManifestSHA256 {
		problem("the manifest object differs from the one recorded")
	}
	signed, err := s.recordings.signer.JWKS().VerifyArtifact(rec.ManifestSignature, recordingManifestArtifact)
	if err != nil {
		signed, err = s.recordings.signer.JWKS().VerifyArtifact(rec.ManifestSignature, recordingManifestLegacyArtifact)
	}
	if err != nil || !bytes.Equal(signed, body.Bytes()) {
		problem("the manifest signature does not verify")
	}
	var manifest recordingManifest
	if err := json.Unmarshal(signed, &manifest); err != nil || manifest.SessionID != sessionID || manifest.TenantID != tenantID {
		problem("the signed manifest is not this session's")
		return out, nil
	}
	expectedScope, err := s.recordingScope(ctx, tenantID, sessionID)
	if err != nil {
		return RecordingVerification{}, err
	}
	out.Scope = expectedScope
	if manifest.Kind != "trstctl.pam.session.recording.v1" || manifest.Scope != expectedScope {
		problem("the signed recording scope does not match this session")
		return out, nil
	}
	if !manifest.FinalReceived {
		problem("the signed recording has no final chunk; session activity may be missing")
	}
	if manifest.FinalReceived != rec.FinalReceived {
		problem("the signed final-chunk status differs from the recording index")
	}
	indexed := make([]store.PAMRecordingChunk, 0, len(manifest.Chunks))
	for from := 0; len(indexed) <= len(manifest.Chunks); {
		page, err := s.store.ListPAMRecordingChunks(ctx, tenantID, sessionID, from, 1000)
		if err != nil {
			return RecordingVerification{}, err
		}
		if len(page) == 0 {
			break
		}
		indexed = append(indexed, page...)
		if page[len(page)-1].Ord < from {
			problem("the recording index order is invalid")
			break
		}
		from = page[len(page)-1].Ord + 1
	}
	if len(indexed) != len(manifest.Chunks) {
		problem("the recording index differs from the signed manifest")
	}

	chain := ""
	for i, c := range manifest.Chunks {
		if c.Ord != i {
			problem("chunk %d is out of place in the manifest", i)
			continue
		}
		if i >= len(indexed) || indexed[i].Ord != c.Ord || indexed[i].ObjectRef != c.ObjectRef ||
			indexed[i].SHA256 != c.SHA256 || indexed[i].SealedSHA256 != c.SealedSHA256 {
			problem("chunk %d index differs from the signed manifest", i)
			continue
		}
		var sealed bytes.Buffer
		if _, err := view.Get(ctx, recordingRel(view, c.ObjectRef), &sealed, recordingMaxChunk*2); errors.Is(err, objectstore.ErrDigest) {
			// The store's own digest check refuses an altered object.
			problem("chunk %d was modified", i)
			continue
		} else if busy := recordingStoreBusy(err); busy != nil {
			return RecordingVerification{}, busy
		} else if err != nil {
			problem("chunk %d is missing", i)
			continue
		}
		if hex.EncodeToString(crypto.SHA256Sum(sealed.Bytes())) != c.SealedSHA256 {
			problem("chunk %d was modified", i)
			continue
		}
		if _, err := s.openRecordingChunk(ctx, tenantID, sessionID, indexed[i], sealed.Bytes()); err != nil {
			problem("chunk %d does not open in its place", i)
			continue
		}
		raw, _ := hex.DecodeString(c.SHA256)
		if chain, err = recordingChain(chain, raw); err != nil {
			problem("chunk %d breaks the chain", i)
		}
		out.Chunks++
	}
	if chain != manifest.ChainHead {
		problem("the chain over the chunks does not reach the manifest's head")
	}
	out.Verified = len(out.Problems) == 0
	return out, nil
}

// recordingRel turns a stored object reference back into its path under the
// tenant's prefix.
func recordingRel(view objectstore.Tenant, ref string) string {
	if p := view.Prefix(); len(ref) > len(p) && ref[:len(p)] == p {
		return ref[len(p):]
	}
	return ref
}

// recordingCurrentContainer keeps the signed object immutable. The index's
// small header carries only the current key wrap; the original object digest
// must match before its encrypted payload is combined with that header.
func recordingCurrentContainer(c store.PAMRecordingChunk, original []byte) ([]byte, error) {
	if crypto.SHA256Hex(original) != c.SealedSHA256 {
		return nil, objectstore.ErrDigest
	}
	if len(c.RewrapHeader) == 0 {
		return original, nil
	}
	return seal.ApplyContainerHeader(original, c.RewrapHeader)
}

func (s *pamService) openRecordingChunk(ctx context.Context, tenantID, sessionID string,
	c store.PAMRecordingChunk, original []byte) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		current, err := recordingCurrentContainer(c, original)
		if err != nil {
			return nil, err
		}
		plain, err := openTenantValue(ctx, s.recordings.access, s.recordings.legacy, tenantID,
			current, recordingAAD(tenantID, sessionID, c.Ord, c.SHA256))
		if err == nil && crypto.SHA256Hex(plain) == c.SHA256 {
			return plain, nil
		}
		clear(plain)
		if attempt == 0 {
			// A key rotation may have committed between the index read and
			// the cipher lease. Retry only when the same signed object has a
			// newer wrap header; a changed digest/place stays a hard failure.
			fresh, readErr := s.store.ListPAMRecordingChunks(ctx, tenantID, sessionID, c.Ord, 1)
			if readErr == nil && len(fresh) == 1 && fresh[0].Ord == c.Ord &&
				fresh[0].ObjectRef == c.ObjectRef && fresh[0].SealedSHA256 == c.SealedSHA256 &&
				fresh[0].SHA256 == c.SHA256 && !bytes.Equal(fresh[0].RewrapHeader, c.RewrapHeader) {
				c = fresh[0]
				continue
			}
		}
		return nil, errors.New("recording chunk does not open in its signed place")
	}
	return nil, errors.New("recording chunk does not open in its signed place")
}

// appendDeterministic appends an event with a derived ID and projects it; a
// retry finds the same event, and a different payload under the ID conflicts.
func (s *pamService) appendDeterministic(ctx context.Context, tenantID, id, eventType string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	e, err := s.log.Append(ctx, events.Event{ID: id, Type: eventType, TenantID: tenantID, Data: data})
	if err != nil {
		return err
	}
	if e.Type != eventType || e.TenantID != tenantID || !bytes.Equal(e.Data, data) {
		return orchestrator.ErrIdempotencyConflict
	}
	return s.projector.Apply(ctx, e)
}

// pamStoreRecordingChunk is the agent channel's hook into PAM, nil when PAM
// is not served.
func (s *Server) pamStoreRecordingChunk() func(ctx context.Context, tenantID, agentID string, payload []byte, attempt, seq int, chunk []byte, final bool) (bool, error) {
	if s.pam == nil {
		return nil
	}
	return s.pam.storeRecordingChunk
}

// GetPAMRecording serves a session's recording index (A255).
func (s *Server) GetPAMRecording(ctx context.Context, tenantID, sessionID string) (api.PAMRecording, error) {
	if err := s.recordingReadable(ctx, tenantID, sessionID); err != nil {
		return api.PAMRecording{}, err
	}
	if _, err := uuid.Parse(sessionID); err != nil {
		return api.PAMRecording{}, pgx.ErrNoRows
	}
	rec, err := s.store.GetPAMRecording(ctx, tenantID, sessionID)
	if errors.Is(err, store.ErrPAMRecordingNotFound) {
		return api.PAMRecording{}, pgx.ErrNoRows
	}
	if err != nil {
		return api.PAMRecording{}, err
	}
	scope, err := s.pam.recordingScope(ctx, tenantID, sessionID)
	if err != nil {
		return api.PAMRecording{}, err
	}

	pending, err := s.store.CountPAMRecordingUploads(ctx, tenantID, sessionID)
	if err != nil {
		return api.PAMRecording{}, err
	}
	return api.PAMRecording{Scope: scope, SessionID: rec.SessionID, Status: rec.Status, Chunks: rec.Chunks, Bytes: rec.Bytes,
		StartedAt: rec.StartedAt, LastChunkAt: rec.LastChunkAt, SealedAt: rec.SealedAt, FinalReceived: rec.FinalReceived,
		ChainHead: rec.ChainHead, ManifestSHA256: rec.ManifestSHA256, PendingChunks: pending,
		LegalHold: rec.LegalHold, LegalHoldReason: rec.LegalHoldReason, DeletedAt: rec.DeletedAt}, nil
}

// VerifyPAMRecording checks a sealed recording against its signed manifest.
func (s *Server) VerifyPAMRecording(ctx context.Context, tenantID, sessionID string) (api.PAMRecordingVerification, error) {
	if err := s.recordingReadable(ctx, tenantID, sessionID); err != nil {
		return api.PAMRecordingVerification{}, err
	}
	if _, err := uuid.Parse(sessionID); err != nil {
		return api.PAMRecordingVerification{}, pgx.ErrNoRows
	}
	v, err := s.pam.verifyRecording(ctx, tenantID, sessionID)
	if errors.Is(err, store.ErrPAMRecordingNotFound) {
		return api.PAMRecordingVerification{}, pgx.ErrNoRows
	}
	if err != nil {
		return api.PAMRecordingVerification{}, err
	}
	return api.PAMRecordingVerification{Scope: v.Scope, Verified: v.Verified, Chunks: v.Chunks, Problems: v.Problems}, nil
}

// recordGatewaySessionEnded records the gateway's own report that it ended a
// session (A255) — at its deadline, or recalled by a revocation or
// termination — and seals the session's recording if its final chunk never
// arrived.
func (s *pamService) recordGatewaySessionEnded(ctx context.Context, tenantID string, payload []byte, detail string, attempt int) error {
	var intent accessgateway.SessionIntent
	var report accessgateway.SessionReport
	if json.Unmarshal(payload, &intent) != nil || json.Unmarshal([]byte(detail), &report) != nil || report.SessionID != intent.SessionID {
		return errors.New("gateway session report does not match its job")
	}
	if report.Ended != "deadline" && report.Ended != "recalled" {
		return nil
	}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("pam-gateway-ended\x00"+tenantID+"\x00"+intent.SessionID+"\x00"+strconv.Itoa(attempt))).String()
	if err := s.appendOnce(ctx, tenantID, eventID, projections.EventPAMSessionGatewayEnded, projections.PAMSessionGatewayEnded{
		ID: intent.SessionID, Ended: report.Ended, Connections: report.Connections, Attempt: attempt,
		EndedAt: s.clock().UTC().Truncate(time.Millisecond)}); err != nil {
		return err
	}
	return s.sealFinishedRecording(ctx, tenantID, intent.SessionID)
}

// Check after the gateway end or upload deletion has committed. Whichever
// happens last can observe both facts, even when different replicas handled them.
func (s *pamService) sealFinishedRecording(ctx context.Context, tenantID, sessionID string) error {
	if s.recordings == nil {
		return nil
	}
	reported, err := s.store.PAMRecordingClosureReported(ctx, tenantID, sessionID)
	if err != nil || !reported {
		return err
	}
	return s.sealRecording(ctx, tenantID, sessionID)
}

// pamRecordGatewaySessionEnded is the agent channel's hook into PAM, nil when
// PAM is not served.
func (s *Server) pamRecordGatewaySessionEnded() func(ctx context.Context, tenantID string, payload []byte, detail string, attempt int) error {
	if s.pam == nil {
		return nil
	}
	return s.pam.recordGatewaySessionEnded
}

// appendOnce records a fact once under a derived ID: a retry whose payload
// carries a later time finds the first record and keeps it.
func (s *pamService) appendOnce(ctx context.Context, tenantID, id, eventType string, payload any) error {
	if existing, found, err := s.log.EventByID(ctx, id); err != nil {
		return err
	} else if found {
		if existing.Type != eventType || existing.TenantID != tenantID {
			return orchestrator.ErrIdempotencyConflict
		}
		return s.projector.Apply(ctx, existing)
	}
	return s.appendDeterministic(ctx, tenantID, id, eventType, payload)
}

// recordingReadLimit bounds the frames one read returns; recordingExportLimit
// the plaintext one export returns (read a longer recording by pages).
const (
	recordingReadLimit   = 8 << 20
	recordingExportLimit = 64 << 20
	recordingMaxWait     = 25 * time.Second
)

// recordingFrames opens chunks from fromOrd, at most limit, and returns
// their frames (each a JSON line as the gateway wrote it) and the next place.
func (s *pamService) recordingFrames(ctx context.Context, tenantID, sessionID string, fromOrd, limit, maxBytes int) ([]json.RawMessage, int, error) {
	chunks, err := s.store.ListPAMRecordingChunks(ctx, tenantID, sessionID, fromOrd, limit)
	if err != nil {
		return nil, fromOrd, err
	}
	view, err := objectstore.ForTenant(ctx, s.recordings.objects, tenantID)
	if err != nil {
		return nil, fromOrd, err
	}
	var frames []json.RawMessage
	next, total := fromOrd, 0
	for _, c := range chunks {
		if total+c.Size > maxBytes && len(frames) > 0 {
			break
		}
		var sealed bytes.Buffer
		if _, err := view.Get(ctx, recordingRel(view, c.ObjectRef), &sealed, recordingMaxChunk*2); err != nil {
			if busy := recordingStoreBusy(err); busy != nil {
				return nil, next, busy
			}
			return nil, next, fmt.Errorf("recording chunk %d cannot be read: %w", c.Ord, err)
		}
		plain, err := s.openRecordingChunk(ctx, tenantID, sessionID, c, sealed.Bytes())
		if err != nil {
			return nil, next, fmt.Errorf("recording chunk %d does not open in its place", c.Ord)
		}
		for _, line := range bytes.Split(plain, []byte("\n")) {
			if len(line) > 0 {
				frames = append(frames, json.RawMessage(append([]byte(nil), line...)))
			}
		}
		total += c.Size
		next = c.Ord + 1
	}
	return frames, next, nil
}

// recordRead records who read which recording, and how (A255).
func (s *pamService) recordRead(ctx context.Context, tenantID, sessionID, actor, mode string) error {
	return s.appendDeterministic(ctx, tenantID, uuid.NewString(), projections.EventPAMRecordingRead,
		projections.PAMRecordingRead{ID: sessionID, Actor: actor, Mode: mode, At: s.clock().UTC().Truncate(time.Millisecond)})
}

func (s *Server) pamRecordingFor(ctx context.Context, tenantID, sessionID string) (store.PAMRecording, error) {
	if err := s.recordingReadable(ctx, tenantID, sessionID); err != nil {
		return store.PAMRecording{}, err
	}
	if _, err := uuid.Parse(sessionID); err != nil {
		return store.PAMRecording{}, pgx.ErrNoRows
	}
	rec, err := s.store.GetPAMRecording(ctx, tenantID, sessionID)
	if errors.Is(err, store.ErrPAMRecordingNotFound) {
		return store.PAMRecording{}, pgx.ErrNoRows
	}
	return rec, err
}

// pamRecordingOrPending is a session's recording, or — for a gateway session
// whose first chunk has not arrived — an empty recording still being made, so
// a watch can start with the session.
func (s *Server) pamRecordingOrPending(ctx context.Context, tenantID, sessionID string) (store.PAMRecording, error) {
	rec, err := s.pamRecordingFor(ctx, tenantID, sessionID)
	if !errors.Is(err, pgx.ErrNoRows) {
		return rec, err
	}
	session, serr := s.store.GetPAMSession(ctx, tenantID, sessionID)
	if serr != nil || session.Delivery != "gateway" {
		return store.PAMRecording{}, err
	}
	return store.PAMRecording{TenantID: tenantID, SessionID: sessionID, Status: "recording"}, nil
}

// ReadPAMRecordingFrames plays back a recording from chunk from (A255). With
// wait, a read that would return nothing waits up to that long for the next
// chunk of a recording still being made, which is how a session is watched
// live. Every read is recorded.
func (s *Server) ReadPAMRecordingFrames(ctx context.Context, tenantID, sessionID, actor string, from, limit int, wait time.Duration) (api.PAMRecordingFrames, error) {
	rec, err := s.pamRecordingOrPending(ctx, tenantID, sessionID)
	if err != nil {
		return api.PAMRecordingFrames{}, err
	}
	if rec.Status == "deleted" {
		return api.PAMRecordingFrames{}, fmt.Errorf("%w: the recording was deleted by retention", api.ErrPAMTerminal)
	}
	if from < 0 {
		from = 0
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	if err := s.pam.recordRead(ctx, tenantID, sessionID, actor, "frames"); err != nil {
		return api.PAMRecordingFrames{}, err
	}
	wait = min(max(wait, 0), recordingMaxWait)
	deadline := time.Now().Add(wait)
	for {
		frames, next, err := s.pam.recordingFrames(ctx, tenantID, sessionID, from, limit, recordingReadLimit)
		if err != nil {
			return api.PAMRecordingFrames{}, err
		}
		if len(frames) > 0 || rec.Status != "recording" || !time.Now().Before(deadline) {
			return api.PAMRecordingFrames{SessionID: sessionID, Status: rec.Status, Next: next, Frames: frames}, nil
		}
		select {
		case <-ctx.Done():
			return api.PAMRecordingFrames{}, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		if rec, err = s.pamRecordingOrPending(ctx, tenantID, sessionID); err != nil {
			return api.PAMRecordingFrames{}, err
		}
	}
}

// ReadPAMRecordingIndex returns a recording's index entries, only those whose
// kind or text contains query when it is set (A269). The read is recorded.
func (s *Server) ReadPAMRecordingIndex(ctx context.Context, tenantID, sessionID, actor, query string, limit int) (api.PAMRecordingIndex, error) {
	rec, err := s.pamRecordingOrPending(ctx, tenantID, sessionID)
	if err != nil {
		return api.PAMRecordingIndex{}, err
	}
	if rec.Status == "deleted" {
		return api.PAMRecordingIndex{}, fmt.Errorf("%w: the recording was deleted by retention", api.ErrPAMTerminal)
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	if err := s.pam.recordRead(ctx, tenantID, sessionID, actor, "index"); err != nil {
		return api.PAMRecordingIndex{}, err
	}
	items := []api.PAMRecordingIndexEntry{}
	for from := 0; len(items) < limit; {
		frames, next, err := s.pam.recordingFrames(ctx, tenantID, sessionID, from, 50, recordingReadLimit)
		if err != nil {
			return api.PAMRecordingIndex{}, err
		}
		items = recordingIndexEntries(frames, query, items, limit)
		if next == from {
			break
		}
		from = next
	}
	return api.PAMRecordingIndex{SessionID: sessionID, Status: rec.Status, Items: items}, nil
}

// recordingIndexEntries appends a recording's index frames to out, up to
// limit: only those whose kind or text contains query, case-insensitively.
func recordingIndexEntries(frames []json.RawMessage, query string, out []api.PAMRecordingIndexEntry, limit int) []api.PAMRecordingIndexEntry {
	query = strings.ToLower(strings.TrimSpace(query))
	for _, raw := range frames {
		if len(out) >= limit {
			break
		}
		var f struct {
			T     int64  `json:"t"`
			Conn  int    `json:"c"`
			Event string `json:"e"`
			Kind  string `json:"kind"`
			Text  string `json:"v"`
		}
		if json.Unmarshal(raw, &f) != nil || f.Event != "index" || f.Kind == "" {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(f.Kind+" "+f.Text), query) {
			continue
		}
		out = append(out, api.PAMRecordingIndexEntry{AtMillis: f.T, Conn: f.Conn, Kind: f.Kind, Text: f.Text})
	}
	return out
}

// ExportPAMRecording returns a sealed recording whole: its manifest, the
// audit key's signature over it, and every frame (A255). The read is
// recorded.
func (s *Server) ExportPAMRecording(ctx context.Context, tenantID, sessionID, actor string) (api.PAMRecordingExport, error) {
	rec, err := s.pamRecordingFor(ctx, tenantID, sessionID)
	if err != nil {
		return api.PAMRecordingExport{}, err
	}
	if rec.Status != "sealed" {
		return api.PAMRecordingExport{}, fmt.Errorf("%w: only a sealed recording is exported", api.ErrPAMTerminal)
	}
	view, err := objectstore.ForTenant(ctx, s.pam.recordings.objects, tenantID)
	if err != nil {
		return api.PAMRecordingExport{}, err
	}
	var manifest bytes.Buffer
	if _, err := view.Get(ctx, recordingRel(view, rec.ManifestRef), &manifest, 64<<20); err != nil {
		return api.PAMRecordingExport{}, fmt.Errorf("the recording manifest cannot be read: %w", err)
	}
	frames, next, err := s.pam.recordingFrames(ctx, tenantID, sessionID, 0, 0, recordingExportLimit)
	if err != nil {
		return api.PAMRecordingExport{}, err
	}
	if next < rec.Chunks {
		return api.PAMRecordingExport{}, fmt.Errorf("%w: the recording is larger than one export; read it by pages", api.ErrPAMInvalid)
	}
	if err := s.pam.recordRead(ctx, tenantID, sessionID, actor, "export"); err != nil {
		return api.PAMRecordingExport{}, err
	}
	return api.PAMRecordingExport{SessionID: sessionID, Manifest: json.RawMessage(manifest.Bytes()),
		ManifestSignature: rec.ManifestSignature, Frames: frames}, nil
}

// SetPAMRecordingLegalHold places a person's legal hold on a recording, or
// releases it from every hold; a held recording outlives its retention (A255).
// The API decides who may release.
func (s *Server) SetPAMRecordingLegalHold(ctx context.Context, tenantID, sessionID, actor string, hold bool, reason string) (out api.PAMRecording, err error) {
	err = s.withPAMRecording(ctx, tenantID, sessionID, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		reason = strings.TrimSpace(reason)
		switch {
		case rec.Status == "deleted":
			return fmt.Errorf("%w: the recording was deleted by retention", api.ErrPAMTerminal)
		case hold && (reason == "" || len(reason) > 1000):
			return fmt.Errorf("%w: a legal hold needs a reason", api.ErrPAMInvalid)
		case hold:
			err = book.Place(ctx, rec, actor, "", actor, reason)
		default:
			_, err = book.Remove(ctx, rec, actor, func(store.PAMRecordingHold) bool { return true })
		}
		if err != nil {
			return err
		}
		out, err = s.GetPAMRecording(ctx, tenantID, sessionID)
		return err
	})
	return out, err
}

// withPAMRecording runs one change of the holds on a recording under its lock.
func (s *Server) withPAMRecording(ctx context.Context, tenantID, sessionID string, fn func(context.Context, pamholds.Book, store.PAMRecording) error) error {
	return lockPAMRecording(ctx, s.store, tenantID, sessionID, func(ctx context.Context) error {
		rec, err := s.pamRecordingFor(ctx, tenantID, sessionID)
		if err != nil {
			return err
		}
		return fn(ctx, pamholds.Book{Store: s.store, Now: s.pam.clock, Record: func(ctx context.Context, tenantID, eventType string, payload any) error {
			return s.pam.appendDeterministic(ctx, tenantID, uuid.NewString(), eventType, payload)
		}}, rec)
	})
}

// TerminatePAMSession ends another principal's live gateway session (A255):
// the session's job is recalled (the gateway closes its connections at its
// next lease extension) and its credential is revoked, as for a revocation.
// Until the gateway reports the end, the session reads as uncertain until its
// native deadline.
func (s *Server) TerminatePAMSession(ctx context.Context, tenantID, id, actor, reason, idempotencyKey string) (api.PAMSession, error) {
	if s.pam == nil {
		return api.PAMSession{}, api.ErrPAMUnavailable
	}
	if _, err := uuid.Parse(id); err != nil {
		return api.PAMSession{}, pgx.ErrNoRows
	}
	rec, err := s.store.GetPAMSession(ctx, tenantID, id)
	if err != nil {
		return api.PAMSession{}, err
	}
	if rec.Delivery != "gateway" {
		return api.PAMSession{}, fmt.Errorf("%w: only a session through a gateway is terminated; revoke a direct session", api.ErrPAMInvalid)
	}
	return s.pam.RevokePAMSession(ctx, tenantID, id, actor, strings.TrimSpace(reason), idempotencyKey)
}

// deleteExpiredRecordings removes the objects of sealed recordings past the
// deployment's retention that no legal hold keeps (A255); the index and its
// manifest digest stay, marked deleted.
func (s *pamService) deleteExpiredRecordings(ctx context.Context) {
	if s.recordingRetention <= 0 || s.recordings == nil {
		return
	}
	expired, err := s.store.ListExpiredPAMRecordings(ctx, s.clock().UTC().Add(-s.recordingRetention), 50)
	if err != nil {
		slog.Warn("PAM recording retention: listing expired recordings failed", "error", err)
		return
	}
	// C0527: a delete that fails is logged, with ids only, and the next row
	// still gets its turn.
	for _, rec := range expired {
		if err := s.deleteRecording(ctx, rec); err != nil {
			slog.Warn("PAM recording retention delete failed", "tenant_id", rec.TenantID, "session_id", rec.SessionID, "error", err)
		}
	}
}

func (s *pamService) deleteRecording(ctx context.Context, rec store.PAMRecording) error {
	// C0526: the listed row is a snapshot. Serialize with the hold path, across
	// replicas, and look again: a recording put on hold since it was listed is kept.
	return lockPAMRecording(ctx, s.store, rec.TenantID, rec.SessionID, func(ctx context.Context) error {
		return s.deleteRecordingLocked(ctx, rec)
	})
}

func (s *pamService) deleteRecordingLocked(ctx context.Context, rec store.PAMRecording) error {
	current, err := s.store.GetPAMRecording(ctx, rec.TenantID, rec.SessionID)
	if err != nil {
		return err
	}
	if current.LegalHold || current.Status != "sealed" {
		return nil
	}
	rec = current
	view, err := objectstore.ForTenant(ctx, s.recordings.objects, rec.TenantID)
	if err != nil {
		return err
	}
	chunks, err := s.allRecordingChunks(ctx, rec.TenantID, rec.SessionID)
	if err != nil {
		return err
	}
	// A206L2-L1: on a bucket that keeps versions a plain delete leaves each
	// chunk's sealed data behind a delete marker, so every version of every
	// object goes; an S3 Object Lock on any of them keeps the whole recording
	// (none of it half removed) until a later pass finds the lock lapsed.
	refs := append(chunkRefs(chunks), rec.ManifestRef)
	rels := make([]string, 0, len(refs))
	for _, ref := range refs {
		rels = append(rels, recordingRel(view, ref))
	}
	if err := view.RemoveAll(ctx, rels...); err != nil {
		return err
	}
	removed := len(rels)
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("pam-recording-deleted\x00"+rec.TenantID+"\x00"+rec.SessionID)).String()
	return s.appendOnce(ctx, rec.TenantID, eventID, projections.EventPAMRecordingDeleted, projections.PAMRecordingDeleted{
		ID: rec.SessionID, Objects: removed, DeletedAt: s.clock().UTC().Truncate(time.Millisecond)})
}

func chunkRefs(chunks []store.PAMRecordingChunk) []string {
	out := make([]string, 0, len(chunks))
	for _, c := range chunks {
		out = append(out, c.ObjectRef)
	}
	return out
}

// recordingScope is authoritative session metadata, never a gateway's claim.
func (s *pamService) recordingScope(ctx context.Context, tenantID, sessionID string) (string, error) {
	session, err := s.store.GetPAMSession(ctx, tenantID, sessionID)
	if err != nil {
		return "", err
	}
	if session.TargetType == pamTargetRDP {
		return accessdesktop.RecordingScope, nil
	}
	if session.TargetType == pamTargetAWSConsole {
		return accessconsole.RecordingScope, nil
	}
	return "", nil
}

// adoptStoredRecordingManifest accepts a manifest object left by an earlier,
// unfinished seal when it equals the manifest built now apart from its seal
// time (C0503); anything else is refused and the recording stays open.
func adoptStoredRecordingManifest(stored []byte, built recordingManifest) ([]byte, recordingManifest, error) {
	var prior recordingManifest
	if err := json.Unmarshal(stored, &prior); err != nil {
		return nil, recordingManifest{}, fmt.Errorf("server: stored recording manifest is unreadable: %w", err)
	}
	built.SealedAt = prior.SealedAt
	want, err := json.Marshal(built)
	if err != nil {
		return nil, recordingManifest{}, err
	}
	have, err := json.Marshal(prior)
	if err != nil {
		return nil, recordingManifest{}, err
	}
	if !bytes.Equal(want, have) || prior.SealedAt.IsZero() {
		return nil, recordingManifest{}, errors.New("server: a different recording manifest already exists for this session")
	}
	return stored, prior, nil
}

var pamRecordingLocks [64]sync.Mutex

// lockPAMRecording serializes the legal-hold path and the retention delete of
// one recording (C0526): a striped in-process lock for this replica, then a
// PostgreSQL advisory lock so replicas take turns too. fn runs under both.
func lockPAMRecording(ctx context.Context, st *store.Store, tenantID, sessionID string, fn func(context.Context) error) error {
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenantID + "\x00" + sessionID))
	m := &pamRecordingLocks[h.Sum32()%uint32(len(pamRecordingLocks))]
	m.Lock()
	defer m.Unlock()
	if st == nil {
		return fn(ctx)
	}
	return st.WithPAMRecordingLock(ctx, tenantID, sessionID, fn)
}
