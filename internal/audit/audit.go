// SPDX-License-Identifier: BUSL-1.1

// Package audit exposes query, search, filter, and signed-export surfaces over
// the event-sourced audit log (F9). The AN-2 event log remains the source of
// truth: this package reads it via Replay and derives views; it never writes a
// separate audit store. Every query is tenant-scoped (AN-1). Evidence bundles are
// signed through the crypto boundary (internal/crypto/jose) so an auditor can
// verify their integrity offline.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/eventledger"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/schedulerhistory"
)

// Record is one audit entry in the tamper-evident chain. The concrete type lives
// in internal/auditchain so signer-side code can bind audit heads without linking
// the full event-log-backed audit service.
type Record = auditchain.Record

// ErrMissingTenant is returned by Search/Export/VerifyChain when the query has an
// empty TenantID (TENANT-003). The audit log spans every tenant, and the
// tenant-scoping filter only applies when TenantID is set — so an empty TenantID
// would return the full cross-tenant log. We reject it instead, failing closed,
// to match the storage layer's fail-closed RLS norm: a missing tenant scope is an
// error, never "show everything".
var ErrMissingTenant = errors.New("audit: query requires a tenant id (AN-1)")

// ErrMissingSigner is returned when a caller asks for signed audit material but
// the service was configured only for tenant-scoped search.
var ErrMissingSigner = errors.New("audit: signing key is required for signed export")

// MaxJWSExportPayloadBytes bounds an operator download's serialized Bundle before
// it enters the signer. A compact JWS encodes the payload and adds a header, signature
// and public signer identity. 512 KiB leaves room for all of those inside the
// isolated signer's unchanged 1 MiB request/response limit. Record-stream
// exports do not send the records to the signer and do not use this format cap.
const MaxJWSExportPayloadBytes = 512 << 10

// ErrJWSExportTooLarge asks the caller to choose a record stream or smaller
// query. It is a format constraint, not a failed signer-health observation.
var ErrJWSExportTooLarge = errors.New("audit: JWS export exceeds the payload size limit")

// MaxServedAuditRecords and MaxServedAuditBytes bound one HTTP audit result.
// A query exceeding either bound fails explicitly; it never returns a silent
// partial export. Internal readers can still request a complete tenant view.
const (
	MaxServedAuditRecords = 10000
	MaxServedAuditBytes   = 32 << 20
)

var ErrAuditResultTooLarge = errors.New("audit: selected result exceeds the served audit limit")

// Query selects a slice of the audit log. TenantID is required for tenant
// isolation; the zero value of the other fields means "unbounded".
type Query struct {
	TenantID            string    `json:"tenant_id"`
	Tool                string    `json:"tool,omitempty"`                  // canonical product tool; intersects all other selectors before limiting
	Types               []string  `json:"types,omitempty"`                 // exact event-type filter
	ExcludeTypePrefixes []string  `json:"exclude_type_prefixes,omitempty"` // internal stream cursors may omit their own control events
	FeatureID           string    `json:"feature_id,omitempty"`            // catalog feature id (COVER-008); resolved to event types via the ledger
	Action              string    `json:"action,omitempty"`                // catalog action (COVER-008); resolved to event types via the ledger
	Since               time.Time `json:"since,omitempty"`                 // inclusive lower time bound
	Until               time.Time `json:"until,omitempty"`                 // inclusive upper time bound
	AsOfSequence        uint64    `json:"as_of_sequence,omitempty"`        // point-in-time over tenant-local Sequence
	AfterSequence       uint64    `json:"after_sequence,omitempty"`        // exclusive tenant-local cursor for durable stream consumers
	Contains            string    `json:"contains,omitempty"`              // case-insensitive substring match on type, redacted actor, or data
	// ContainsAny matches a record that Contains would match for at least one of
	// the terms. It lets one pass over the history answer for many subjects
	// (N0112) where a search per subject replays the history each time.
	ContainsAny []string `json:"-"`
	// AnyEventIDs adds exact envelope IDs to the ContainsAny alternatives.
	// A lifecycle request precedes its certificate and cannot name the new
	// fingerprint. All other selectors, including Contains, still apply.
	AnyEventIDs map[string]struct{} `json:"-"`
	// FullChainHashes gives each record of a content-filtered result the hash
	// it has in the tenant's full chain, instead of a hash in a chain made of
	// the selected records only. A reference to one record then matches an
	// unfiltered export of the same history.
	FullChainHashes bool `json:"-"`
	// About selects the records about one thing by the identifiers it was
	// resolved to. A signed bundle states it. All other selectors still apply.
	About *About `json:"about,omitempty"`
	// ChainFrom seeds the hash chain of a content-filtered selection with the chain
	// head of the part before it, so numbered parts of one large export join.
	ChainFrom  string `json:"chain_from,omitempty"`
	Limit      int    `json:"limit,omitempty"`  // cap on records returned (0 = all)
	Latest     bool   `json:"latest,omitempty"` // choose the newest matching records after all tenant and query filters
	MaxRecords int    `json:"-"`                // optional caller budget; exceeding it fails the query
	MaxBytes   int    `json:"-"`                // optional selected JSON budget; exceeding it fails the query
}

// featureActionTypes resolves the query's feature_id/action selector to the event
// types cataloged for it in the ledger (COVER-008). It returns (nil, false) when
// no feature/action filter is set, so callers leave the type filter untouched; it
// returns (types, true) — possibly an empty slice — when a selector is set, so a
// selector that names no cataloged events filters everything out rather than
// silently matching the whole log.
func (q Query) featureActionTypes() (types []string, set bool) {
	return eventledger.EventTypesForFeatureAction(q.FeatureID, q.Action)
}

// Checkpoint is a sealed logical retention boundary (R4.4): every audit record up
// to BoundarySeq has been archived to cold storage as a signed,
// offline-verifiable bundle and retired from the served audit-query view.
// BoundaryHash seeds the visible suffix. The shared AN-2 event source retains the
// exact envelopes so projection rebuild and disaster recovery remain complete.
type Checkpoint struct {
	TenantID     string
	BoundarySeq  uint64
	BoundaryHash string
	RecordCount  int
	ArchiveURI   string
}

// ArchivedPrefix is the tenant-local predecessor of a served audit window.
// It omits the archive URI: retention removes old records from the online
// query, and an API read must not become a way to retrieve those records.
type ArchivedPrefix struct {
	RecordCount uint64 `json:"record_count"`
	ChainHead   string `json:"chain_head"`
}

// CheckpointSource yields a tenant's latest sealed retention boundary, or ok=false
// if none has been sealed. Search and Export anchor the live chain on it.
type CheckpointSource interface {
	LatestAuditCheckpoint(ctx context.Context, tenantID string) (Checkpoint, bool, error)
}

// CheckpointSink persists a sealed retention boundary after the worker has
// archived and verified a segment.
type CheckpointSink interface {
	SaveAuditCheckpoint(ctx context.Context, cp Checkpoint) error
}

// PrivacyErasureSource yields tenant-scoped erased subject refs. Search uses it
// to redact direct subject values from audit records before filtering/exporting.
type PrivacyErasureSource interface {
	ListPrivacyErasureRefs(ctx context.Context, tenantID string) (map[string]struct{}, error)
}

// Service answers audit queries and exports signed evidence bundles over the
// event log.
type Service struct {
	log         *events.Log
	signer      *jose.SigningKey
	checkpoints CheckpointSource // optional; when set, queries anchor on the latest sealed boundary (R4.4)
	erasures    PrivacyErasureSource
	now         func() time.Time
}

// Option configures a Service.
type Option func(*Service)

// WithCheckpoints wires the retention checkpoint source so a tenant's served
// audit queries replay from (and seal onto) the latest archived boundary instead
// of genesis. The hidden prefix remains in the AN-2 source for recovery.
func WithCheckpoints(src CheckpointSource) Option {
	return func(s *Service) { s.checkpoints = src }
}

// WithPrivacyErasures wires the subject-erasure projection. The event log stays
// immutable; tenant-facing audit reads redact erased subjects before returning
// records or applying substring filters.
func WithPrivacyErasures(src PrivacyErasureSource) Option {
	return func(s *Service) { s.erasures = src }
}

// NewService returns an audit service over the event log, signing evidence
// bundles with signer.
func NewService(log *events.Log, signer *jose.SigningKey, opts ...Option) *Service {
	s := &Service{log: log, signer: signer, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

// searchSeed returns the replay floor and chain seed for a tenant: a sealed
// retention boundary anchors the live chain just past the archived prefix. With no
// checkpoint source, no tenant, or no sealed boundary it is (0, "") — i.e. genesis.
func (s *Service) searchSeed(ctx context.Context, tenantID string) (from uint64, seed string, tenantOrdinalBase uint64, err error) {
	if s.checkpoints == nil || tenantID == "" {
		return 0, "", 0, nil
	}
	cp, ok, err := s.checkpoints.LatestAuditCheckpoint(ctx, tenantID)
	if err != nil {
		return 0, "", 0, err
	}
	if !ok {
		return 0, "", 0, nil
	}
	return cp.BoundarySeq + 1, cp.BoundaryHash, uint64(cp.RecordCount), nil // #nosec G115 -- event sequence/count fits int64 by construction; bounded by the log (CWE-190)
}

// Search returns the records matching q, in append order. It replays the log and
// applies the filters; the event log stays the source of truth. When a tenant has
// a sealed retention boundary (R4.4), the replay starts just past the archived
// prefix and the chain is seeded from the boundary hash, so the surviving records
// keep the exact hashes they had in the full chain.
func (s *Service) Search(ctx context.Context, q Query) ([]Record, error) {
	records, _, _, err := s.search(ctx, q)
	return records, err
}

// SearchWithArchivedPrefix returns the same bounded view and its archived
// predecessor from one pinned history generation. An empty filtered result can
// therefore explain that older records exist in signed offline archives
// without exposing the archive location or records through the served API.
func (s *Service) SearchWithArchivedPrefix(ctx context.Context, q Query) ([]Record, ArchivedPrefix, error) {
	records, _, prefix, err := s.search(ctx, q)
	return records, prefix, err
}

// SearchView returns the visible records, the chain head they continue from,
// and the archived prefix, from one pinned history read.
func (s *Service) SearchView(ctx context.Context, q Query) ([]Record, string, ArchivedPrefix, error) {
	return s.search(ctx, q)
}

// SearchWithSeed returns the visible records plus the archived-prefix head they
// continue from. Record-stream exporters need both values in one history read:
// without the seed, an offline verifier cannot reconstruct a chain after
// retention has pruned its prefix.
func (s *Service) SearchWithSeed(ctx context.Context, q Query) ([]Record, string, error) {
	records, seed, _, err := s.search(ctx, q)
	return records, seed, err
}

// search also returns the exact chain seed captured inside the same pinned
// history read. Signing records with a seed fetched afterward can pair a new
// retention checkpoint with an older result, producing a bundle that cannot
// verify even though neither component is corrupt.
func (s *Service) search(ctx context.Context, q Query) ([]Record, string, ArchivedPrefix, error) {
	return s.searchWithCapturedViews(ctx, q, nil)
}

func (s *Service) searchWithCapturedViews(ctx context.Context, q Query, views map[uint64]ReadableEvent) ([]Record, string, ArchivedPrefix, error) {
	// Fail closed on a missing tenant scope (TENANT-003): the audit log is
	// cross-tenant, and matches() only filters when TenantID is set, so an empty
	// TenantID would leak every tenant's records. Reject it — a missing scope is an
	// error, not "all tenants". Export and VerifyChain route through here, so all
	// three query surfaces are covered by this one check.
	if q.TenantID == "" {
		return nil, "", ArchivedPrefix{}, ErrMissingTenant
	}
	if q.MaxRecords > 0 && q.Limit > q.MaxRecords {
		return nil, "", ArchivedPrefix{}, ErrAuditResultTooLarge
	}
	toolScope, err := newAuditToolScope(q.Tool)
	if err != nil {
		return nil, "", ArchivedPrefix{}, err
	}
	var (
		seed   string
		prefix ArchivedPrefix
		out    []Record
	)
	err = s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := s.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		// The retention checkpoint is only a query floor, not permission to skip
		// safety inspection. Scan the complete retained tenant prefix first, on the
		// same pinned generation as the eventual filtered result.
		var scopeOrdinal uint64
		if err := s.log.ReplayTenantThrough(readCtx, q.TenantID, 1, head, func(e events.Event) error {
			if e.TenantID != q.TenantID {
				return nil
			}
			scopeOrdinal++
			unsafe, inspectErr := schedulerhistory.RequiresSanitation(e.Type, e.SchemaVersion, e.Data)
			if inspectErr != nil || unsafe {
				return schedulerhistory.ErrSanitationRequired
			}
			// Safety inspection above still covers the entire retained history.
			// Classification, however, must not learn an object's tool from a
			// record newer than the operator's requested point in time.
			if (q.AsOfSequence == 0 || scopeOrdinal <= q.AsOfSequence) && (q.Until.IsZero() || !e.Time.After(q.Until)) {
				toolScope.observe(e)
			}
			return nil
		}); err != nil {
			return err
		}

		from, chainSeed, tenantOrdinal, err := s.searchSeed(readCtx, q.TenantID)
		if err != nil {
			return err
		}
		seed = chainSeed
		if tenantOrdinal > 0 {
			prefix = ArchivedPrefix{RecordCount: tenantOrdinal, ChainHead: chainSeed}
		}
		redactor, err := s.redactor(readCtx, q.TenantID)
		if err != nil {
			return err
		}
		// A selection by time or sequence alone follows the tenant's full chain
		// through every record while replaying; a selection by content is a
		// chain of its own from the archived prefix.
		follow := !q.ContentFiltered()
		// keepHashes: a content-filtered result whose records still carry their
		// full-chain hashes. The chain is followed through every record, as for
		// an unfiltered read, and each selected record is stamped as it passes.
		keepHashes := q.FullChainHashes && q.ContentFiltered()
		tenantHead := chainSeed
		var before []string
		var sizes []int
		var selectedBytes, ringStart int
		out = []Record{}
		if err := s.log.ReplayTenantThrough(readCtx, q.TenantID, from, head, func(e events.Event) error {
			if e.TenantID != q.TenantID { // AN-1: tenant floor before any public cursor advances.
				return nil
			}
			tenantOrdinal++
			record, redacted, err := redactedRecord(e, redactor, tenantOrdinal)
			if err != nil {
				return err
			}
			prior := tenantHead
			if follow || keepHashes {
				next, err := link(prior, record)
				if err != nil {
					return err
				}
				tenantHead = next
				if keepHashes {
					record.Hash = next
				}
			}
			if !toolScope.matches(redacted) || !q.matches(redacted, tenantOrdinal) {
				return nil
			}
			if q.Limit > 0 && len(out) == q.Limit && !q.Latest {
				return nil
			}
			recordJSON, err := json.Marshal(record)
			if err != nil {
				return err
			}
			size := len(recordJSON)
			var view ReadableEvent
			selectedView := views != nil && e.Protection != nil
			if selectedView {
				view = ReadableEvent{Sequence: record.Sequence, ID: record.ID, Data: append(json.RawMessage(nil), redacted.Data...), Actor: redacted.Actor, SensitiveErased: e.SensitiveErased}
				viewJSON, err := json.Marshal(view)
				if err != nil {
					return err
				}
				size += len(viewJSON)
			}
			if q.Limit > 0 && len(out) == q.Limit {
				selectedBytes -= sizes[ringStart]
				if views != nil {
					delete(views, out[ringStart].Sequence)
				}
				out[ringStart] = record
				sizes[ringStart] = size
				if follow {
					before[ringStart] = prior
				}
				ringStart = (ringStart + 1) % q.Limit
			} else {
				if q.MaxRecords > 0 && len(out) >= q.MaxRecords {
					return ErrAuditResultTooLarge
				}
				out = append(out, record)
				sizes = append(sizes, size)
				if follow {
					before = append(before, prior)
				}
			}
			selectedBytes += size
			if q.MaxBytes > 0 && selectedBytes > q.MaxBytes {
				return ErrAuditResultTooLarge
			}
			if selectedView {
				views[record.Sequence] = view
			}
			return nil
		}); err != nil {
			return err
		}
		if ringStart > 0 {
			ordered := make([]Record, len(out))
			copy(ordered, out[ringStart:])
			copy(ordered[len(out)-ringStart:], out[:ringStart])
			out = ordered
			if follow {
				orderedBefore := make([]string, len(before))
				copy(orderedBefore, before[ringStart:])
				copy(orderedBefore[len(before)-ringStart:], before[:ringStart])
				before = orderedBefore
			}
		}
		// An unbroken run selected without a content filter keeps the hashes
		// it has in the tenant's full chain: its seed is the chain head just
		// before its first record, so an anchor taken over the full chain can be
		// re-checked inside it (FullChain). Any other selection is a chain of
		// its own, seeded from the archived prefix.
		if follow && Contiguous(out) {
			seed = before[0]
		}
		// A part after the last record (the log ends at an exact multiple of the part limit)
		// continues the chain from the head at that position.
		if follow && len(out) == 0 && q.AfterSequence > 0 {
			seed = tenantHead
		}
		return nil
	})
	if err != nil {
		return nil, "", ArchivedPrefix{}, err
	}
	// Hash-link the returned records (R2.1) from the seed chosen above, so a later
	// tampering of any record is detectable by VerifyChain. Records that were
	// asked for with their full-chain hashes already carry them.
	if q.ChainFrom != "" && q.ContentFiltered() {
		seed = q.ChainFrom
	}
	if !q.FullChainHashes || !q.ContentFiltered() {
		SealFrom(seed, out)
	}
	return out, seed, prefix, nil
}

// ContentFiltered reports whether the query selects records by what they say
// rather than only by when or where they fall in the tenant's sequence.
func (q Query) ContentFiltered() bool {
	return q.Tool != "" || len(q.Types) > 0 || len(q.ExcludeTypePrefixes) > 0 ||
		q.FeatureID != "" || q.Action != "" || q.Contains != "" || len(q.ContainsAny) > 0 || len(q.AnyEventIDs) > 0 || q.About != nil
}

// Contiguous reports whether records are one unbroken run of tenant sequence
// numbers.
func Contiguous(records []Record) bool {
	if len(records) == 0 {
		return false
	}
	for i := 1; i < len(records); i++ {
		if records[i].Sequence != records[i-1].Sequence+1 {
			return false
		}
	}
	return true
}

func (s *Service) redactor(ctx context.Context, tenantID string) (privacy.Redactor, error) {
	refs := map[string]struct{}{}
	if s.erasures != nil {
		var err error
		refs, err = s.erasures.ListPrivacyErasureRefs(ctx, tenantID)
		if err != nil {
			return privacy.Redactor{}, err
		}
	}
	return privacy.Redactor{TenantID: tenantID, Refs: refs}, nil
}

// FullChain reports whether records selected by q carry the hashes they have
// in the tenant's full chain: an unbroken run selected without a content
// filter. Exports and the offline verifier apply this one rule.
func FullChain(q Query, records []Record) bool {
	return !q.ContentFiltered() && Contiguous(records)
}

// redactedRecord is the audit view of one event at a tenant-local ordinal.
func redactedRecord(e events.Event, redactor privacy.Redactor, ordinal uint64) (Record, events.Event, error) {
	redacted := e
	if !redactor.Empty() {
		redacted.Actor = redactor.RedactActor(e.Actor)
		redacted.Data = redactor.RedactJSON(e.Data)
	}
	data, err := withoutSecretValueDigest(redacted.Type, redacted.Data)
	if err != nil {
		return Record{}, events.Event{}, err
	}
	redacted.Data = data
	if record, protected, err := protectedSourceRecord(e, ordinal); err != nil {
		return Record{}, events.Event{}, err
	} else if protected {
		return record, redacted, nil
	}
	return Record{
		Sequence: ordinal, StreamSequence: e.Sequence, ID: e.ID, Type: e.Type,
		TenantID: e.TenantID, Time: e.Time, Actor: redacted.Actor, Data: json.RawMessage(redacted.Data),
	}, redacted, nil
}

// ChainPosition is a point in a tenant's full audit chain: the head after the
// record at tenant-local Sequence, and that record's time and type.
type ChainPosition struct {
	Sequence uint64
	Head     string
	Time     time.Time
	Type     string
}

// chainPosition follows the tenant's chain from the archived prefix through the
// record at tenant-local ordinal through (or the newest record when through is
// zero), without holding the records.
func (s *Service) chainPosition(ctx context.Context, tenantID string, from, head uint64, seed string, base uint64, redactor privacy.Redactor, through uint64) (ChainPosition, error) {
	position := ChainPosition{Sequence: base, Head: seed}
	errReached := errors.New("audit: chain position reached")
	err := s.log.ReplayTenantThrough(ctx, tenantID, from, head, func(e events.Event) error {
		if e.TenantID != tenantID {
			return nil
		}
		if through != 0 && position.Sequence >= through {
			return errReached
		}
		record, _, err := redactedRecord(e, redactor, position.Sequence+1)
		if err != nil {
			return err
		}
		next, err := link(position.Head, record)
		if err != nil {
			return err
		}
		position = ChainPosition{Sequence: record.Sequence, Head: next, Time: record.Time, Type: record.Type}
		return nil
	})
	if errors.Is(err, errReached) {
		err = nil
	}
	return position, err
}

// ChainHead returns the head of the tenant's full audit chain — every record
// from the archived prefix through the newest, redacted as an export would show
// it — without holding the records. It is what a periodic anchor timestamps
// (EventTypeAnchored), and it equals the last hash of an unfiltered export taken
// on the same history. A history that an export would refuse is refused here
// too. An empty tenant reports Sequence 0 and no head.
func (s *Service) ChainHead(ctx context.Context, tenantID string) (ChainPosition, error) {
	if tenantID == "" {
		return ChainPosition{}, ErrMissingTenant
	}
	var position ChainPosition
	err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := s.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		if err := s.log.ReplayTenantThrough(readCtx, tenantID, 1, head, func(e events.Event) error {
			if e.TenantID != tenantID {
				return nil
			}
			unsafe, inspectErr := schedulerhistory.RequiresSanitation(e.Type, e.SchemaVersion, e.Data)
			if inspectErr != nil || unsafe {
				return schedulerhistory.ErrSanitationRequired
			}
			return nil
		}); err != nil {
			return err
		}
		from, seed, base, err := s.searchSeed(readCtx, tenantID)
		if err != nil {
			return err
		}
		redactor, err := s.redactor(readCtx, tenantID)
		if err != nil {
			return err
		}
		position, err = s.chainPosition(readCtx, tenantID, from, head, seed, base, redactor, 0)
		return err
	})
	return position, err
}

func (q Query) matches(e events.Event, tenantSequence uint64) bool {
	if q.AfterSequence != 0 && tenantSequence <= q.AfterSequence {
		return false
	}
	if q.AsOfSequence != 0 && tenantSequence > q.AsOfSequence {
		return false
	}
	for _, prefix := range q.ExcludeTypePrefixes {
		if prefix = strings.TrimSpace(prefix); prefix != "" && strings.HasPrefix(e.Type, prefix) {
			return false
		}
	}
	if !q.Since.IsZero() && e.Time.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && e.Time.After(q.Until) {
		return false
	}
	if len(q.Types) > 0 && !contains(q.Types, e.Type) {
		return false
	}
	// feature_id/action filter (COVER-008): when set, the event's type must be one
	// the ledger catalogs for that feature/action. A selector that resolves to no
	// types matches nothing, so filtering by an action with no events returns an
	// empty result rather than the unfiltered log. Combined with an explicit Types
	// filter, both must hold (the type is both named and ledger-bound).
	if ftypes, set := q.featureActionTypes(); set && !contains(ftypes, e.Type) {
		return false
	}
	if q.Contains == "" && len(q.ContainsAny) == 0 && len(q.AnyEventIDs) == 0 && q.About == nil {
		return true
	}
	text := newMentionText(e.Type, e.Data, e.Actor)
	if q.Contains != "" && !text.mentions(q.Contains) {
		return false
	}
	if q.About != nil && !q.About.selects(e.Type, e.Data, text) {
		return false
	}
	if _, ok := q.AnyEventIDs[e.ID]; ok && e.ID != "" {
		return true
	}
	for _, term := range q.ContainsAny {
		if text.mentions(term) {
			return true
		}
	}
	return len(q.ContainsAny) == 0 && len(q.AnyEventIDs) == 0
}

// mentionText is the lower-cased text of one record that Contains searches:
// its type, its data and its actor. It is lower-cased once, however many terms
// are tried against it.
type mentionText struct {
	typ, data string
	actor     []string
}

func newMentionText(typ string, data []byte, actor *events.Actor) mentionText {
	text := mentionText{typ: strings.ToLower(typ), data: strings.ToLower(string(data))}
	if actor != nil {
		text.actor = append(text.actor, strings.ToLower(actor.Subject))
		for _, role := range actor.Roles {
			text.actor = append(text.actor, strings.ToLower(role))
		}
	}
	return text
}

func (t mentionText) mentions(term string) bool {
	return t.mentionsLowered(strings.ToLower(term))
}

func (t mentionText) mentionsLowered(needle string) bool {
	if strings.Contains(t.typ, needle) || strings.Contains(t.data, needle) {
		return true
	}
	for _, field := range t.actor {
		if strings.Contains(field, needle) {
			return true
		}
	}
	return false
}

// RecordMentions reports which of terms a returned record matches, by the rule
// Contains uses. A caller that searched with ContainsAny uses it to sort the
// result by subject.
func RecordMentions(r Record, terms []string) []string {
	text := newMentionText(r.Type, r.Data, r.Actor)
	var out []string
	for _, term := range terms {
		if term != "" && text.mentions(term) {
			out = append(out, term)
		}
	}
	return out
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// Bundle is a self-contained, signable export of audit records. ChainHead is the
// head of the tamper-evident hash chain over Records: signed with the bundle, it
// anchors the records at export time so any later alteration of the underlying
// log is detectable by recomputing the chain (R2.1).
type Bundle struct {
	TenantID    string    `json:"tenant_id"`
	GeneratedAt time.Time `json:"generated_at"`
	Query       Query     `json:"query"`
	Records     []Record  `json:"records"`
	Count       int       `json:"count"`
	// PrevHash is the chain head this bundle continues from — "" (genesis) for a
	// from-the-start export, or the previous archived segment's head for a
	// retention segment (R4.4). It seeds verification so contiguous segments chain.
	PrevHash  string `json:"prev_hash,omitempty"`
	ChainHead string `json:"chain_head"`
}

// Export runs the query and returns the matching records as a signed evidence
// bundle (a compact JWS whose payload is the Bundle). An auditor verifies it with
// VerifyBundle and the service's verification keys.
func (s *Service) Export(ctx context.Context, q Query) (string, error) {
	signed, _, err := s.ExportWithBundle(ctx, q)
	return signed, err
}

// ExportWithBundle signs one pinned query result and returns both views of the
// same bytes. Callers that bind a second proof (for example an RFC 3161 audit
// anchor) must use the returned Bundle. Running Search again creates a race in
// which the signature covers one head and the timestamp covers another.
func (s *Service) ExportWithBundle(ctx context.Context, q Query) (string, Bundle, error) {
	return s.exportWithBundle(ctx, q, 0)
}

// ExportDownload signs one operator-selected query with the documented download
// budget. Automatic callers that require a complete JWS (such as terminal
// incident evidence) retain Export/ExportWithBundle and their existing signer
// transport limits; the download policy must not reduce their usable budget.
func (s *Service) ExportDownload(ctx context.Context, q Query) (string, Bundle, error) {
	return s.exportWithBundle(ctx, q, MaxJWSExportPayloadBytes)
}

func (s *Service) exportWithBundle(ctx context.Context, q Query, maxPayloadBytes int) (string, Bundle, error) {
	if s.signer == nil {
		return "", Bundle{}, ErrMissingSigner
	}
	recs, seed, _, err := s.search(ctx, q)
	if err != nil {
		return "", Bundle{}, err
	}
	head := chainHead(recs)
	if len(recs) == 0 {
		// An empty part of a split export still states the head it continues from.
		head = seed
	}
	bundle := Bundle{
		TenantID: q.TenantID, GeneratedAt: s.now().UTC(), Query: q,
		Records: recs, Count: len(recs), PrevHash: seed, ChainHead: head,
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return "", Bundle{}, err
	}
	if maxPayloadBytes > 0 && len(payload) > maxPayloadBytes {
		return "", Bundle{}, ErrJWSExportTooLarge
	}
	signed, err := s.signer.SignArtifact(jose.ArtifactAuditExport, payload)
	if err != nil {
		return "", Bundle{}, err
	}
	return signed, bundle, nil
}

// VerifyChain reports the head of the hash chain over records and an error if any
// record's stored hash does not match its recomputed link — i.e. a stored event
// was altered, dropped, inserted, or reordered (R2.1 tamper detection).
func (s *Service) VerifyChain(ctx context.Context, tenantID string) (string, error) {
	recs, seed, _, err := s.search(ctx, Query{TenantID: tenantID})
	if err != nil {
		return "", err
	}
	// Verify from the same sealed boundary Search hashed the survivors onto (R4.4),
	// so a pruned tenant's chain checks out as a continuation rather than reporting
	// a false tamper at the first surviving record.
	return VerifyChainFrom(seed, recs)
}

// VerificationKeys returns the public key set that verifies bundles exported by
// this service.
func (s *Service) VerificationKeys() *jose.JWKSet {
	if s.signer == nil {
		return nil
	}
	return s.signer.JWKS()
}

// PublicVerificationJWKS returns the audit export signer's public JWK Set in its
// portable JSON representation. This is trust-bootstrap material, not a secret:
// auditors download and pin it before carrying evidence into an offline room.
// The jose boundary constructs it from the public half only, so this method can
// never serialize private RSA parameters.
func (s *Service) PublicVerificationJWKS() ([]byte, error) {
	if s.signer == nil {
		return nil, ErrMissingSigner
	}
	return s.signer.PublicJWKS()
}

// VerifyBundle verifies a signed evidence bundle against keys and returns it. A
// bad signature is an error; so is an internally inconsistent chain (the records
// do not reproduce the signed ChainHead), which catches tampering with the
// bundle's records that somehow passed the signature check.
func VerifyBundle(signed string, keys *jose.JWKSet) (Bundle, error) {
	return verifyBundle(signed, keys, jose.ArtifactAuditExport)
}

// VerifyRetentionBundle verifies an archive segment under its distinct signer
// domain. Retention and interactive exports share a payload schema but are not
// interchangeable statements.
func VerifyRetentionBundle(signed string, keys *jose.JWKSet) (Bundle, error) {
	b, err := verifyBundle(signed, keys, jose.ArtifactAuditRetention)
	if err != nil {
		return Bundle{}, err
	}
	if b.TenantID == "" || b.Query.TenantID != b.TenantID {
		return Bundle{}, errors.New("audit: retention bundle has an inconsistent tenant scope")
	}
	if b.Count == 0 || b.Count != len(b.Records) {
		return Bundle{}, errors.New("audit: retention bundle record count does not match its records")
	}
	for i, r := range b.Records {
		if r.TenantID != b.TenantID {
			return Bundle{}, errors.New("audit: retention bundle contains a foreign tenant record")
		}
		if r.Sequence == 0 || (i > 0 && r.Sequence != b.Records[i-1].Sequence+1) {
			return Bundle{}, errors.New("audit: retention bundle records are not a contiguous tenant sequence")
		}
	}
	return b, nil
}

func verifyBundle(signed string, keys *jose.JWKSet, artifact string) (Bundle, error) {
	payload, err := keys.VerifyArtifact(signed, artifact)
	if err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return Bundle{}, err
	}
	head, err := VerifyChainFrom(b.PrevHash, b.Records)
	if err != nil {
		return Bundle{}, err
	}
	if head != b.ChainHead {
		return Bundle{}, errors.New("audit: bundle chain head does not match its records")
	}
	if err := b.Query.About.Check(); err != nil {
		return Bundle{}, err
	}
	return b, nil
}
