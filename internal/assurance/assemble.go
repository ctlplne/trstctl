// SPDX-License-Identifier: BUSL-1.1

package assurance

import (
	"context"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/store"
)

// auditLimit bounds the audit references one record cites.
const auditLimit = 100

// PackLimit bounds the records an evidence pack carries.
const PackLimit = 50

// Assembler builds records from the tenant's store, its audit chain and the
// orchestrator's reading of retained issuance evidence. The API serves its
// records one at a time; evidence packs take the recent ones.
type Assembler struct {
	Store *store.Store
	Audit *audit.Service
	// Issuance resolves a certificate's retained issuance evidence; nil reads
	// none.
	Issuance func(ctx context.Context, tenantID string, cert store.Certificate) (IssuanceEvidence, error)
	Now      func() time.Time

	recentOnce sync.Once
	recentSem  chan struct{}
}

// recentConcurrency bounds how many Recent builds replay the audit history at
// once (N0112): each build runs up to PackLimit*2 history replays.
const recentConcurrency = 2

// Record builds one certificate's record. A certificate outside the tenant is
// a not-found error.
func (a *Assembler) Record(ctx context.Context, tenantID, certificateID string) (Record, error) {
	in, err := a.inputs(ctx, tenantID, certificateID)
	if err != nil {
		return Record{}, err
	}
	refs, err := a.auditReferences(ctx, tenantID, []Inputs{in})
	if err != nil {
		return Record{}, err
	}
	found := refs[in.Evidence.Certificate.ID]
	in.Audit, in.AuditTruncated = found.refs, found.truncated
	return Build(in), nil
}

// inputs gathers everything a record is built from except its audit
// references, which are read for all records of a report in one pass.
func (a *Assembler) inputs(ctx context.Context, tenantID, certificateID string) (Inputs, error) {
	evidence, err := a.Store.CredentialEvidence(ctx, tenantID, certificateID)
	if err != nil {
		return Inputs{}, err
	}
	cert := evidence.Certificate
	bindings, err := a.Store.CertificateIdentityBindings(ctx, tenantID, []string{cert.ID})
	if err != nil {
		return Inputs{}, err
	}
	in := Inputs{TenantID: tenantID, Now: a.now(), Evidence: evidence, IdentityIDs: bindings[cert.ID]}
	if in.RolloutRuns, err = a.Store.CertificateRolloutRuns(ctx, tenantID, cert.Fingerprint); err != nil {
		return Inputs{}, err
	}
	if in.KeyCopies, err = a.Store.CertificateKeyCopies(ctx, tenantID, []string{cert.Fingerprint}); err != nil {
		return Inputs{}, err
	}
	if a.Issuance != nil {
		if in.Issuance, err = a.Issuance(ctx, tenantID, cert); err != nil {
			return Inputs{}, err
		}
	}
	return in, nil
}

// Recent builds the records of the certificates whose lifecycle changed in
// [from, through] — delivered, verified, renewed or revoked — newest first, at
// most PackLimit, and whether there were more.
func (a *Assembler) Recent(ctx context.Context, tenantID string, from, through time.Time) ([]Record, bool, error) {
	a.recentOnce.Do(func() { a.recentSem = make(chan struct{}, recentConcurrency) })
	select {
	case a.recentSem <- struct{}{}:
		defer func() { <-a.recentSem }()
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	ids, truncated, err := a.Store.ListAssuranceSubjects(ctx, tenantID, from, through, PackLimit)
	if err != nil {
		return nil, false, err
	}
	inputs := make([]Inputs, 0, len(ids))
	for _, id := range ids {
		in, err := a.inputs(ctx, tenantID, id)
		if err != nil {
			return nil, false, err
		}
		inputs = append(inputs, in)
	}
	// One pass over the audit history answers for every certificate of the
	// report. A pass per certificate and name replayed the history up to
	// PackLimit*2 times for one request (N0112).
	refs, err := a.auditReferences(ctx, tenantID, inputs)
	if err != nil {
		return nil, false, err
	}
	out := make([]Record, 0, len(inputs))
	for _, in := range inputs {
		found := refs[in.Evidence.Certificate.ID]
		in.Audit, in.AuditTruncated = found.refs, found.truncated
		out = append(out, Build(in))
	}
	return out, truncated, nil
}

func (a *Assembler) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// certificateAuditReferences are one certificate's audit references and
// whether there were more than auditLimit.
type certificateAuditReferences struct {
	refs      []AuditReference
	truncated bool
}

// auditReferences are, for each certificate, the tenant audit-chain entries
// that name it by id or fingerprint or match a retained issuance event ID.
// Results are oldest first, at most auditLimit each.
// All certificates are answered from one read of the history. Each reference
// carries the hash its record has in the tenant's full audit chain, so it can
// be checked against an export.
func (a *Assembler) auditReferences(ctx context.Context, tenantID string, inputs []Inputs) (map[string]certificateAuditReferences, error) {
	out := make(map[string]certificateAuditReferences, len(inputs))
	if a.Audit == nil || len(inputs) == 0 {
		return out, nil
	}
	owners := map[string][]string{} // search term -> certificate ids it names
	// Keep exact IDs separate from searchable text. A note that mentions
	// a request ID cannot stand in for the request in a signed record.
	byEvent := make(map[string][]string)
	var terms []string
	for _, in := range inputs {
		cert := in.Evidence.Certificate
		for _, id := range []string{in.Issuance.EventID, cert.IssuanceEventID} {
			if id != "" {
				byEvent[id] = append(byEvent[id], cert.ID)
			}
		}
		for _, term := range []string{cert.ID, cert.Fingerprint} {
			if term == "" {
				continue
			}
			key := strings.ToLower(term)
			if _, seen := owners[key]; !seen {
				terms = append(terms, term)
			}
			owners[key] = append(owners[key], cert.ID)
		}
	}
	if len(terms) == 0 && len(byEvent) == 0 {
		return out, nil
	}
	eventIDs := make(map[string]struct{}, len(byEvent))
	for id := range byEvent {
		eventIDs[id] = struct{}{}
	}
	records, err := a.Audit.Search(ctx, audit.Query{TenantID: tenantID, ContainsAny: terms, AnyEventIDs: eventIDs, FullChainHashes: true})
	if err != nil {
		return nil, err
	}
	for _, record := range records { // oldest first
		named := map[string]bool{}
		for _, id := range byEvent[record.ID] {
			named[id] = true
		}
		for _, term := range audit.RecordMentions(record, terms) {
			for _, id := range owners[strings.ToLower(term)] {
				named[id] = true
			}
		}
		for id := range named {
			found := out[id]
			if len(found.refs) >= auditLimit {
				found.truncated = true
			} else {
				found.refs = append(found.refs, AuditReference{
					Sequence: record.Sequence, EventID: record.ID, Type: record.Type, At: record.Time.UTC(), Hash: record.Hash,
				})
			}
			out[id] = found
		}
	}
	return out, nil
}
