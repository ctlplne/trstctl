// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/store"
)

func (a *API) auditVerificationKeys(w http.ResponseWriter, r *http.Request) {
	if a.audit == nil {
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "audit log is not configured"))
		return
	}
	raw, err := a.audit.PublicVerificationJWKS()
	if errors.Is(err, audit.ErrMissingSigner) {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "audit export signing is not configured, so there is no key to verify with"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	// RawMessage preserves the standard JWK Set wire shape. Wrapping it would
	// make stock JOSE tools and the offline CLI reject an otherwise valid set.
	a.writeJSON(w, http.StatusOK, json.RawMessage(raw))
}

// auditQueryParams describes the audit query string for the OpenAPI document.
//
// It lives beside the audit handlers rather than in the route table, because it
// describes THIS workflow's inputs and the handlers are what have to honor
// them.
func auditQueryParams() []param {
	return []param{
		{name: "tool", typ: "string", desc: "canonical tool: discover, certificates, workloads_machines, secrets, software_trust, operations, or platform_integrations; intersects other filters before the result limit"},
		{name: "type", typ: "string", desc: "comma-separated event types to include"},
		{name: "feature_id", typ: "string", desc: "catalog feature id (e.g. F6); returns only events the feature's mutating actions emit"},
		{name: "action", typ: "string", desc: "catalog action (e.g. revoke); returns only events that action emits, optionally scoped by feature_id"},
		{name: "since", typ: "string", desc: "RFC3339 inclusive lower time bound"},
		{name: "until", typ: "string", desc: "RFC3339 inclusive upper time bound"},
		{name: "as_of", typ: "integer", desc: "point-in-time: only tenant-local audit events with sequence <= this"},
		{name: "q", typ: "string", desc: "case-insensitive substring match on event type, privacy-filtered actor subject or role, or event data"},
		{name: "about", typ: "string", desc: "everything about one thing: a name, identity ID, certificate ID, serial or fingerprint. The server resolves it in your tenant to the identities, certificates and deployment targets that belong to it and selects the records that mention any of them or the name. The signed export states the identifiers. Unlike q, it finds records that name the thing only by ID. Up to 100 certificates (the newest) are resolved; the answer says when more exist"},
		{name: "after", typ: "integer", desc: "only events with a tenant-local sequence greater than this; with limit and chain_from it pages one large JWS export into numbered parts that join"},
		{name: "chain_from", typ: "string", desc: "for a filtered selection: the chain head of the previous part, so this part continues its chain (64 hex characters)"},
		{name: "limit", typ: "integer", desc: "maximum records to return (1-10000); without a limit, a result over 10000 records returns 413 rather than a partial export"},
		{name: "window", typ: "string", desc: "earliest (default) or latest matching records after tenant and query filters, before the result limit"},
		{name: "format", typ: "string", desc: "export encoding: jws (default, signed bundle; 512 KiB serialized payload maximum), ndjson, csv, splunk-hec, sentinel. Oversized JWS downloads return 413 audit_export_too_large; trstctl-cli audit export writes such an export as numbered signed parts."},
		{name: "anchor_log_from", typ: "integer", desc: "export only: the tree size of an anchor log head kept from an earlier export; the export then proves the tenant's anchor log extends it"},
	}
}

// auditQueryFromRequest builds an audit query from the request's tenant
// (authoritative, from the principal) and its query parameters.
func (a *API) auditQueryFromRequest(r *http.Request, tenantID string) (audit.Query, error) {
	q := audit.Query{
		TenantID:   tenantID,
		Tool:       strings.TrimSpace(r.URL.Query().Get("tool")),
		Contains:   r.URL.Query().Get("q"),
		FeatureID:  strings.TrimSpace(r.URL.Query().Get("feature_id")),
		Action:     strings.TrimSpace(r.URL.Query().Get("action")),
		MaxRecords: audit.MaxServedAuditRecords,
		MaxBytes:   audit.MaxServedAuditBytes,
	}
	if err := audit.ValidateTool(q.Tool); err != nil {
		if errors.Is(err, audit.ErrUnknownTool) {
			return audit.Query{}, errStatusFrom(http.StatusBadRequest, err)
		}
		return audit.Query{}, err
	}
	if t := r.URL.Query().Get("type"); t != "" {
		for _, name := range strings.Split(t, ",") {
			if name = strings.TrimSpace(name); name != "" {
				q.Types = append(q.Types, name)
			}
		}
	}
	if s := r.URL.Query().Get("since"); s != "" {
		ts, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return audit.Query{}, errStatus(http.StatusBadRequest, "since must be RFC3339")
		}
		q.Since = ts
	}
	if s := r.URL.Query().Get("until"); s != "" {
		ts, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return audit.Query{}, errStatus(http.StatusBadRequest, "until must be RFC3339")
		}
		q.Until = ts
	}
	if s := r.URL.Query().Get("as_of"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return audit.Query{}, errStatus(http.StatusBadRequest, "as_of must be a sequence number")
		}
		q.AsOfSequence = n
	}
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > audit.MaxServedAuditRecords {
			return audit.Query{}, errStatus(http.StatusBadRequest, "limit must be between 1 and 10000")
		}
		q.Limit = n
	}
	if s := r.URL.Query().Get("after"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return audit.Query{}, errStatus(http.StatusBadRequest, "after must be a sequence number")
		}
		q.AfterSequence = n
	}
	if s := r.URL.Query().Get("chain_from"); s != "" {
		if _, err := hex.DecodeString(s); err != nil || len(s) != 64 {
			return audit.Query{}, errStatus(http.StatusBadRequest, "chain_from must be the 64-character chain head of the previous part")
		}
		q.ChainFrom = s
	}
	if about := strings.TrimSpace(r.URL.Query().Get("about")); about != "" {
		stmt, err := a.auditAbout(r.Context(), tenantID, about)
		if err != nil {
			return audit.Query{}, err
		}
		q.About = stmt
	}
	switch r.URL.Query().Get("window") {
	case "", "earliest":
	case "latest":
		q.Latest = true
	default:
		return audit.Query{}, errStatus(http.StatusBadRequest, "window must be earliest or latest")
	}
	return q, nil
}

const maxAuditAboutLength = 256

// auditAbout resolves what an auditor asked about in the caller's tenant and
// states the selection. It resolves identities, certificates and deployment
// targets only, and answers with their identifiers, so a name that belongs to
// none of them learns nothing. Text that resolves to nothing is an empty
// selection, not an error.
func (a *API) auditAbout(ctx context.Context, tenantID, about string) (*audit.About, error) {
	if len(about) > maxAuditAboutLength {
		return nil, errStatus(http.StatusBadRequest, "about must be at most 256 characters")
	}
	if a.store == nil {
		return nil, errStatus(http.StatusInternalServerError, "the read model is not configured")
	}
	found, err := a.store.ResolveAuditAbout(ctx, tenantID, about)
	if err != nil {
		return nil, err
	}
	if found.Matched == store.AboutMatchedNothing {
		stmt := audit.NewAbout(about, "none", "", nil, nil)
		stmt.Note = "Nothing by that name or identifier is known in this tenant, so no records were selected."
		return stmt, nil
	}
	ids := append([]string(nil), found.IdentityIDs...)
	ids = append(ids, found.TargetIDs...)
	for _, c := range found.Certificates {
		ids = append(ids, c.ID, c.Fingerprint)
		// A short serial is a few characters of text that appear inside many
		// unrelated records; the certificate's ID and fingerprint select its own.
		if len(c.Serial) >= minAuditAboutSerialLength {
			ids = append(ids, c.Serial)
		}
	}
	name := ""
	if found.Matched == store.AboutMatchedName {
		name = about
	}
	var cut []string
	for _, kind := range []struct {
		name string
		cut  bool
	}{{"identities", found.IdentitiesCut}, {"certificates", found.CertificatesCut}, {"targets", found.TargetsCut}} {
		if kind.cut {
			cut = append(cut, kind.name)
		}
	}
	stmt := audit.NewAbout(about, found.Matched, name, ids, cut)
	// Who was responsible for a site stands in records that name the owner record, not the
	// site. A certificate asked for by itself is no site, so no owner record is followed for it.
	if len(found.IdentityIDs) > 0 && a.audit != nil {
		former, err := a.audit.OwnersNamed(ctx, tenantID, stmt)
		if err != nil {
			return nil, err
		}
		stmt.FollowOwners(append(former, found.OwnerIDs...))
	}
	if len(cut) > 0 {
		stmt.Note = "More " + strings.Join(cut, ", ") + " belong to this than a selection resolves; the oldest are left out."
	}
	return stmt, nil
}

// minAuditAboutSerialLength is the shortest serial used as text to match.
const minAuditAboutSerialLength = 8

func (a *API) searchAudit(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.audit == nil {
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "audit log is not configured"))
		return
	}
	q, err := a.auditQueryFromRequest(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	view, err := a.audit.SearchReadableView(r.Context(), q)
	if err != nil {
		if errors.Is(err, audit.ErrAuditResultTooLarge) {
			writeAuditResultTooLarge(a, w)
			return
		}
		a.writeError(w, err)
		return
	}
	records, seed, prefix := view.Records, view.PrevHash, view.ArchivedPrefix
	response := map[string]any{"events": records, "count": len(records)}
	if q.About != nil {
		response["about"] = q.About
	}
	if len(view.ReadableEvents) > 0 {
		response["readable_events"] = view.ReadableEvents
	}
	if prefix.RecordCount > 0 {
		response["archived_prefix"] = prefix
	}
	// The events' hashes chain from prev_hash: the tenant's full-chain head
	// before the first event for an unbroken run selected without a content
	// filter, else the archived prefix's head.
	if seed != "" {
		response["prev_hash"] = seed
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) exportAudit(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.audit == nil {
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "audit log is not configured"))
		return
	}
	q, err := a.auditQueryFromRequest(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	format, err := auditanchor.ParseFormat(r.URL.Query().Get("format"))
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	logFrom, err := anchorLogFrom(r)
	if err != nil {
		a.writeError(w, err)
		return
	}

	if format == auditanchor.FormatJWS {
		signed, bundle, err := a.audit.ExportDownload(r.Context(), q)
		if errors.Is(err, audit.ErrAuditResultTooLarge) {
			writeAuditResultTooLarge(a, w)
			return
		}
		if errors.Is(err, audit.ErrJWSExportTooLarge) {
			a.writeProblem(w, problem.New(http.StatusRequestEntityTooLarge,
				"This range is too large for one signed bundle. Run trstctl-cli audit export with the same selection to write it as numbered signed parts, export it as NDJSON (format=ndjson), or narrow the time range.").
				WithExtension("code", "audit_export_too_large"))
			return
		}
		if err != nil {
			a.writeError(w, err)
			return
		}
		anchorLog, err := a.auditAnchorLogProof(r.Context(), tenantID, bundle.Records, logFrom)
		if err != nil {
			a.writeError(w, err)
			return
		}
		anchor, anchorErr := a.anchorAuditExport(r, bundle.ChainHead)
		if anchorErr != nil && anchor.Detail == "" {
			anchor.Detail = "this export could not be externally anchored"
		}
		validation := a.auditValidation(r.Context(), anchor, bundle.Records)
		a.writeJSON(w, http.StatusOK, auditanchor.NewEvidenceEnvelope(signed, bundle.ChainHead, anchor, anchorLog, validation))
		return
	}

	// Record streams are read once. The chain head and anchor are computed from
	// those exact rows, so the final in-file trailer cannot attest a neighboring
	// generation observed by a second query.
	recs, prevHash, err := a.audit.SearchWithSeed(r.Context(), q)
	if err != nil {
		if errors.Is(err, audit.ErrAuditResultTooLarge) {
			writeAuditResultTooLarge(a, w)
			return
		}
		a.writeError(w, err)
		return
	}
	// The archived prefix is part of the proof. Re-sealing from genesis here
	// would emit a trailer naming one seed and rows hashed from another.
	head := auditchain.SealFrom(prevHash, recs)
	anchorLog, err := a.auditAnchorLogProof(r.Context(), tenantID, recs, logFrom)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// Best effort, and honest about it: an export from a deployment with no TSA
	// is unanchored, says so in its own payload, and is still worth having.
	// Failing the export instead would leave an operator with nothing.
	anchor, anchorErr := a.anchorAuditExport(r, head)
	if anchorErr != nil && anchor.Detail == "" {
		anchor.Detail = "this export could not be externally anchored"
	}
	validation := a.auditValidation(r.Context(), anchor, recs)

	w.Header().Set("Content-Type", format.ContentType())
	w.Header().Set("X-Trstctl-Audit-Chain-Head", head)
	w.Header().Set("X-Trstctl-Audit-Anchor", string(anchor.Kind))
	w.WriteHeader(http.StatusOK)
	// A write failure here cannot become a problem response — the status line
	// and headers are already sent. It does not need to: the trailer IS the
	// completeness signal. Every JSON stream format ends with a chain_trailer
	// line, so a consumer that reaches EOF without one knows its download was
	// truncated, and knows it from the file itself rather than from a status
	// code it no longer has access to.
	_ = auditanchor.WriteRecordStream(w, format, auditanchor.RecordStream{
		Records: recs, PrevHash: prevHash, Head: head, Anchor: anchor, FullChain: audit.FullChain(q, recs),
		AnchorLog: anchorLog, Validation: validation,
	})
}

func writeAuditResultTooLarge(a *API, w http.ResponseWriter) {
	a.writeProblem(w, problem.New(http.StatusRequestEntityTooLarge,
		"Audit result exceeds 10000 records or 32 MiB. Narrow the time range or select a smaller record limit; no partial result was returned.").
		WithExtension("code", "audit_result_too_large"))
}

func (a *API) anchorAuditExport(r *http.Request, head string) (auditanchor.Anchor, error) {
	if a.auditAnchor == nil {
		return auditanchor.Anchor{Kind: auditanchor.KindNone, ChainHead: head, Detail: "anchoring requires an Enterprise licence"}, nil
	}
	return a.auditAnchor(r.Context(), head)
}
