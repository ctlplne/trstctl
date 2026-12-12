// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// The digest identifies the original file. The typed payload retains the
// declared service set without hiding free text in an opaque JSON blob.
type ApplicationCatalogReviewed struct {
	TicketOperation  string                  `json:"ticket_operation,omitempty"`
	PreviousReviewID string                  `json:"previous_review_id,omitempty"`
	CatalogSHA256    string                  `json:"catalog_sha256"`
	Catalog          cbom.ApplicationCatalog `json:"catalog"`
}

// ValidFor checks the durable event before append and on replay. The live
// command alone checks expiry, so restoring history works after that date.
func (in ApplicationCatalogReviewed) ValidFor(tenantID string) bool {
	c := in.Catalog
	if in.TicketOperation != "" && (len(in.TicketOperation) != 36 || in.PreviousReviewID == "" || c.Revision != "ticket-sync-"+in.TicketOperation) {
		return false
	}
	digest, ok := strings.CutPrefix(in.CatalogSHA256, "sha256:")
	if !ok || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" ||
		len(in.PreviousReviewID) > 128 || strings.ContainsAny(in.PreviousReviewID, "\r\n\x00") ||
		!c.Complete || c.TenantID != tenantID || len(c.ApplicationID) > 512 || strings.ContainsAny(c.ApplicationID, "\r\n") ||
		len(c.Source) > 256 || len(c.Revision) > 256 || len(c.Services) > store.MaxApplicationIdentities {
		return false
	}
	return c.Validate() == nil
}

func (in ApplicationCatalogReviewed) Receipt(e events.Event) store.ApplicationCatalogReview {
	r := store.ApplicationCatalogReview{ReviewID: e.ID, PreviousReviewID: in.PreviousReviewID, ReviewedAt: e.Time, CatalogSHA256: in.CatalogSHA256}
	if in.TicketOperation != "" {
		r.Reviewer = "ticket-sync:" + in.TicketOperation
	} else if e.Actor != nil {
		r.Reviewer = e.Actor.Subject
	}
	return r
}

func (p *Projector) applyApplicationCatalogReview(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var in ApplicationCatalogReviewed
	if err := decode(e, &in); err != nil {
		return err
	}
	if !in.ValidFor(e.TenantID) || in.PreviousReviewID == e.ID {
		return errors.New("invalid application catalog review")
	}
	// A later replay can occur after the source expires. Only the live
	// comparison considers freshness. Expiry cannot erase the approved list.
	raw, err := json.Marshal(in.Catalog)
	if err != nil {
		return err
	}
	return p.store.ApplyApplicationCatalogReviewTx(ctx, tx, e.TenantID, in.Catalog.ApplicationID, e.Sequence, in.Receipt(e), raw)
}

func applicationCatalogPolicy() events.PrivacyEventPolicy {
	const group = "/catalog/services/*"
	const cert = group + "/certificates/*"
	const target = cert + "/targets/*"
	const client = cert + "/client_reports/*"
	const trace = group + "/trace"
	const call = trace + "/calls/*"
	const input = trace + "/inputs/*"
	const process = trace + "/instances/*"
	const exact = events.PrivacyFieldOpaqueExact
	const plan = group + "/change"
	const report = plan + "/report"
	const decision = report + "/approval"
	const exception = report + "/exception"
	return privacyRules(
		privacyRule("/ticket_operation", exact), privacyRule("/previous_review_id", exact), privacyRule("/catalog_sha256", exact),
		privacyRule("/catalog/tenant_id", exact), privacyRule("/catalog/application_id", exact),
		privacyRule("/catalog/source", exact), privacyRule("/catalog/revision", exact),
		privacyRule(group+"/service", exact), privacyRule(group+"/environment", exact), privacyRule(group+"/owner_id", exact),
		privacyRule(group+"/business_impact", events.PrivacyFieldFreeTextClear),
		privacyRule(group+"/depends_on/*/service", exact), privacyRule(group+"/depends_on/*/environment", exact),
		privacyRule(plan+"/system", exact), privacyRule(plan+"/ticket_id", exact), privacyRule(plan+"/reason", events.PrivacyFieldFreeTextClear),
		privacyRule(report+"/revision", exact), privacyRule(report+"/status", exact), privacyRule(report+"/assignee", events.PrivacyFieldIdentityExact),
		privacyRule(decision+"/id", exact), privacyRule(decision+"/by", events.PrivacyFieldIdentityExact), privacyRule(decision+"/scope_digest", exact), privacyRule(decision+"/decision", exact),
		privacyRule(exception+"/id", exact), privacyRule(exception+"/by", events.PrivacyFieldIdentityExact), privacyRule(exception+"/scope_digest", exact), privacyRule(exception+"/reason", events.PrivacyFieldFreeTextClear),
		privacyRule(trace+"/source_report", exact), privacyRule(trace+"/build_record", exact), privacyRule(trace+"/runtime_record", exact),
		privacyRule(trace+"/repository", exact), privacyRule(trace+"/commit", exact), privacyRule(trace+"/image_digest", exact),
		privacyRule(call+"/file", exact), privacyRule(call+"/digest", exact), privacyRule(call+"/symbol", exact),
		privacyRule(call+"/language", exact), privacyRule(call+"/library", exact), privacyRule(call+"/algorithm", exact),
		privacyRule(trace+"/skipped/*/file", exact), privacyRule(trace+"/skipped/*/reason", exact),
		privacyRule(input+"/file", exact), privacyRule(input+"/digest", exact), privacyRule(input+"/library", exact), privacyRule(input+"/version", exact),
		privacyRule(process+"/identity_id", exact), privacyRule(process+"/target_id", exact), privacyRule(process+"/revision", exact),
		privacyRule(process+"/address", exact), privacyRule(process+"/process", exact), privacyRule(process+"/image_digest", exact),
		privacyRule(cert+"/pilot/id", exact), privacyRule(cert+"/pilot/authority_id", exact), privacyRule(cert+"/pilot/key_digest", exact),
		privacyRule(cert+"/clients/*", exact), privacyRule(client+"/client", exact), privacyRule(client+"/target_id", exact),
		privacyRule(client+"/scope_digest", exact), privacyRule(client+"/outcome", exact), privacyRule(client+"/observed_fingerprint", exact), privacyRule(client+"/evidence_digest", exact),
		privacyRule(cert+"/identity_id", exact), privacyRule(cert+"/review_id", exact), privacyRule(cert+"/direction", exact), privacyRule(cert+"/fingerprint", exact),
		privacyRule(target+"/target_id", exact), privacyRule(target+"/revision", exact))
}
