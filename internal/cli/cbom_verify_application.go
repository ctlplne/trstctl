// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"reflect"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

func verifyApplicationUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli cbom verify-application --catalog change.json --audit-jwks pinned.json (--bundle evidence.zip | --export snapshot.json [--previous-catalog before.json] [--before-export before.json [--bundle-out evidence.zip]]) [--assurance-file record.json ...] [--require-assurance] [--trace-file original.json ...] [--require-traces] [--client-receipts clients.json] [--require-clients] [--ticket-readings tickets.json] [--require-tickets] [--require-recovery-history]")
	_, _ = fmt.Fprintln(w, "Use the original service list and independently pinned public audit keys. The recheck ages the saved observations without contacting live services.")
	_, _ = fmt.Fprintln(w, "Exit 0 means complete evidence for the active review at capture that still meets the time limits. Exit 3 means historical, incomplete or stale evidence. Exit 1 means verification failed. Exit 2 means incorrect command usage.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli cbom verify-application --export application.json --catalog change.json --audit-jwks audit.jwks.json --previous-catalog before.json")
	_, _ = fmt.Fprintln(w, "Compare two captures of the same list, or add --previous-catalog for consecutive reviews. A bundle contains both exports and original lists. Keep trusted keys and the approved final list separately.")
	_, _ = fmt.Fprintln(w, "Use --ticket-readings for a JSON array of original ticket observations. Use --require-tickets to compare the decision and any exception for each service in both reviews.")
	_, _ = fmt.Fprintln(w, "Use --require-recovery-history for a final rollback. Supply signed records of both the restored and displaced certificates with --assurance-file.")
	_, _ = fmt.Fprintln(w, "Supply --assurance-file once per signed certificate record. Use --require-assurance to check every selected certificate, including predecessors for rollback.")
	_, _ = fmt.Fprintln(w, "Use --client-receipts for the original client result array across both captures. Use --require-clients to require a client list and matching receipts for each certificate.")
	_, _ = fmt.Fprintln(w, "Repeat --trace-file for each distinct source report, build record and runtime record across the selected reports. Use --require-traces to require original records for every service in both captures.")
}

type checkedApplication struct {
	TicketReadings         []matchedTicket                `json:"matched_ticket_readings,omitempty"`
	DisplacedRecords       []applicationCertificateRecord `json:"displaced_certificate_records,omitempty"`
	VerifiedClientReceipts int                            `json:"verified_client_receipts"`
	UnlinkedIdentities     []string                       `json:"identities_without_certificate_records,omitempty"`
	CertificateRecords     []applicationCertificateRecord `json:"certificate_records,omitempty"`
	TraceFiles             traceFileCheck                 `json:"trace_files"`
	ReviewID               string                         `json:"review_id"`
	Active                 bool                           `json:"active_at_export"`
	Reviewer               string                         `json:"reviewer"`
	ReviewedAt             time.Time                      `json:"reviewed_at"`
	CatalogSHA256          string                         `json:"catalog_sha256"`
	PreviousReviewID       string                         `json:"previous_review_id,omitempty"`
	PreviousFileVerified   bool                           `json:"previous_file_verified"`
	BOMSHA256              string                         `json:"bom_sha256"`
	Changes                []cbom.CatalogChange           `json:"catalog_changes"`
	Comparison             cbom.CatalogComparison         `json:"comparison"`
	Rechecked              cbom.CatalogComparison         `json:"rechecked"`
	Limits                 []string                       `json:"limits"`
	Before                 *checkedApplication            `json:"before,omitempty"`
	ListenerChanges        []listenerChange               `json:"listener_changes,omitempty"`
	proof                  cbom.ApplicationProof
}

func runVerifyApplication(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom verify-application", flag.ContinueOnError)
	fs.SetOutput(stderr)
	export := fs.String("export", "", "signed application coverage export")
	catalog := fs.String("catalog", "", "original reviewed service list")
	pin := fs.String("audit-jwks", "", "previously pinned public audit keys")
	before := fs.String("previous-catalog", "", "original file from the preceding review")
	first := fs.String("before-export", "", "earlier signed export from the same review or the one it replaced")
	bundle := fs.String("bundle", "", "offline archive of both signed exports and service lists")
	out := fs.String("bundle-out", "", "save both checked exports and original lists to a new ZIP file")
	clientFile := fs.String("client-receipts", "", "JSON array of the client test receipts from both reviews")
	requireClients := fs.Bool("require-clients", false, "require client lists and original receipts for each certificate")
	ticketFile := fs.String("ticket-readings", "", "JSON array of observations from the ticket system for both reviews")
	requireTickets := fs.Bool("require-tickets", false, "require matching independent ticket readings and decisions for every service")
	requireRecovery := fs.Bool("require-recovery-history", false, "require both signed certificate histories for a final rollback")
	var historyFiles []string
	requireAssurance := fs.Bool("require-assurance", false, "require signed records for all reviewed certificate selections")
	fs.Func("assurance-file", "signed certificate assurance record, once per distinct selected certificate", func(path string) error {
		if path == "" || len(historyFiles) >= maxTraceFiles {
			return errors.New("provide at most 1024 nonempty certificate evidence file names")
		}
		historyFiles = append(historyFiles, path)
		return nil
	})
	var originals []string
	requireTraces := fs.Bool("require-traces", false, "require original trace files for every selected service")
	fs.Func("trace-file", "original source report, build record or runtime record, once per distinct file", func(path string) error {
		if path == "" || len(originals) >= maxTraceFiles {
			return errors.New("supply a nonempty file name for each of at most 1024 original trace files")
		}
		originals = append(originals, path)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *catalog == "" || *pin == "" || (*bundle == "") == (*export == "") ||
		(*out != "" && *first == "") || (*bundle != "" && (*ticketFile != "" || *clientFile != "" || *before != "" || *first != "" || len(originals)+len(historyFiles) > 0)) {
		verifyApplicationUsage(stderr)
		return 2
	}
	report, err := verifyApplicationFiles(applicationFiles{ticketFile: *ticketFile, requireTickets: *requireTickets, requireRecovery: *requireRecovery, clientFile: *clientFile, requireClients: *requireClients, export: *export, catalog: *catalog, pin: *pin, previous: *before, baseline: *first, bundle: *bundle, output: *out, traceFiles: originals, assuranceFiles: historyFiles, requireAssurance: *requireAssurance || *requireRecovery, requireTraces: *requireTraces}, time.Now().UTC())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		_, _ = fmt.Fprintf(stderr, "error writing verified application report: %v\n", err)
		return 1
	}
	if !report.Active || report.Comparison.State != report.Rechecked.State || (report.Rechecked.State != "verified" && report.Rechecked.State != "rolled_back") {
		return 3
	}
	return 0
}

func matchReviewedFile(raw []byte, scope cbom.ReviewedScope) error {
	if "sha256:"+crypto.SHA256Hex(raw) != scope.Review.CatalogSHA256 {
		return errors.New("original catalog file digest does not match the review")
	}
	var c cbom.ApplicationCatalog
	if cbom.DecodeApplicationCatalog(raw, &c) != nil || !reflect.DeepEqual(c, scope.Catalog) {
		return errors.New("catalog contents do not match the signed service list")
	}
	return nil
}

func checkApplicationProof(export, catalog, before []byte, keys *jose.JWKSet, now time.Time) (checkedApplication, error) {
	var out checkedApplication
	doc, err := verifyCBOMExportBytes(export, keys)
	if err != nil {
		return out, err
	}
	if _, err := keys.VerifyJSF(doc); err != nil {
		return out, err
	}
	var bill cbom.CycloneDXBOM
	if json.Unmarshal(doc, &bill) != nil || bill.BOMFormat != "CycloneDX" || !cbom.SupportedExportVersion(bill.SpecVersion) {
		return out, errors.New("expected a signed CycloneDX application coverage document")
	}
	var applications, records []string
	for _, property := range bill.Metadata.Properties {
		switch property.Name {
		case cbom.CoverageApplicationProperty:
			applications = append(applications, property.Value)
		case cbom.CoverageEvidenceProperty:
			records = append(records, property.Value)
		}
	}
	if len(applications) != 1 || len(records) != 1 {
		return out, errors.New("expected exactly one application and its coverage evidence")
	}
	var p cbom.ApplicationProof
	if json.Unmarshal([]byte(records[0]), &p) != nil || applications[0] != p.Selected.Catalog.ApplicationID || bill.Metadata.Timestamp != p.AsOf.UTC().Format(time.RFC3339) || p.AsOf.After(now) {
		return out, errors.New("application name or observation time disagrees with the coverage document or local clock")
	}
	if err := p.Validate(); err != nil {
		return out, err
	}
	if err := matchReviewedFile(catalog, p.Selected); err != nil {
		return out, err
	}
	if before != nil {
		if p.Previous == nil {
			return out, errors.New("the selected review has no preceding catalog")
		}
		if err := matchReviewedFile(before, *p.Previous); err != nil {
			return out, fmt.Errorf("earlier review: %w", err)
		}
	}
	fresh, err := cbom.CompareInventory(now, p.Selected.Catalog, p.Readings)
	if err != nil {
		return out, err
	}
	r := p.Selected.Review
	return checkedApplication{
		ReviewID: r.ReviewID, Active: p.ActiveReviewID == r.ReviewID, Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt,
		PreviousReviewID: r.PreviousReviewID, PreviousFileVerified: before != nil, CatalogSHA256: r.CatalogSHA256,
		proof:     p,
		BOMSHA256: "sha256:" + crypto.SHA256Hex(doc), Changes: p.Changes, Comparison: p.Comparison, Rechecked: fresh, Limits: p.Limits,
	}, nil
}
