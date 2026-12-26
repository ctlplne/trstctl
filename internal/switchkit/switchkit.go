// SPDX-License-Identifier: BUSL-1.1

// Package switchkit reads another certificate-management product's exports
// and maps them onto trstctl (A265). It describes formats, never products: an
// export is CSV with a header row or JSON, and a column map renames the
// export's own headers onto the fields below. Every input row gets exactly
// one outcome, so nothing an export carried is dropped without a reason.
package switchkit

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/adcsdb"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// Format names the export shape this package reads.
const Format = "trstctl.switching-export/v1"

// Fields are the canonical fields an export row may carry.
var Fields = []string{
	"certificate_pem", "fingerprint_sha256", "certificate_status", "common_name", "sans", "serial", "issuer", "not_after",
	"folder", "application", "environment", "owner_email", "owner_name", "renewal_managed", "renewal_window_days",
	"key_algorithm", "endpoints", "inventory_only", "cutover_approval_required", "source_policy", "source_ca_account", "source_deployment_target",
}

// Limits on one export.
const (
	MaxRows         = 50000
	MaxBytes        = 20 << 20
	MaxFieldsPerRow = 256
)

// Outcomes a row can have.
const (
	OutcomeMapped         = "mapped"
	OutcomeMappedWithGaps = "mapped_with_gaps"
	OutcomeDuplicate      = "duplicate"
	OutcomeUnparseable    = "unparseable"
	OutcomeExpired        = "expired"
	OutcomeWithheld       = "withheld"
)

// Row is one export row after the column map, before mapping.
type Row struct {
	// ResolvedOwnerID is set only after a tenant-owner lookup. Export columns cannot set it.
	ResolvedOwnerID string
	Number          int
	Fields          map[string]string
	UnmappedCount   int
	UnmappedColumns []string
}

// SourceRoute carries the names the previous manager used for this certificate.
// Destination IDs are chosen separately by the operator.
type SourceRoute struct {
	// The choice remains mandatory if privacy erasure clears a former manager's display name.
	PolicyNamed      bool   `json:"policy_named,omitempty"`
	CAAccountNamed   bool   `json:"ca_account_named,omitempty"`
	Policy           string `json:"policy,omitempty"`
	CAAccount        string `json:"ca_account,omitempty"`
	DeploymentTarget string `json:"deployment_target,omitempty"`
	Conflict         bool   `json:"conflict,omitempty"`
	InventoryOnly    bool   `json:"inventory_only,omitempty"`
}

func mergeRouteName(existing *string, name string) bool {
	if name == "" {
		return false
	}
	if *existing == "" {
		*existing = name
	}
	return *existing != name
}

func (r *Mapped) mergeSourceRoute(route *SourceRoute) {
	if route == nil {
		return
	}
	if r.SourceRoute == nil {
		copy := *route
		r.SourceRoute = &copy
		return
	}
	existing := r.SourceRoute
	existing.InventoryOnly = existing.InventoryOnly || route.InventoryOnly
	existing.PolicyNamed = existing.PolicyNamed || route.PolicyNamed
	existing.CAAccountNamed = existing.CAAccountNamed || route.CAAccountNamed
	policy := mergeRouteName(&existing.Policy, route.Policy)
	account := mergeRouteName(&existing.CAAccount, route.CAAccount)
	target := mergeRouteName(&existing.DeploymentTarget, route.DeploymentTarget)
	existing.Conflict = existing.Conflict || route.Conflict || policy || account || target
}

// Mapped is one row's outcome and what it maps to.
type Mapped struct {
	SourceRoute             *SourceRoute `json:"source_route,omitempty"`
	CutoverApprovalRequired *bool        `json:"cutover_approval_required,omitempty"`
	UnmappedCount           int          `json:"unmapped_count,omitempty"`
	UnmappedColumns         []string     `json:"unmapped_columns,omitempty"`
	Row                     int          `json:"row"`
	Outcome                 string       `json:"outcome"`
	Gaps                    []string     `json:"gaps,omitempty"`
	Reason                  string       `json:"reason,omitempty"`
	DuplicateOf             int          `json:"duplicate_of,omitempty"`
	Fingerprint             string       `json:"fingerprint_sha256,omitempty"`
	CommonName              string       `json:"common_name,omitempty"`
	SANs                    []string     `json:"sans,omitempty"`
	Serial                  string       `json:"serial,omitempty"`
	Issuer                  string       `json:"issuer,omitempty"`
	NotAfter                time.Time    `json:"not_after,omitempty"`
	KeyAlgorithm            string       `json:"key_algorithm,omitempty"`
	Folder                  string       `json:"folder,omitempty"`
	Application             string       `json:"application,omitempty"`
	Environment             string       `json:"environment,omitempty"`
	OwnerEmail              string       `json:"owner_email,omitempty"`
	OwnerName               string       `json:"owner_name,omitempty"`
	OwnerID                 string       `json:"owner_id,omitempty"`
	Endpoints               []string     `json:"endpoints,omitempty"`
	RenewalDays             int          `json:"renewal_window_days,omitempty"`
	HasPEM                  bool         `json:"has_pem"`
	// DER is the certificate's own bytes when the export carried them.
	DER []byte `json:"-"`
	// KnownCertificateID is the inventory certificate a mapped row already
	// is: applying links the row to it and never rewrites it.
	KnownCertificateID string `json:"known_certificate_id,omitempty"`
}

// FolderPolicy is a folder's renewal settings, proposed as a profile.
type FolderPolicy struct {
	Folder       string   `json:"folder"`
	Profile      string   `json:"profile"`
	Rows         int      `json:"rows"`
	RenewalDays  int      `json:"renewal_window_days,omitempty"`
	KeyAlgorithm string   `json:"key_algorithm,omitempty"`
	Conflicts    []string `json:"conflicts,omitempty"`
}

// OwnerMatch is an owner the export names for one application group: an
// existing one, or one to create. An owner is one email in one application
// group, so the application view groups its certificates.
type OwnerMatch struct {
	Email       string `json:"email"`
	Name        string `json:"name,omitempty"`
	Application string `json:"application,omitempty"`
	Environment string `json:"environment,omitempty"`
	OwnerID     string `json:"owner_id,omitempty"`
	Create      bool   `json:"create"`
	Rows        int    `json:"rows"`
	// Missing names what the export does not say about an owner it creates,
	// so the owner is not complete: it needs an application and an environment.
	Missing []string `json:"missing,omitempty"`
}

// OwnerKey is how an owner is matched: its email (any case) in its
// application group.
func OwnerKey(email, application string) string {
	return strings.ToLower(strings.TrimSpace(email)) + "\x00" + strings.TrimSpace(application)
}

// Report is the mapping report: every row's outcome, and what the export's
// folders, owners and application groups become.
type Report struct {
	Format       string         `json:"format"`
	Rows         int            `json:"rows"`
	Counts       map[string]int `json:"counts"`
	GapCounts    map[string]int `json:"gap_counts"`
	Items        []Mapped       `json:"items"`
	Folders      []FolderPolicy `json:"folders"`
	Owners       []OwnerMatch   `json:"owners"`
	Applications []string       `json:"applications"`
	// Known counts the mapped rows already in the inventory.
	Known  int    `json:"known"`
	Digest string `json:"digest"`
}

// RecordsInventory reports whether the reviewed row can record or link a
// certificate. Only the two mapped outcomes can enter a renewal wave.
func (m Mapped) RecordsInventory() bool {
	return m.Outcome == OutcomeMapped || m.Outcome == OutcomeMappedWithGaps ||
		(m.Outcome == OutcomeExpired && !m.NotAfter.IsZero() && m.SourceRoute != nil && m.SourceRoute.InventoryOnly)
}

// MarkKnown records which reviewed rows are already in the inventory
// (fingerprint → certificate ID) and binds that into the digest, so an import
// applies against the inventory that was reviewed.
func (r *Report) MarkKnown(known map[string]string) {
	r.Known = 0
	for i := range r.Items {
		m := &r.Items[i]
		m.KnownCertificateID = ""
		if !m.RecordsInventory() {
			continue
		}
		if id, ok := known[m.Fingerprint]; ok {
			m.KnownCertificateID = id
			r.Known++
		}
	}
	r.Digest = digest(*r)
}

// ExistingOwners maps an OwnerKey to an owner ID in the tenant.
type ExistingOwners map[string]string

// BindExport pins the reviewed bytes and header mapping as well as the
// matched inventory and owners. Only the resulting digest is retained.
func (r *Report) BindExport(data []byte, columnMap map[string]string) {
	if columnMap == nil {
		columnMap = map[string]string{}
	}
	// A string-to-string map has no unsupported JSON values. The encoder
	// sorts the keys, so the order of submitted mappings is immaterial.
	mapping, _ := json.Marshal(columnMap)
	r.Digest = "sha256:" + crypto.SHA256Hex([]byte("switching-export-review-v2\n"+crypto.SHA256Hex(data)+"\n"+crypto.SHA256Hex(mapping)+"\n"+r.Digest))
}

// Parse reads an export (CSV or JSON, detected from its first byte) through
// columnMap (export header → canonical field; a header already named after a
// field needs no entry).
func Parse(data []byte, columnMap map[string]string) ([]Row, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("switchkit: export is larger than %d bytes", MaxBytes)
	}
	if privateKeyPEMHeader.Match(data) {
		return nil, errors.New("switchkit: remove private keys before importing a public certificate inventory")
	}
	for header, field := range columnMap {
		if !validField(field) {
			return nil, fmt.Errorf("switchkit: column map sends %q to unknown field %q", header, field)
		}
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\uFEFF")))
	if len(trimmed) == 0 {
		return nil, errors.New("switchkit: export is empty")
	}
	var rows []Row
	var err error
	if trimmed[0] == '[' || trimmed[0] == '{' {
		rows, err = parseJSON(trimmed, columnMap)
	} else {
		rows, err = parseCSV(trimmed, columnMap)
	}
	if err != nil {
		return nil, err
	}
	if len(rows) > MaxRows {
		return nil, fmt.Errorf("switchkit: export has %d rows, more than %d", len(rows), MaxRows)
	}
	return rows, nil
}

func validField(f string) bool {
	for _, known := range Fields {
		if f == known {
			return true
		}
	}
	return false
}

func canonical(header string, columnMap map[string]string) string {
	h := strings.ToLower(strings.TrimSpace(header))
	h = strings.NewReplacer(" ", "_", "-", "_").Replace(h)
	// Native CA lifecycle evidence still applies if the operator remaps
	// other report columns. The requester and template remain source facts.
	switch h {
	case "request_disposition", "request.disposition":
		return "adcs_request_disposition"
	case "revocation_date", "request.revokedwhen":
		return "adcs_revocation_date"
	}
	if f, ok := columnMap[header]; ok {
		return f
	}
	// These are public certificate facts found in ordinary inventory reports.
	// Seat IDs, requesters, approvers and provider names do not identify local
	// owners, approval policies or signing accounts.
	switch h {
	case "status", "source_status", "revocation_status":
		return "certificate_status"
	case "thumbprint_(sha256)", "sha256_hash", "sha256_thumbprint", "fingerprint":
		return "fingerprint_sha256"
	case "rawcertificate", "binary_certificate":
		return "adcs_public_certificate"
	case "issued_common_name":
		return "common_name"
	case "serial_number", "serialnumber":
		return "serial"
	case "issuing_ca", "issuer_common_name":
		return "issuer"
	case "subject_alt_name", "subject_alternative_names":
		return "sans"
	case "expires", "valid_to_(gmt)", "certificate_expiration_date":
		return "not_after"
	}
	if validField(h) {
		return h
	}
	return ""
}

// AD CS reports can carry their binary certificate as a public PEM or
// base64-encoded DER. Validate one certificate before using it as row evidence.
func adcsPublicCertificate(value string) (string, error) {
	if len(value) > certinfo.MaxPublicCertificatePEMBytes {
		return "", errors.New("AD CS public certificate exceeds the size limit")
	}
	raw := []byte(value)
	if !strings.HasPrefix(value, "-----BEGIN CERTIFICATE-----") {
		der, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil {
			return "", errors.New("AD CS binary certificate requires one public PEM or base64 DER certificate")
		}
		raw = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	certificate, err := certinfo.CanonicalCertificatePEM(raw)
	if err != nil {
		return "", errors.New("AD CS binary certificate does not contain one valid X.509 certificate")
	}
	return strings.TrimSpace(string(certificate)), nil
}

// Multiple headings can name the same canonical field. A row may confirm
// the value twice, but a conflict needs the operator's decision.
func (r *Row) setField(field, value string) {
	switch field {
	case "adcs_public_certificate":
		if value == "" || strings.EqualFold(value, "EMPTY") {
			return
		}
		certificate, err := adcsPublicCertificate(value)
		if err != nil {
			r.Fields["_error"] = err.Error()
			return
		}
		field, value = "certificate_pem", certificate
	case "adcs_request_disposition":
		// certutil prints the numeric disposition alone or followed by a
		// localized label ("20 -- Issued"). Only its CA-defined code counts.
		code, _, _ := strings.Cut(value, " -- ")
		number, err := strconv.Atoi(strings.TrimSpace(code))
		disposition := adcsdb.DispositionUnknown
		if err == nil {
			disposition = adcsdb.MapDisposition(number)
		}
		field, value = "certificate_status", string(disposition)
	case "adcs_revocation_date":
		if value == "" || strings.EqualFold(value, "EMPTY") {
			return
		}
		field, value = "certificate_status", "revocation_recorded"
	}
	if field == "inventory_only" {
		// A later column cannot undo a source restriction. Unknown nonempty
		// values are retained for inspection and need another export before use.
		if value != "" && !strings.EqualFold(value, "false") {
			r.Fields[field] = "true"
		}
		return
	}
	if field == "certificate_status" {
		next := strings.ToLower(strings.TrimSpace(value))
		if next != "" {
			// Any non-active disposition wins, whichever column comes first.
			if sourceStatusRefusal(r.Fields[field]) == "" {
				r.Fields[field] = next
			}
		}
		return
	}
	if field == "" || value == "" || (r.Fields["_error"] != "" && field != "fingerprint_sha256" && field != "certificate_pem") {
		return
	}
	switch field {
	case "source_policy", "source_ca_account", "source_deployment_target":
		if len(value) > 512 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			r.Fields["_error"] = field + " must be a single name of at most 512 bytes"
			return
		}
	}
	if field == "cutover_approval_required" {
		switch strings.ToLower(value) {
		case "true", "yes", "1":
			value = "true"
		case "false", "no", "0":
			value = "false"
		default:
			r.Fields["_error"] = "cutover_approval_required must be true or false"
			return
		}
	}
	if previous, ok := r.Fields[field]; ok && previous != value {
		r.Fields["_error"] = "conflicting export values map to " + field + "; choose one source column and preview again"
		return
	}
	r.Fields[field] = value
}

// Keep bounded heading examples for the submitter's preview. Values from
// unsupported fields never enter an import event or the inventory.
func (r *Row) unmapped(header string) {
	r.UnmappedCount++
	if len(r.UnmappedColumns) < 8 && len(header) > 0 && len(header) <= 96 && strings.IndexFunc(header, unicode.IsControl) < 0 {
		r.UnmappedColumns = append(r.UnmappedColumns, header)
	}
}

func parseCSV(data []byte, columnMap map[string]string) ([]Row, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("switchkit: read CSV header: %w", err)
	}
	if len(header) > MaxFieldsPerRow {
		return nil, fmt.Errorf("switchkit: CSV header has more than %d fields", MaxFieldsPerRow)
	}
	fields := make([]string, len(header))
	for i, h := range header {
		fields[i] = canonical(h, columnMap)
	}
	var rows []Row
	// A CSV row is numbered by the line it starts on (the header is line 1),
	// so an operator finds it in the file even past a quoted line break.
	for {
		record, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if len(rows) >= MaxRows {
			return nil, tooManyRows()
		}
		if len(record) > MaxFieldsPerRow {
			return nil, fmt.Errorf("switchkit: CSV row has more than %d fields", MaxFieldsPerRow)
		}
		if err != nil {
			// A malformed line is a row with a reason, not a stop: later rows
			// still count.
			line := 0
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) {
				line = parseErr.StartLine
			}
			if line <= 0 {
				line = len(rows) + 2
			}
			rows = append(rows, Row{Number: line, Fields: map[string]string{"_error": err.Error()}})
			continue
		}
		line, _ := r.FieldPos(0)
		row := Row{Number: line, Fields: map[string]string{}}
		if len(record) > len(fields) {
			row.Fields["_error"] = "the CSV row has more columns than the header; correct the row and preview again"
			rows = append(rows, row)
			continue
		}
		for _, field := range fields[len(record):] {
			if field == "adcs_request_disposition" {
				row.setField(field, "")
			}
		}
		for i, value := range record {
			value = strings.TrimSpace(value)
			if fields[i] == "" && value != "" {
				row.unmapped(header[i])
			} else {
				row.setField(fields[i], value)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func parseJSON(data []byte, columnMap map[string]string) ([]Row, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("switchkit: read JSON export: %w", err)
	}
	var rows []Row
	switch start {
	case json.Delim('['):
		rows, err = parseJSONArray(dec, columnMap)
	case json.Delim('{'):
		rows, err = parseExportObject(dec, columnMap)
	default:
		return nil, errors.New("switchkit: JSON export must be an array or object")
	}
	if err != nil {
		return nil, fmt.Errorf("switchkit: read JSON export: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("switchkit: JSON export has trailing data")
	}
	return rows, nil
}

func tooManyRows() error {
	return fmt.Errorf("switchkit: export has %d rows, more than %d", MaxRows+1, MaxRows)
}

func parseJSONArray(dec *json.Decoder, columnMap map[string]string) ([]Row, error) {
	var rows []Row
	for dec.More() {
		if len(rows) >= MaxRows {
			return nil, tooManyRows()
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("switchkit: read JSON row: %w", err)
		}
		row, err := parseJSONRow(raw, len(rows)+1, columnMap)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	if end, err := dec.Token(); err != nil || end != json.Delim(']') {
		return nil, errors.New("switchkit: JSON certificate array is incomplete")
	}
	return rows, nil
}

func parseJSONRow(raw []byte, number int, columnMap map[string]string) (Row, error) {
	row := Row{Number: number, Fields: map[string]string{}}
	if bytes.Equal(raw, []byte("null")) {
		return row, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return Row{}, fmt.Errorf("switchkit: JSON row %d must be an object", number)
	}
	fields := 0
	for dec.More() {
		fields++
		if fields > MaxFieldsPerRow {
			return Row{}, fmt.Errorf("switchkit: JSON row has more than %d fields", MaxFieldsPerRow)
		}
		key, err := dec.Token()
		if err != nil {
			return Row{}, fmt.Errorf("switchkit: read JSON row: %w", err)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return Row{}, fmt.Errorf("switchkit: read JSON row: %w", err)
		}
		field := canonical(key.(string), columnMap)
		if field == "" {
			if !bytes.Equal(value, []byte("null")) && !bytes.Equal(value, []byte(`""`)) {
				row.unmapped(key.(string))
			}
			continue
		}
		mapped, ok, err := jsonFieldValue(value)
		if err != nil {
			return Row{}, fmt.Errorf("switchkit: read JSON row: %w", err)
		}
		if ok {
			row.setField(field, mapped)
		} else if field == "adcs_request_disposition" || (field == "adcs_revocation_date" && !bytes.Equal(value, []byte("null"))) {
			row.setField("certificate_status", "unrecognized")
		} else if field == "inventory_only" && !bytes.Equal(value, []byte("null")) {
			row.setField(field, "true")
		} else if field == "certificate_status" && !bytes.Equal(value, []byte("null")) {
			row.setField(field, "unrecognized")
		} else if !bytes.Equal(value, []byte("null")) && row.Fields["_error"] == "" {
			row.Fields["_error"] = "unsupported JSON value for " + field + "; use a scalar or a list of text values and preview again"
		}
	}
	return row, nil
}

func jsonFieldValue(raw []byte) (string, bool, error) {
	switch raw[0] {
	case '"':
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", false, err
		}
		return strings.TrimSpace(value), true, nil
	case 't', 'f':
		return string(raw), true, nil
	case '[':
		dec := json.NewDecoder(bytes.NewReader(raw))
		if _, err := dec.Token(); err != nil {
			return "", false, err
		}
		var result strings.Builder
		for dec.More() {
			var item json.RawMessage
			if err := dec.Decode(&item); err != nil {
				return "", false, err
			}
			if len(item) == 0 || item[0] != '"' {
				return "", false, nil
			}
			var text string
			if err := json.Unmarshal(item, &text); err != nil {
				return "", false, err
			}
			if text = strings.TrimSpace(text); text != "" {
				if result.Len() > 0 {
					result.WriteByte(',')
				}
				result.WriteString(text)
			}
		}
		return result.String(), true, nil
	case 'n', '{':
		return "", false, nil
	default:
		// Preserve plain integer identifiers exactly, including certificate
		// serials too large for float64. Keep decimal and exponent
		// normalization for exports that encode renewal days as 3e1.
		if !bytes.ContainsAny(raw, ".eE") {
			return string(raw), true, nil
		}
		var value float64
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", false, err
		}
		return strconv.FormatFloat(value, 'f', -1, 64), true, nil
	}
}

var hexFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
var privateKeyPEMHeader = regexp.MustCompile(`(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)

func normalizeFingerprint(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s)))
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			t = t.UTC()
			if !ValidNotAfter(t) {
				return time.Time{}, fmt.Errorf("not_after %q is outside the supported UTC years 0001-9999", s)
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("not_after %q is not a date", s)
}

// ValidNotAfter is the window both JSON event encoding and PostgreSQL can
// project. Convert to UTC first: a timezone offset can cross a year boundary.
func ValidNotAfter(t time.Time) bool {
	year := t.UTC().Year()
	return year >= 1 && year <= 9999
}

// normalizeFolder turns "a\b / c" into "a/b/c".
func normalizeFolder(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' })
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "/")
}

var profileUnsafe = regexp.MustCompile(`[^a-z0-9-]+`)

// ProfileName is the profile a folder's policy is proposed as.
func ProfileName(folder string) string {
	name := strings.Trim(profileUnsafe.ReplaceAllString(strings.ToLower(strings.ReplaceAll(folder, "/", "-")), "-"), "-")
	if name == "" {
		name = "root"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	return "switched-" + name
}

// These are claims from the former manager. They can withhold import, but
// never revoke or otherwise change a certificate already in this installation.
func sourceStatusRefusal(status string) string {
	switch status {
	case "", "active", "valid", "issued":
		return ""
	case "revocation_recorded":
		return "The source records a revocation date. Verify the certificate with the issuing CA before importing."
	case "revoked", "superseded", "retired", "expired", "suspended", "pending", "denied", "failed":
		return "The source reports this certificate as " + status + ". It cannot enter active inventory from this export."
	default:
		return "The source status is not recognized as active. Reconcile it with the previous manager before importing."
	}
}

// Map gives every row exactly one outcome and works out the folders, owners
// and application groups the export carries.
func Map(rows []Row, existing ExistingOwners, now time.Time) Report {
	report := Report{Format: Format, Rows: len(rows), Counts: map[string]int{}, GapCounts: map[string]int{},
		Items: make([]Mapped, 0, len(rows))}
	seen := map[string]int{} // fingerprint to index of the first mapped item
	folders := map[string]*FolderPolicy{}
	owners := map[string]*OwnerMatch{}
	apps := map[string]bool{}
	// Decide eligibility for each fingerprint before generating owner or policy
	// suggestions. A later inactive observation also covers earlier duplicates.
	withheld := make(map[string]string)
	inventoryOnly := make(map[string]bool)
	// A duplicate must not turn an expired observation into a usable row
	// just by appearing first or omitting the date.
	expired := make(map[string]time.Time)
	notes := newGapNotes()
	for _, row := range rows {
		m := mapRow(row, now, notes)
		if m.Outcome == OutcomeExpired {
			expired[m.Fingerprint] = m.NotAfter
		}
		reason := sourceStatusRefusal(row.Fields["certificate_status"])
		review := row.Fields["inventory_only"] == "true"
		if reason != "" || review {
			// Retain restrictions even when an unrelated field is malformed.
			if m.Fingerprint == "" && row.Fields["certificate_pem"] != "" {
				leaf := mapRow(Row{Fields: map[string]string{"certificate_pem": row.Fields["certificate_pem"]}}, now, notes)
				m.Fingerprint = leaf.Fingerprint
			}
			for _, fp := range []string{normalizeFingerprint(row.Fields["fingerprint_sha256"]), m.Fingerprint} {
				if !hexFingerprint.MatchString(fp) {
					continue
				}
				if reason != "" {
					withheld[fp] = reason
				}
				if review {
					inventoryOnly[fp] = true
				}
			}
		}
		report.Items = append(report.Items, m)
	}
	for _, m := range report.Items {
		if when, ok := expired[m.Fingerprint]; ok && m.Outcome != OutcomeUnparseable && !when.Equal(m.NotAfter) && withheld[m.Fingerprint] == "" {
			withheld[m.Fingerprint] = "The export gives conflicting expiry information for this certificate. Check the original certificate and preview again."
		}
	}
	// A file that names no folder anywhere has no folder policy to miss. A row without a folder is a gap
	// only beside rows that have one.
	namesFolders := slices.ContainsFunc(report.Items, func(m Mapped) bool { return m.Folder != "" })
	for index, m := range report.Items {
		if inventoryOnly[m.Fingerprint] && m.Outcome == "" {
			m.mergeSourceRoute(&SourceRoute{InventoryOnly: true})
			m.Gaps = append(m.Gaps, "This certificate is available for monitoring. Reconcile its source renewal settings before transfer.")
		}
		if reason, held := withheld[m.Fingerprint]; held && m.Outcome != OutcomeUnparseable {
			m.Outcome, m.Reason = OutcomeWithheld, reason
		}
		if m.Outcome == OutcomeExpired {
			// Newly reviewed expiry history is explicitly inventory-only.
			// Older receipts without this restriction stay receipt-only.
			m.mergeSourceRoute(&SourceRoute{InventoryOnly: true})
			m.Reason += ". Recorded for inventory only. Renewal and deployment are unavailable."
		}
		if m.Outcome == "" || m.Outcome == OutcomeExpired {
			if first, dup := seen[m.Fingerprint]; dup {
				primary := &report.Items[first]
				primary.mergeSourceRoute(m.SourceRoute)
				m.Outcome, m.DuplicateOf, m.Reason = OutcomeDuplicate, primary.Row, fmt.Sprintf("the same certificate as row %d", primary.Row)
				if m.CutoverApprovalRequired != nil && *m.CutoverApprovalRequired {
					primary.CutoverApprovalRequired = m.CutoverApprovalRequired
					m.Reason += "; this row requires approval for the transfer"
				}
			} else {
				seen[m.Fingerprint] = index
			}
		}
		if m.Outcome == "" || m.Outcome == OutcomeExpired {
			if m.Outcome != OutcomeExpired {
				if m.Folder != "" {
					f := folders[m.Folder]
					if f == nil {
						f = &FolderPolicy{Folder: m.Folder, Profile: ProfileName(m.Folder), RenewalDays: m.RenewalDays, KeyAlgorithm: m.KeyAlgorithm}
						folders[m.Folder] = f
					}
					f.Rows++
					if m.RenewalDays != 0 && f.RenewalDays != 0 && m.RenewalDays != f.RenewalDays {
						f.Conflicts = appendOnce(f.Conflicts, fmt.Sprintf("renewal window %d or %d days", f.RenewalDays, m.RenewalDays))
						m.Gaps = append(m.Gaps, "folder has conflicting renewal settings")
					} else if f.RenewalDays == 0 {
						f.RenewalDays = m.RenewalDays
					}
					if m.KeyAlgorithm != "" && f.KeyAlgorithm != "" && !strings.EqualFold(m.KeyAlgorithm, f.KeyAlgorithm) {
						f.Conflicts = appendOnce(f.Conflicts, fmt.Sprintf("key algorithm %s or %s", f.KeyAlgorithm, m.KeyAlgorithm))
					} else if f.KeyAlgorithm == "" {
						f.KeyAlgorithm = m.KeyAlgorithm
					}
				} else if namesFolders {
					m.Gaps = append(m.Gaps, "no folder policy")
				}
			}
			if m.OwnerEmail != "" {
				key := OwnerKey(m.OwnerEmail, m.Application)
				o := owners[key]
				if o == nil {
					o = &OwnerMatch{Email: m.OwnerEmail, Name: m.OwnerName, Application: m.Application, Environment: m.Environment}
					if id, ok := existing[key]; ok {
						o.OwnerID = id
					} else {
						o.Create = true
					}
					owners[key] = o
				}
				if o.Environment == "" {
					o.Environment = m.Environment
				} else if m.Environment != "" && !strings.EqualFold(o.Environment, m.Environment) {
					m.Gaps = append(m.Gaps, "owner is named with conflicting environments")
				}
				o.Rows++
				m.OwnerID = o.OwnerID
			} else if m.OwnerID == "" {
				m.Gaps = append(m.Gaps, "no owner")
			}
			if m.Application != "" {
				apps[m.Application] = true
			} else {
				m.Gaps = append(m.Gaps, "no application")
			}
			if len(m.Endpoints) == 0 {
				m.Gaps = append(m.Gaps, "no endpoint")
			}
			if m.Outcome == "" {
				m.Outcome = OutcomeMapped
				if len(m.Gaps) > 0 {
					m.Outcome = OutcomeMappedWithGaps
				}
			}
		}
		report.Counts[m.Outcome]++
		for _, g := range m.Gaps {
			report.GapCounts[g]++
		}
		report.Items[index] = m
	}
	for _, f := range folders {
		report.Folders = append(report.Folders, *f)
	}
	sort.Slice(report.Folders, func(i, j int) bool { return report.Folders[i].Folder < report.Folders[j].Folder })
	for _, o := range owners {
		if o.Create {
			o.Missing = missingOwnerFacts(*o)
		}
		report.Owners = append(report.Owners, *o)
	}
	sort.Slice(report.Owners, func(i, j int) bool {
		if report.Owners[i].Email != report.Owners[j].Email {
			return report.Owners[i].Email < report.Owners[j].Email
		}
		return report.Owners[i].Application < report.Owners[j].Application
	})
	for a := range apps {
		report.Applications = append(report.Applications, a)
	}
	sort.Strings(report.Applications)
	report.Digest = digest(report)
	return report
}

// missingOwnerFacts lists what an owner needs to be complete and the export left out.
func missingOwnerFacts(o OwnerMatch) []string {
	var missing []string
	if o.Application == "" {
		missing = append(missing, "application")
	}
	if o.Environment == "" {
		missing = append(missing, "environment")
	}
	return missing
}

// gapNotes keeps the note about unknown columns for each distinct set of them. The rows of one
// file nearly always share their columns, so the note is worked out once for the file and not
// once for each of its rows. The rows of a JSON export can each name other fields, so the
// closest known column is also looked for once for each name, and only for the first names of
// a file.
type gapNotes struct {
	notes   map[string]string
	nearest map[string]string
}

// maxComparedColumnNames is how many different unknown names of one file are compared with
// the known columns.
const maxComparedColumnNames = 100

func newGapNotes() gapNotes {
	return gapNotes{notes: map[string]string{}, nearest: map[string]string{}}
}

func (n gapNotes) gap(row Row) string {
	key := strconv.Itoa(row.UnmappedCount) + "\x00" + strings.Join(row.UnmappedColumns, "\x00")
	note, ok := n.notes[key]
	if !ok {
		note = n.unmappedGap(row)
		n.notes[key] = note
	}
	return note
}

func (n gapNotes) closest(header string) string {
	near, ok := n.nearest[header]
	if !ok && len(n.nearest) < maxComparedColumnNames {
		near = closestField(header)
		n.nearest[header] = near
	}
	return near
}

// unmappedGap names the columns of a row that the column map does not know, each
// with the closest column that it does know.
func (n gapNotes) unmappedGap(row Row) string {
	parts := make([]string, 0, len(row.UnmappedColumns))
	for _, header := range row.UnmappedColumns {
		part := strconv.Quote(header)
		if near := n.closest(header); near != "" {
			part += " (closest known column: " + near + ")"
		}
		parts = append(parts, part)
	}
	gap := "export fields have no destination in the column map"
	if len(parts) == 0 {
		return gap
	}
	gap += ": " + strings.Join(parts, ", ")
	if more := row.UnmappedCount - len(parts); more > 0 {
		gap += fmt.Sprintf(" and %d more", more)
	}
	return gap
}

// closestField returns the canonical column that header most resembles, or an
// empty string when none is near enough to be a likely misspelling or another name for it.
func closestField(header string) string {
	h := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(header)))
	if len(h) > maxComparedColumnName {
		return ""
	}
	best, bestDistance := "", 4
	for _, field := range Fields {
		d := fieldDistance(h, field)
		if strings.HasPrefix(field, h) && len(h) >= 3 || strings.Contains(field, h) && len(h) >= 4 || strings.Contains(h, field) && len(field) >= 6 {
			d = min(d, 1)
		}
		if d < bestDistance {
			best, bestDistance = field, d
		}
	}
	return best
}

// maxComparedColumnName is the longest column name that is compared with the known columns. A
// longer name is no misspelling of one of them, and comparing it costs the product of the lengths.
const maxComparedColumnName = 40

// fieldDistance is how far a column name is from a known column.
var fieldDistance = editDistance

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func appendOnce(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// mapRow reads one row's certificate facts; Outcome stays empty for a row
// that is usable so far.
func mapRow(row Row, now time.Time, notes gapNotes) Mapped {
	m := Mapped{Row: row.Number, OwnerID: row.ResolvedOwnerID, UnmappedCount: row.UnmappedCount, UnmappedColumns: row.UnmappedColumns}
	if row.UnmappedCount > 0 {
		m.Gaps = append(m.Gaps, notes.gap(row))
	}
	f := row.Fields
	if msg, bad := f["_error"]; bad {
		m.Outcome, m.Reason = OutcomeUnparseable, msg
		return m
	}
	route := SourceRoute{PolicyNamed: f["source_policy"] != "", CAAccountNamed: f["source_ca_account"] != "", Policy: f["source_policy"], CAAccount: f["source_ca_account"], DeploymentTarget: f["source_deployment_target"]}
	if route != (SourceRoute{}) {
		m.SourceRoute = &route
	}
	m.Folder = normalizeFolder(f["folder"])
	if value := f["cutover_approval_required"]; value != "" {
		required := value == "true"
		m.CutoverApprovalRequired = &required
	}
	m.Application, m.Environment = f["application"], f["environment"]
	m.OwnerEmail, m.OwnerName = f["owner_email"], f["owner_name"]
	m.KeyAlgorithm = f["key_algorithm"]
	if days, err := strconv.Atoi(f["renewal_window_days"]); err == nil && days > 0 && days <= 365 {
		m.RenewalDays = days
	}
	for _, e := range splitList(f["endpoints"]) {
		if host, port, err := net.SplitHostPort(e); err == nil && host != "" && port != "" {
			m.Endpoints = append(m.Endpoints, net.JoinHostPort(strings.ToLower(host), port))
		} else {
			m.Gaps = append(m.Gaps, "endpoint "+e+" is not host:port")
		}
	}
	if raw := f["certificate_pem"]; raw != "" {
		block, _ := pem.Decode([]byte(strings.ReplaceAll(raw, `\n`, "\n")))
		if block == nil || block.Type != "CERTIFICATE" {
			m.Outcome, m.Reason = OutcomeUnparseable, "certificate_pem is not a PEM certificate"
			return m
		}
		info, err := certinfo.Inspect(block.Bytes)
		if err != nil {
			m.Outcome, m.Reason = OutcomeUnparseable, "certificate_pem does not parse: "+err.Error()
			return m
		}
		m.HasPEM, m.DER = true, block.Bytes
		m.Fingerprint = info.SHA256Fingerprint
		m.CommonName, m.SANs = info.CommonName, info.DNSNames
		m.Serial, m.Issuer, m.NotAfter = strings.ToLower(info.SerialNumber), info.Issuer, info.NotAfter.UTC()
		if m.KeyAlgorithm == "" {
			m.KeyAlgorithm = info.KeyAlgorithm
		}
		if supplied := f["fingerprint_sha256"]; supplied != "" && normalizeFingerprint(supplied) != m.Fingerprint {
			m.Outcome, m.Reason = OutcomeUnparseable, "the fingerprint in this row differs from its public certificate; check the source and preview again"
			return m
		}
	} else {
		m.Fingerprint = normalizeFingerprint(f["fingerprint_sha256"])
		if !hexFingerprint.MatchString(m.Fingerprint) {
			m.Outcome, m.Reason = OutcomeUnparseable, "a row needs certificate_pem or a SHA-256 fingerprint"
			return m
		}
		m.CommonName, m.SANs = f["common_name"], splitList(f["sans"])
		m.Serial, m.Issuer = strings.ToLower(strings.ReplaceAll(f["serial"], ":", "")), f["issuer"]
		if raw := f["not_after"]; raw != "" {
			t, err := parseTime(raw)
			if err != nil {
				m.Outcome, m.Reason = OutcomeUnparseable, err.Error()
				return m
			}
			m.NotAfter = t
		} else {
			m.Gaps = append(m.Gaps, "no expiry")
		}
	}
	if !m.NotAfter.IsZero() && !ValidNotAfter(m.NotAfter) {
		m.Outcome, m.Reason = OutcomeUnparseable, "not_after is outside the supported UTC years 0001-9999"
		m.NotAfter = time.Time{}
		return m
	}
	if !m.NotAfter.IsZero() && !m.NotAfter.After(now) {
		m.Outcome, m.Reason = OutcomeExpired, "expired "+m.NotAfter.Format(time.RFC3339)
	}
	return m
}

// digest binds the report's rows and outcomes, so an import applies exactly
// what was reviewed.
func digest(r Report) string {
	var b strings.Builder
	b.WriteString(r.Format + "\x00" + strconv.Itoa(r.Rows) + "\x00")
	for _, m := range r.Items {
		// An earlier preview only promised a receipt for an expired row.
		// Require a fresh review before creating historical inventory.
		if m.Outcome == OutcomeExpired && m.RecordsInventory() {
			b.WriteString("expired-inventory-v1\x00")
		}
		for _, part := range []string{strconv.Itoa(m.Row), m.Outcome, m.Fingerprint, m.Folder, m.Application,
			strings.ToLower(m.OwnerEmail), m.OwnerID, strings.Join(m.Endpoints, ","), strings.Join(m.Gaps, ","), m.KnownCertificateID} {
			b.WriteString(part + "\x00")
		}
	}
	return "sha256:" + crypto.SHA256Hex([]byte(b.String()))
}
