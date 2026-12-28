// SPDX-License-Identifier: BUSL-1.1

package auditanchor

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/tsa"
)

const (
	// FormatAuto asks the offline verifier to identify one served export shape.
	// It is not itself an export format and therefore is deliberately absent
	// from Formats().
	FormatAuto Format = "auto"

	// MaxArtifactBytes is the hard library boundary for one untrusted saved
	// export. The served query is far smaller; the extra headroom accommodates
	// verbose event data without letting a local file drive unbounded memory.
	MaxArtifactBytes   = 16 << 20
	maxArtifactRecords = 10_000
)

// VerificationOptions are externally pinned trust and policy inputs. Neither
// the audit signing key nor the TSA root may be learned only from the artifact
// being checked: an attacker could replace both an artifact and its authority.
type VerificationOptions struct {
	Format         Format
	AuditKeys      *jose.JWKSet
	TSARootDER     []byte
	MaxAnchorDelay time.Duration
	// AllowUnanchoredJWS permits signature-and-chain verification of a plain
	// JWS export only when no TSA root or anchor-delay policy was supplied.
	// The default remains strict timestamp verification. This never permits
	// unsigned record streams or fallback after a timestamp verification error.
	AllowUnanchoredJWS bool
	// Series is the auditor's expectation of the continuous anchor series
	// recorded inside the export (EventTypeAnchored). The series is checked
	// whenever a TSA root is supplied; a cadence also needs one.
	Series SeriesPolicy
	// PreviousAnchorLog is the signed anchor log head kept from an earlier
	// export's receipt; the export must prove its anchor log extends it.
	PreviousAnchorLog string
	// TSARevocation is the auditor's revocation input for the TSA
	// certificates the export's timestamps rely on (A145).
	TSARevocation TSARevocationPolicy
}

// VerificationResult is the stable, non-secret receipt printed by the offline
// CLI. It states exactly what was checked, not merely that parsing succeeded.
type VerificationResult struct {
	Format                    Format    `json:"format"`
	TenantID                  string    `json:"tenant_id,omitempty"`
	RecordCount               int       `json:"record_count"`
	PrevHash                  string    `json:"prev_hash,omitempty"`
	ChainHead                 string    `json:"chain_head"`
	AnchorKind                Kind      `json:"anchor_kind"`
	AnchoredAt                time.Time `json:"anchored_at"`
	NewestRecordAt            time.Time `json:"newest_record_at,omitempty"`
	AuditSignatureVerified    bool      `json:"audit_signature_verified"`
	AnchorVerified            bool      `json:"anchor_verified"`
	TimestampArtifactVerified bool      `json:"timestamp_artifact_verified"`
	AnchorDetail              string    `json:"anchor_detail,omitempty"`
	// AnchorSeries is the continuous anchor series found inside the export;
	// absent when no TSA root was supplied to verify it.
	AnchorSeries *SeriesResult `json:"anchor_series,omitempty"`
	// AnchorLog is the anchor log check; absent when the export carries no
	// anchor log and holds no anchor records.
	AnchorLog *AnchorLogResult `json:"anchor_log,omitempty"`
	// TSARevocation is the revocation status of every TSA certificate the
	// verified timestamps were issued under; absent without a TSA root.
	TSARevocation []TSACertificateStatus `json:"tsa_revocation,omitempty"`
	// TSARevocationChecked is true when every one of those certificates'
	// status was established from evidence issued after its newest timestamp.
	TSARevocationChecked bool `json:"tsa_revocation_checked"`
	// About is the selection the signed bundle states, when the export was
	// asked for the records about one thing. Its identifiers are signed with
	// the records.
	About *audit.About `json:"about,omitempty"`
	// Part describes where a signed bundle sits in a split export: the sequence it
	// starts after, the first and last record it holds, the limit it was cut at and a
	// digest of everything else it selected. Only a signed JWS bundle has it.
	Part *PartPosition `json:"part,omitempty"`
}

// PartPosition is what the signed query and records of one bundle say about its place
// in a split export.
type PartPosition struct {
	AfterSequence uint64 `json:"after_sequence"`
	FirstSequence uint64 `json:"first_sequence,omitempty"`
	LastSequence  uint64 `json:"last_sequence,omitempty"`
	Limit         int    `json:"limit,omitempty"`
	// GeneratedAt is when the signed bundle was made.
	GeneratedAt time.Time `json:"generated_at"`
	// Selection is a digest of the signed query without its position, so parts of
	// one export share it.
	Selection string `json:"selection"`
}

// partPosition reads a bundle's place in a split export. Records come in tenant order.
func partPosition(bundle audit.Bundle) (*PartPosition, error) {
	selection := bundle.Query
	selection.AfterSequence, selection.Limit, selection.ChainFrom = 0, 0, ""
	raw, err := json.Marshal(selection)
	if err != nil {
		return nil, err
	}
	pos := &PartPosition{AfterSequence: bundle.Query.AfterSequence, Limit: bundle.Query.Limit, GeneratedAt: bundle.GeneratedAt.UTC(), Selection: crypto.SHA256Hex(raw)}
	if n := len(bundle.Records); n > 0 {
		pos.FirstSequence, pos.LastSequence = bundle.Records[0].Sequence, bundle.Records[n-1].Sequence
	}
	return pos, nil
}

// VerifyArtifact verifies any saved format served by /api/v1/audit/export.
// The function performs strict shape checks before chain and authority checks;
// a well-signed trailer cannot make an ambiguous or lossy parser result valid.
func VerifyArtifact(raw []byte, opts VerificationOptions) (VerificationResult, error) {
	if len(raw) == 0 {
		return VerificationResult{}, errors.New("auditanchor: artifact is empty")
	}
	if len(raw) > MaxArtifactBytes {
		return VerificationResult{}, fmt.Errorf("auditanchor: artifact is %d bytes, exceeds the %d-byte limit", len(raw), MaxArtifactBytes)
	}
	format := opts.Format
	if format == "" {
		format = FormatAuto
	}
	if format == FormatAuto {
		var err error
		format, err = detectArtifactFormat(raw)
		if err != nil {
			return VerificationResult{}, err
		}
	}
	if _, err := ParseFormat(string(format)); err != nil {
		return VerificationResult{}, err
	}
	if len(opts.TSARootDER) == 0 && (format != FormatJWS || !opts.AllowUnanchoredJWS || opts.MaxAnchorDelay != 0 || opts.Series.Cadence != 0) {
		return VerificationResult{}, errors.New("auditanchor: a separately pinned TSA root certificate is required")
	}

	var (
		result     VerificationResult
		records    []auditchain.Record
		prevHash   string
		fullChain  bool
		anchorLog  *AnchorLogProof
		validation *Validation
		anchor     Anchor
	)
	switch format {
	case FormatJWS:
		var bundle audit.Bundle
		var err error
		var envelope EvidenceEnvelope
		result, bundle, envelope, err = verifyJWSEvidence(raw, opts)
		if err != nil {
			return VerificationResult{}, err
		}
		anchorLog, validation, anchor = envelope.AnchorLog, envelope.Validation, envelope.Anchor
		records, prevHash = bundle.Records, bundle.PrevHash
		fullChain = audit.FullChain(bundle.Query, bundle.Records)
	case FormatCSV:
		var err error
		records, err = VerifyCSVArtifact(raw, opts.TSARootDER, opts.MaxAnchorDelay)
		if err != nil {
			return VerificationResult{}, err
		}
		proof, err := csvTrailer(raw)
		if err != nil {
			return VerificationResult{}, err
		}
		if _, err := validateRecordTenancy(records); err != nil {
			return VerificationResult{}, err
		}
		result, prevHash, anchorLog = resultFor(format, records, proof), proof.PrevHash, proof.AnchorLog
		validation, anchor = proof.Validation, proof.Anchor
		if fullChain, err = proof.fullChain(); err != nil {
			return VerificationResult{}, err
		}
	case FormatNDJSON, FormatSplunkHEC, FormatSentinel:
		var proof trailer
		var err error
		records, proof, err = decodeRecordStream(raw, format)
		if err != nil {
			return VerificationResult{}, err
		}
		if err := verifyRecordStream(records, proof, opts.TSARootDER, opts.MaxAnchorDelay); err != nil {
			return VerificationResult{}, err
		}
		result, prevHash, anchorLog = resultFor(format, records, proof), proof.PrevHash, proof.AnchorLog
		validation, anchor = proof.Validation, proof.Anchor
		if fullChain, err = proof.fullChain(); err != nil {
			return VerificationResult{}, err
		}
	default:
		return VerificationResult{}, fmt.Errorf("auditanchor: unsupported verification format %q", format)
	}
	logResult, err := VerifyAnchorLog(records, anchorLog, opts.AuditKeys, strings.TrimSpace(opts.PreviousAnchorLog))
	if err != nil {
		return VerificationResult{}, err
	}
	if logResult.Checked || logResult.Reason != "" {
		result.AnchorLog = &logResult
	}
	if len(opts.TSARootDER) == 0 {
		return result, nil
	}
	var exportAnchoredAt time.Time
	if result.AnchorVerified {
		exportAnchoredAt = result.AnchoredAt
	}
	series, err := VerifySeries(records, prevHash, fullChain, exportAnchoredAt, opts.TSARootDER, opts.Series)
	if err != nil {
		return VerificationResult{}, err
	}
	result.AnchorSeries = &series
	tokens := append([]tsa.Token(nil), series.tokens...)
	if result.AnchorVerified && anchor.Token != nil {
		tokens = append(tokens, *anchor.Token)
	}
	if len(tokens) == 0 {
		return result, nil
	}
	statuses, err := VerifyTSARevocation(tokens, validation, opts.TSARootDER, opts.TSARevocation)
	if err != nil {
		return VerificationResult{}, err
	}
	result.TSARevocation, result.TSARevocationChecked = statuses, true
	for _, status := range statuses {
		if status.Status == "unchecked" {
			result.TSARevocationChecked = false
		}
	}
	return result, nil
}

func verifyJWSEvidence(raw []byte, opts VerificationOptions) (VerificationResult, audit.Bundle, EvidenceEnvelope, error) {
	if opts.AuditKeys == nil {
		return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, errors.New("auditanchor: JWS verification requires a separately pinned audit JWK set")
	}
	bundle, envelope, err := verifySignedEvidenceEnvelope(raw, opts.AuditKeys)
	if err != nil {
		return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, err
	}
	plain := envelope.Anchor.Kind == KindNone && opts.AllowUnanchoredJWS && len(opts.TSARootDER) == 0 && opts.MaxAnchorDelay == 0
	if plain {
		if envelope.Anchor.Token != nil || !envelope.Anchor.AnchoredAt.IsZero() || envelope.Anchor.ChainHead != bundle.ChainHead {
			return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, errors.New("auditanchor: plain evidence contains conflicting timestamp or chain-head metadata")
		}
	} else {
		if len(opts.TSARootDER) == 0 {
			return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, errors.New("auditanchor: a separately pinned TSA root certificate is required for timestamp verification")
		}
		if err := verifyEvidenceAnchor(bundle, envelope.Anchor, opts.TSARootDER, opts.MaxAnchorDelay); err != nil {
			return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, err
		}
	}
	result := VerificationResult{
		Format: FormatJWS, TenantID: bundle.TenantID, RecordCount: len(bundle.Records),
		PrevHash: bundle.PrevHash, ChainHead: bundle.ChainHead, AnchorKind: envelope.Anchor.Kind,
		AnchoredAt: envelope.Anchor.AnchoredAt.UTC(), NewestRecordAt: newestRecordTime(bundle.Records),
		AuditSignatureVerified: true, AnchorVerified: !plain,
		TimestampArtifactVerified: !plain && envelope.Anchor.Token != nil && len(envelope.Anchor.Token.DER) > 0,
		About:                     bundle.Query.About,
	}
	if result.Part, err = partPosition(bundle); err != nil {
		return VerificationResult{}, audit.Bundle{}, EvidenceEnvelope{}, err
	}
	if plain {
		// Detail in the artifact is unauthenticated explanatory metadata. The
		// verifier states its own proof limit rather than repeating that claim.
		result.AnchorDetail = "Audit signature and exported record chain verified; no external timestamp was verified."
	} else if !result.TimestampArtifactVerified {
		result.AnchorDetail = "Signed legacy timestamp manifest verified; no RFC 3161 CMS artifact was present."
	}
	return result, bundle, envelope, nil
}

func detectArtifactFormat(raw []byte) (Format, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte(strings.Join(csvColumns, ","))) {
		return FormatCSV, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var first json.RawMessage
	if err := dec.Decode(&first); err != nil {
		return "", fmt.Errorf("auditanchor: artifact is neither the pinned CSV nor a JSON export: %w", err)
	}
	if err := inputtext.SavedFile(first); err != nil {
		return "", fmt.Errorf("auditanchor: inspect first JSON value: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(first, &fields); err != nil {
		return "", fmt.Errorf("auditanchor: first JSON value is not an object: %w", err)
	}
	switch {
	case fields["schema_version"] != nil && fields["bundle"] != nil:
		return FormatJWS, nil
	case fields["event"] != nil:
		return FormatSplunkHEC, nil
	case fields["TimeGenerated"] != nil:
		return FormatSentinel, nil
	case fields["sequence"] != nil:
		return FormatNDJSON, nil
	case fields["trstctl_record"] != nil:
		return "", errors.New("auditanchor: an empty JSON stream is format-ambiguous; specify ndjson, splunk-hec, or sentinel")
	default:
		return "", errors.New("auditanchor: could not identify a served audit export format")
	}
}

func decodeRecordStream(raw []byte, format Format) ([]auditchain.Record, trailer, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	records := make([]auditchain.Record, 0)
	for {
		var value json.RawMessage
		err := dec.Decode(&value)
		if errors.Is(err, io.EOF) {
			return nil, trailer{}, errors.New("auditanchor: JSON stream is missing its integrity trailer")
		}
		if err != nil {
			return nil, trailer{}, fmt.Errorf("auditanchor: decode JSON stream value %d: %w", len(records)+1, err)
		}
		if err := inputtext.SavedFile(value, "data"); err != nil {
			return nil, trailer{}, fmt.Errorf("auditanchor: JSON stream value %d: %w", len(records)+1, err)
		}
		var marker struct {
			Kind string `json:"trstctl_record"`
		}
		if err := json.Unmarshal(value, &marker); err != nil {
			return nil, trailer{}, fmt.Errorf("auditanchor: inspect JSON stream value %d: %w", len(records)+1, err)
		}
		if marker.Kind != "" {
			var proof trailer
			if err := decodeExactJSON(value, &proof); err != nil {
				return nil, trailer{}, fmt.Errorf("auditanchor: decode JSON integrity trailer: %w", err)
			}
			if proof.Kind != "chain_trailer" {
				return nil, trailer{}, fmt.Errorf("auditanchor: unrecognized JSON stream metadata %q", proof.Kind)
			}
			var extra json.RawMessage
			if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
				if err == nil {
					return nil, trailer{}, errors.New("auditanchor: JSON stream contains values after its integrity trailer")
				}
				return nil, trailer{}, fmt.Errorf("auditanchor: decode data after JSON integrity trailer: %w", err)
			}
			return records, proof, nil
		}
		if len(records) >= maxArtifactRecords {
			return nil, trailer{}, fmt.Errorf("auditanchor: JSON stream exceeds the %d-record limit", maxArtifactRecords)
		}
		record, err := decodeStreamRecord(value, format)
		if err != nil {
			return nil, trailer{}, fmt.Errorf("auditanchor: decode %s record %d: %w", format, len(records)+1, err)
		}
		records = append(records, record)
	}
}

func decodeStreamRecord(raw []byte, format Format) (auditchain.Record, error) {
	switch format {
	case FormatNDJSON:
		var value ndjsonRecord
		if err := decodeExactJSON(raw, &value); err != nil {
			return auditchain.Record{}, err
		}
		return recordFromNDJSON(value)
	case FormatSplunkHEC:
		var value splunkEvent
		if err := decodeExactJSON(raw, &value); err != nil {
			return auditchain.Record{}, err
		}
		record, err := recordFromNDJSON(value.Event)
		if err != nil {
			return auditchain.Record{}, err
		}
		wantTime := float64(record.Time.UnixNano()) / float64(time.Second)
		if value.Source != "trstctl" || value.SourceType != "trstctl:audit" || value.Host != "" || value.Index != "" || value.Time != wantTime {
			return auditchain.Record{}, errors.New("splunk envelope metadata does not match the canonical trstctl audit mapping")
		}
		return record, nil
	case FormatSentinel:
		var value sentinelRecord
		if err := decodeExactJSON(raw, &value); err != nil {
			return auditchain.Record{}, err
		}
		at, err := time.Parse(time.RFC3339Nano, value.TimeGenerated)
		if err != nil {
			return auditchain.Record{}, fmt.Errorf("invalid TimeGenerated: %w", err)
		}
		record := auditchain.Record{
			Sequence: value.Sequence, ID: value.RecordId, Type: value.EventType,
			TenantID: value.TenantId, Time: at.UTC(), Hash: value.ChainHash, Data: value.Data,
		}
		if value.ActorSubject != "" || value.ActorRoles != "" {
			record.Actor = &eventspec.Actor{Subject: value.ActorSubject, Roles: strings.Fields(value.ActorRoles)}
		}
		return record, nil
	default:
		return auditchain.Record{}, fmt.Errorf("unsupported JSON stream format %q", format)
	}
}

func recordFromNDJSON(value ndjsonRecord) (auditchain.Record, error) {
	at, err := time.Parse(time.RFC3339Nano, value.Time)
	if err != nil {
		return auditchain.Record{}, fmt.Errorf("invalid time: %w", err)
	}
	record := auditchain.Record{
		Sequence: value.Sequence, ID: value.ID, Type: value.Type, TenantID: value.TenantID,
		Time: at.UTC(), Hash: value.ChainHash, Data: value.Data,
	}
	if value.ActorSubject != "" || len(value.ActorRoles) > 0 {
		record.Actor = &eventspec.Actor{Subject: value.ActorSubject, Roles: append([]string(nil), value.ActorRoles...)}
	}
	return record, nil
}

func verifyRecordStream(records []auditchain.Record, proof trailer, tsaRootDER []byte, tolerance time.Duration) error {
	if _, err := validateRecordTenancy(records); err != nil {
		return err
	}
	if proof.Count != len(records) || proof.ChainHead == "" {
		return errors.New("auditanchor: JSON integrity trailer count or chain head does not match the stream")
	}
	recomputed := append([]auditchain.Record(nil), records...)
	head := auditchain.SealFrom(proof.PrevHash, recomputed)
	for i := range records {
		if recomputed[i].Hash != records[i].Hash {
			return fmt.Errorf("auditanchor: JSON record chain is broken at record %d", i+1)
		}
	}
	if head != proof.ChainHead || proof.Anchor.ChainHead != proof.ChainHead {
		return errors.New("auditanchor: JSON records, trailer, and anchor name different chain heads")
	}
	if err := Verify(proof.Anchor, head, tsaRootDER); err != nil {
		return err
	}
	return VerifyNotBackdated(proof.Anchor, newestRecordTime(records), tolerance)
}

func validateRecordTenancy(records []auditchain.Record) (string, error) {
	if len(records) == 0 {
		return "", nil
	}
	tenantID := records[0].TenantID
	if tenantID == "" {
		return "", errors.New("auditanchor: record stream contains an empty tenant scope")
	}
	for i := range records {
		if records[i].TenantID != tenantID {
			return "", fmt.Errorf("auditanchor: record stream crosses tenant scope at record %d", i+1)
		}
	}
	return tenantID, nil
}

// fullChain reads the trailer's chain mark.
func (t trailer) fullChain() (bool, error) {
	switch t.Chain {
	case "":
		return false, nil
	case chainFull:
		return true, nil
	default:
		return false, fmt.Errorf("auditanchor: unrecognized chain mark %q in the integrity trailer", t.Chain)
	}
}

func csvTrailer(raw []byte) (trailer, error) {
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) < 2 || len(rows[len(rows)-1]) != len(csvColumns) {
		return trailer{}, errors.New("auditanchor: CSV integrity trailer cannot be read")
	}
	var proof trailer
	if err := decodeExactJSON([]byte(rows[len(rows)-1][len(csvColumns)-1]), &proof); err != nil {
		return trailer{}, fmt.Errorf("auditanchor: decode CSV integrity trailer: %w", err)
	}
	return proof, nil
}

func resultFor(format Format, records []auditchain.Record, proof trailer) VerificationResult {
	tenantID := ""
	if len(records) > 0 {
		tenantID = records[0].TenantID
	}
	result := VerificationResult{
		Format: format, TenantID: tenantID, RecordCount: len(records), PrevHash: proof.PrevHash,
		ChainHead: proof.ChainHead, AnchorKind: proof.Anchor.Kind,
		AnchoredAt: proof.Anchor.AnchoredAt.UTC(), NewestRecordAt: newestRecordTime(records),
		AnchorVerified:            true,
		TimestampArtifactVerified: proof.Anchor.Token != nil && len(proof.Anchor.Token.DER) > 0,
	}
	if !result.TimestampArtifactVerified {
		result.AnchorDetail = "Signed legacy timestamp manifest verified; no RFC 3161 CMS artifact was present."
	}
	return result
}
