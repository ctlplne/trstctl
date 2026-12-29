// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const auditVerifyTrustFileLimit = 1 << 20

func runAuditVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trstctl-cli audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var artifacts auditArtifactFlag
	fs.Var(&artifacts, "artifact", "saved audit export path, or - for stdin (default -); repeat it to verify the numbered parts of one split export together")
	startsAfter := fs.Uint64("starts-after", 0, "with several --artifact parts: the sequence after which the export begins, when it is a filtered or later export (default 0, the beginning of the log)")
	formatName := fs.String("format", string(auditanchor.FormatAuto), "artifact format: auto, jws, retention-jws, ndjson, csv, splunk-hec, or sentinel")
	auditJWKSPath := fs.String("audit-jwks", "", "separately pinned audit signing public JWK set (required for jws)")
	expectedTenant := fs.String("expected-tenant", "", "expected tenant scope of a retention archive")
	previousHead := fs.String("previous-head", "", "verified chain head of the preceding retention archive")
	tsaRootPath := fs.String("tsa-root", "", "separately pinned TSA root certificate in PEM or DER form")
	requireAnchor := fs.Bool("require-anchor", false, "require an independently verified external timestamp; needs --tsa-root")
	maxAnchorDelay := fs.Duration("max-anchor-delay", 0, "optional maximum delay between the newest record and its authority timestamp")
	anchorCadence := fs.Duration("anchor-cadence", 0, "require every record to be covered by an anchor of the continuous series within this cadence; needs --tsa-root")
	anchorSkew := fs.Duration("anchor-skew", auditanchor.DefaultSeriesSkew, "clock tolerance between record times and the timestamp authority")
	tsaCRLPath := fs.String("tsa-crl", "", "a current CRL (PEM or DER) from the TSA's issuer, the pinned TSA root; the fresher of it and the export's own evidence decides each TSA certificate's status")
	requireTSARevocation := fs.Bool("require-tsa-revocation", false, "refuse the export unless every TSA certificate's revocation status is established from evidence issued after its newest timestamp; needs --tsa-root")
	refuseSuperseded := fs.Bool("refuse-superseded-anchors", false, "fail when any anchor's chain head was superseded by a later subject erasure (the anchor's content binding cannot be checked)")
	maxUnlogged := fs.Int("max-unlogged-anchors", -1, "fail when more than this many of the export's newest anchors are not in its anchor log; with --previous-anchor-log the default is 2, otherwise no limit")
	allowSuperseded := fs.Bool("allow-superseded-anchors", false, "with --anchor-cadence, accept anchors superseded by a later subject erasure instead of failing")
	previousAnchorLog := fs.String("previous-anchor-log", "", "file holding the anchor log signed_head kept from an earlier receipt; the export must prove its anchor log extends it (needs --audit-jwks)")
	fs.Usage = func() { auditVerifyUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: audit verify accepts flags only; pass the file with --artifact")
		return 2
	}
	if *maxAnchorDelay < 0 || *anchorCadence < 0 || *anchorSkew < 0 {
		_, _ = fmt.Fprintln(stderr, "error: --max-anchor-delay, --anchor-cadence and --anchor-skew cannot be negative")
		return 2
	}
	// An explicitly configured trust file must not become optional when an
	// environment variable expands to an empty value. Only omission selects
	// the plain-JWS path; an invalid supplied path remains a configuration error.
	tsaRootSupplied := false
	fs.Visit(func(option *flag.Flag) {
		if option.Name == "tsa-root" {
			tsaRootSupplied = true
		}
	})
	if tsaRootSupplied && strings.TrimSpace(*tsaRootPath) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --tsa-root must name a separately pinned TSA root certificate; an explicitly supplied path cannot be empty")
		return 2
	}
	if strings.TrimSpace(*tsaRootPath) == "" && (*requireAnchor || *maxAnchorDelay > 0 || *anchorCadence > 0 || *requireTSARevocation || strings.TrimSpace(*tsaCRLPath) != "") {
		_, _ = fmt.Fprintln(stderr, "error: --tsa-root is required by the requested timestamp policy; never trust a TSA root supplied only by the artifact")
		return 2
	}

	format := auditanchor.Format(strings.ToLower(strings.TrimSpace(*formatName)))
	retention := format == "retention-jws"
	if !retention && (strings.TrimSpace(*expectedTenant) != "" || strings.TrimSpace(*previousHead) != "") {
		_, _ = fmt.Fprintln(stderr, "error: --expected-tenant and --previous-head require --format retention-jws")
		return 2
	}
	if retention && (tsaRootSupplied || *requireAnchor || *maxAnchorDelay != 0 || *anchorCadence != 0 || strings.TrimSpace(*previousAnchorLog) != "" || *requireTSARevocation || strings.TrimSpace(*tsaCRLPath) != "") {
		_, _ = fmt.Fprintln(stderr, "error: retention archives are signed but unanchored; timestamp policy cannot be applied to them")
		return 2
	}
	if strings.TrimSpace(*previousAnchorLog) != "" && strings.TrimSpace(*auditJWKSPath) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --previous-anchor-log needs --audit-jwks to verify both anchor log heads")
		return 2
	}
	if !retention && format != auditanchor.FormatAuto {
		parsed, err := auditanchor.ParseFormat(string(format))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		format = parsed
	}

	if len(artifacts) > 1 {
		return verifyAuditParts(args, artifacts, *startsAfter, stdin, stdout, stderr)
	}
	artifactPath := "-"
	if len(artifacts) == 1 {
		artifactPath = artifacts[0]
	}
	artifact, err := readAuditVerifyInput(artifactPath, stdin, auditanchor.MaxArtifactBytes)
	if err != nil {
		return auditVerifyFailure(stderr, err)
	}
	var tsaRootDER []byte
	if strings.TrimSpace(*tsaRootPath) != "" {
		tsaRootRaw, err := readAuditVerifyFile(*tsaRootPath, auditVerifyTrustFileLimit)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("read TSA root: %w", err))
		}
		tsaRootDER, err = crypto.NormalizeCertificateDER(tsaRootRaw)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("parse TSA root: %w", err))
		}
	}
	var auditKeys *jose.JWKSet
	if strings.TrimSpace(*auditJWKSPath) != "" {
		doc, err := readAuditVerifyFile(*auditJWKSPath, auditVerifyTrustFileLimit)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("read audit JWK set: %w", err))
		}
		auditKeys, err = jose.ParseJWKSet(doc)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("parse audit JWK set: %w", err))
		}
	}
	if retention {
		if auditKeys == nil {
			_, _ = fmt.Fprintln(stderr, "error: --audit-jwks is required for a retention archive")
			return 2
		}
		bundle, err := audit.VerifyRetentionBundle(strings.TrimSpace(string(artifact)), auditKeys)
		if err != nil {
			return auditVerifyFailure(stderr, err)
		}
		if *expectedTenant != "" && bundle.TenantID != *expectedTenant {
			return auditVerifyFailure(stderr, fmt.Errorf("archive tenant %q differs from expected tenant %q", bundle.TenantID, *expectedTenant))
		}
		if *previousHead != "" && bundle.PrevHash != *previousHead {
			return auditVerifyFailure(stderr, fmt.Errorf("archive previous head differs from the independently verified preceding head"))
		}
		receipt := struct {
			ArtifactType           string `json:"artifact_type"`
			TenantID               string `json:"tenant_id"`
			Count                  int    `json:"count"`
			FirstSequence          uint64 `json:"first_sequence"`
			LastSequence           uint64 `json:"last_sequence"`
			PrevHash               string `json:"prev_hash"`
			ChainHead              string `json:"chain_head"`
			AuditSignatureVerified bool   `json:"audit_signature_verified"`
			ChainVerified          bool   `json:"chain_verified"`
			AnchorVerified         bool   `json:"anchor_verified"`
		}{
			ArtifactType: "audit.retention", TenantID: bundle.TenantID, Count: bundle.Count,
			FirstSequence: bundle.Records[0].Sequence, LastSequence: bundle.Records[len(bundle.Records)-1].Sequence,
			PrevHash: bundle.PrevHash, ChainHead: bundle.ChainHead,
			AuditSignatureVerified: true, ChainVerified: true,
		}
		encoded, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("encode verification receipt: %w", err))
		}
		_, _ = stdout.Write(encoded)
		_, _ = fmt.Fprintln(stdout)
		return 0
	}

	var tsaCRLDER []byte
	if strings.TrimSpace(*tsaCRLPath) != "" {
		raw, err := readAuditVerifyFile(*tsaCRLPath, auditanchor.MaxArtifactBytes)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("read TSA CRL: %w", err))
		}
		if tsaCRLDER, err = crypto.NormalizeCRLDER(raw); err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("parse TSA CRL: %w", err))
		}
	}
	earlierAnchorLog := ""
	if strings.TrimSpace(*previousAnchorLog) != "" {
		raw, err := readAuditVerifyFile(*previousAnchorLog, auditVerifyTrustFileLimit)
		if err != nil {
			return auditVerifyFailure(stderr, fmt.Errorf("read earlier anchor log head: %w", err))
		}
		earlierAnchorLog = strings.TrimSpace(string(raw))
	}
	result, err := auditanchor.VerifyArtifact(artifact, auditanchor.VerificationOptions{
		Format: format, AuditKeys: auditKeys, TSARootDER: tsaRootDER, MaxAnchorDelay: *maxAnchorDelay,
		AllowUnanchoredJWS: !*requireAnchor && len(tsaRootDER) == 0 && *maxAnchorDelay == 0,
		Series:             auditanchor.SeriesPolicy{Cadence: *anchorCadence, Skew: *anchorSkew},
		PreviousAnchorLog:  earlierAnchorLog,
		TSARevocation:      auditanchor.TSARevocationPolicy{CRLDER: tsaCRLDER, Require: *requireTSARevocation},
	})
	if err != nil {
		return auditVerifyFailure(stderr, err)
	}
	if err := supersededAnchorsRefusal(result, *anchorCadence > 0, *refuseSuperseded, *allowSuperseded); err != nil {
		return auditVerifyFailure(stderr, err)
	}
	if err := unloggedAnchorsRefusal(result, earlierAnchorLog != "", *maxUnlogged); err != nil {
		return auditVerifyFailure(stderr, err)
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return auditVerifyFailure(stderr, fmt.Errorf("encode verification receipt: %w", err))
	}
	_, _ = stdout.Write(encoded)
	_, _ = fmt.Fprintln(stdout)
	return 0
}

// defaultMaxUnloggedAnchors is how many newest anchors a lagging log may be
// missing before a consistency check against an earlier head fails.
const defaultMaxUnloggedAnchors = 2

// unloggedAnchorsRefusal implements N0113's exit code: an export that pairs a
// replayed older signed head with many anchors outside the log proves nothing
// about those anchors, so a consistency check must not pass on it. limit < 0
// means the default when an earlier head was supplied and no limit otherwise.
func unloggedAnchorsRefusal(result auditanchor.VerificationResult, comparedWithEarlierHead bool, limit int) error {
	if result.AnchorLog == nil {
		return nil
	}
	if limit < 0 {
		if !comparedWithEarlierHead {
			return nil
		}
		limit = defaultMaxUnloggedAnchors
	}
	if result.AnchorLog.UnloggedTail > limit {
		return fmt.Errorf("%d anchor(s) in this export are not in its anchor log (limit %d): the signed head is older than the export, so the log check does not cover them (take a fresh export, or raise --max-unlogged-anchors)",
			result.AnchorLog.UnloggedTail, limit)
	}
	return nil
}

// supersededAnchorsRefusal implements C0386: an anchor whose head no longer
// matches the export because a later privacy.subject.erased record exists is
// accepted by the series check, so one erasure voids the content binding of
// every earlier anchor. A verifier that demands continuous anchoring refuses
// that by default; --allow-superseded-anchors opts out and
// --refuse-superseded-anchors demands it without a cadence.
func supersededAnchorsRefusal(result auditanchor.VerificationResult, cadenceRequired, refuse, allow bool) error {
	if result.AnchorSeries == nil || result.AnchorSeries.SupersededByErasure == 0 {
		return nil
	}
	if refuse || (cadenceRequired && !allow) {
		return fmt.Errorf("%d anchor(s) were superseded by a later subject erasure, so their content binding is not verified (pass --allow-superseded-anchors to accept)",
			result.AnchorSeries.SupersededByErasure)
	}
	return nil
}

func readAuditVerifyInput(path string, stdin io.Reader, limit int) ([]byte, error) {
	if path == "-" {
		return readAuditVerifyBounded(stdin, limit)
	}
	return readAuditVerifyFile(path, limit)
}

func readAuditVerifyFile(path string, limit int) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the explicit read-only local artifact selected by this CLI command (CWE-22).
	if err != nil {
		return nil, err
	}
	return readAuditVerifyReadCloser(f, limit)
}

func readAuditVerifyReadCloser(r io.ReadCloser, limit int) (raw []byte, err error) {
	defer func() {
		if closeErr := r.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close audit verification input: %w", closeErr))
		}
	}()
	return readAuditVerifyBounded(r, limit)
}

func readAuditVerifyBounded(r io.Reader, limit int) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("input reader is unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("input exceeds the %d-byte limit", limit)
	}
	return raw, nil
}

func auditVerifyFailure(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "error: audit verification failed: %v\n", err)
	return 1
}

func auditVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli audit verify --artifact <file|-> [--tsa-root <root.pem|root.der>] [--require-anchor] [--audit-jwks <audit.jwks.json>] [--format auto|jws|retention-jws|ndjson|csv|splunk-hec|sentinel] [--max-anchor-delay 24h] [--anchor-cadence 1h] [--anchor-skew 5m] [--previous-anchor-log earlier-head.jws] [--tsa-crl tsa-root.crl] [--require-tsa-revocation]")
	_, _ = fmt.Fprintln(w, "\nVerify a saved audit export completely offline. The TSA root may be PEM or DER. The audit JWK set and TSA root are external trust inputs; keys carried only by an artifact are never trusted.")
	_, _ = fmt.Fprintln(w, "\nPlain JWS exports need --audit-jwks and report signature/chain verification without an external timestamp. Timestamped exports and record streams require --tsa-root. --require-anchor, a supplied TSA root, or a positive --max-anchor-delay refuses unanchored evidence; timestamp failures never fall back to signature-only verification.")
	_, _ = fmt.Fprintln(w, "\nPlain export: trstctl-cli audit verify --artifact audit.jws.json --audit-jwks audit.jwks.json")
	_, _ = fmt.Fprintln(w, "\nSplit export: a range too large for one signature is written by audit export as numbered parts. Pass every part: trstctl-cli audit verify --artifact audit-export.part-001.json --artifact audit-export.part-002.json --audit-jwks audit.jwks.json. It verifies each part, then checks that none is missing and that the parts join: each starts after the last record of the one before and continues its chain head.")
	_, _ = fmt.Fprintln(w, "\nContinuous anchoring: with --tsa-root, every audit.anchored record inside an unbroken run of records is checked — its timestamp against the pinned root and its chain head against the export's own chain — and the receipt's anchor_series says what was found. No record may enter the chain after an anchor it predates. --anchor-cadence 1h also requires every record to be covered by an anchor within an hour of its time (plus --anchor-skew); the newest records are covered by the export's own anchor.")
	_, _ = fmt.Fprintln(w, "\nTSA revocation: with --tsa-root, every TSA certificate the verified timestamps were issued under is checked against the export's own OCSP evidence and, with --tsa-crl, a current CRL from the pinned root; the receipt's tsa_revocation lists each one. A certificate revoked for key or CA compromise refuses every timestamp it signed; one revoked for another reason refuses only timestamps at or after its revocation. --require-tsa-revocation also refuses a certificate whose status no evidence issued after its newest timestamp establishes.")
	_, _ = fmt.Fprintln(w, "\nAnchor log: with --audit-jwks, the export's signed anchor log head and the inclusion proof of every anchor record are checked; the receipt's anchor_log.signed_head is the head to keep. Pass it back with --previous-anchor-log on a later export taken with anchor_log_from=<its tree_size> to prove the log only grew.")
	_, _ = fmt.Fprintln(w, "\nRetention archive: trstctl-cli audit verify --artifact audit-00001.jws --format retention-jws --audit-jwks audit.jwks.json --expected-tenant <tenant-id> [--previous-head <verified-prior-head>]. A retention receipt has no independent timestamp; use a separately timestamped export when your policy requires one.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli audit verify --artifact audit.jws.json --audit-jwks audit.jwks.json --tsa-root tsa-root.pem --max-anchor-delay 24h")
}
