// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditanchor"
)

// auditArtifactFlag collects every --artifact the command line names.
type auditArtifactFlag []string

func (a *auditArtifactFlag) String() string { return strings.Join(*a, ",") }
func (a *auditArtifactFlag) Set(v string) error {
	*a = append(*a, v)
	return nil
}

// withoutArtifactFlags drops every --artifact option and its value.
func withoutArtifactFlags(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		name := strings.TrimLeft(args[i], "-")
		switch {
		case args[i] == "--artifact" || args[i] == "-artifact":
			i++
		case strings.HasPrefix(name, "artifact=") && strings.HasPrefix(args[i], "-"):
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// verifyAuditParts verifies each part like a single export, then checks that
// the parts form one export: the same selection, no gap between neighbors,
// each part continuing its predecessor's chain head, and no missing first or last part. The first
// part starts after sequence 0, the beginning of the log, unless the caller names where the export begins.
func verifyAuditParts(args, paths []string, startsAfter uint64, stdin io.Reader, stdout, stderr io.Writer) int {
	rest := withoutArtifactFlags(args)
	type part struct {
		path   string
		result auditanchor.VerificationResult
	}
	parts := make([]part, 0, len(paths))
	for _, path := range paths {
		var receipt, problems bytes.Buffer
		if code := runAuditVerify(append(slices.Clone(rest), "--artifact", path), stdin, &receipt, &problems); code != 0 {
			_, _ = fmt.Fprintf(stderr, "part %s: %s", path, problems.String())
			return code
		}
		var result auditanchor.VerificationResult
		if err := json.Unmarshal(receipt.Bytes(), &result); err != nil || result.Part == nil || result.Part.Limit == 0 {
			return auditVerifyFailure(stderr, fmt.Errorf("%s is not a numbered part of a split export; verify a single export with one --artifact", path))
		}
		parts = append(parts, part{path, result})
	}
	slices.SortStableFunc(parts, func(a, b part) int {
		switch {
		case a.result.Part.AfterSequence < b.result.Part.AfterSequence:
			return -1
		case a.result.Part.AfterSequence > b.result.Part.AfterSequence:
			return 1
		}
		return 0
	})
	for i := 1; i < len(parts); i++ {
		prev, next := parts[i-1], parts[i]
		switch {
		case next.result.TenantID != prev.result.TenantID || next.result.Part.Selection != prev.result.Part.Selection:
			return auditVerifyFailure(stderr, fmt.Errorf("%s and %s select different records, so they are not parts of one export", prev.path, next.path))
		case prev.result.RecordCount != prev.result.Part.Limit:
			return auditVerifyFailure(stderr, fmt.Errorf("%s holds %d of its %d records, so it ends the export and %s does not belong to it", prev.path, prev.result.RecordCount, prev.result.Part.Limit, next.path))
		case next.result.Part.AfterSequence != prev.result.Part.LastSequence:
			return auditVerifyFailure(stderr, fmt.Errorf("a part is missing between %s (ends at sequence %d) and %s (starts after sequence %d)", prev.path, prev.result.Part.LastSequence, next.path, next.result.Part.AfterSequence))
		case next.result.PrevHash != prev.result.ChainHead:
			return auditVerifyFailure(stderr, fmt.Errorf("%s does not continue the chain head of %s", next.path, prev.path))
		}
	}
	first, last := parts[0], parts[len(parts)-1]
	if first.result.Part.AfterSequence != startsAfter {
		return auditVerifyFailure(stderr, fmt.Errorf("the first part is missing: %s starts after sequence %d, not after %d; if the export begins there, say so with --starts-after %d",
			first.path, first.result.Part.AfterSequence, startsAfter, first.result.Part.AfterSequence))
	}
	if last.result.RecordCount == last.result.Part.Limit {
		return auditVerifyFailure(stderr, fmt.Errorf("the final part is missing: %s holds its full %d records, so more follow", last.path, last.result.Part.Limit))
	}
	receipt := struct {
		ArtifactType           string   `json:"artifact_type"`
		TenantID               string   `json:"tenant_id"`
		Parts                  int      `json:"parts"`
		RecordCount            int      `json:"record_count"`
		StartsAfterSequence    uint64   `json:"starts_after_sequence"`
		GeneratedAt            []string `json:"generated_at"`
		LastSequence           uint64   `json:"last_sequence"`
		ChainHeads             []string `json:"chain_heads"`
		Complete               bool     `json:"complete"`
		Joined                 bool     `json:"joined"`
		AuditSignatureVerified bool     `json:"audit_signature_verified"`
		AnchorVerified         bool     `json:"anchor_verified"`
	}{ArtifactType: "audit.export.parts", TenantID: first.result.TenantID, Parts: len(parts), StartsAfterSequence: first.result.Part.AfterSequence,
		Complete: true, Joined: true, AuditSignatureVerified: true, AnchorVerified: true}
	for _, p := range parts {
		receipt.RecordCount += p.result.RecordCount
		receipt.ChainHeads = append(receipt.ChainHeads, p.result.ChainHead)
		receipt.GeneratedAt = append(receipt.GeneratedAt, p.result.Part.GeneratedAt.UTC().Format(time.RFC3339))
		receipt.AnchorVerified = receipt.AnchorVerified && p.result.AnchorVerified
		if p.result.Part.LastSequence != 0 {
			receipt.LastSequence = p.result.Part.LastSequence
		}
	}
	encoded, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return auditVerifyFailure(stderr, fmt.Errorf("encode verification receipt: %w", err))
	}
	_, _ = stdout.Write(append(encoded, '\n'))
	_, _ = fmt.Fprintf(stderr, "%d signed parts verified. None is missing, and each starts after the last record of the one before and continues its chain head.\n", len(parts))
	return 0
}
