// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/auditanchor"
)

// auditPartRecords is the size of the first part when one signed bundle is too
// large. It halves until a part fits.
const auditPartRecords = 400

// defaultAuditExportBase names the parts when --out is not given.
const defaultAuditExportBase = "audit-export"

// auditExportTooLarge reports the server's answer for a range that does not fit
// one signed bundle.
func auditExportTooLarge(status int, body []byte) bool {
	return status == 413 && bytes.Contains(body, []byte("audit_export_too_large"))
}

// finishAuditExport handles the two cases that need a file: --out for an export
// that fits, and an export that is too large for one signature, which is written
// as numbered signed parts. It reports whether it handled the answer.
func finishAuditExport(send func(url.Values) (int, []byte, error), query url.Values, outPath string, status int, body []byte, stdout, stderr io.Writer) (int, bool) {
	if format := query.Get("format"); format != "" && format != "jws" {
		return 0, false
	}
	switch {
	case auditExportTooLarge(status, body):
		return writeAuditExportParts(send, query, outPath, stdout, stderr), true
	case outPath != "" && status/100 == 2:
		if err := os.WriteFile(outPath, body, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1, true
		}
		_, _ = fmt.Fprintf(stderr, "wrote %s\n", outPath)
		return 0, true
	}
	return 0, false
}

// auditPartPayload is the part of a signed bundle that paging needs.
type auditPartPayload struct {
	Records []struct {
		Sequence uint64 `json:"sequence"`
	} `json:"records"`
}

// writeAuditExportParts asks for the selection in parts that each fit one
// signature. Part n+1 starts after the last record of part n and its chain starts
// at part n's head, so the parts join. The signature on each part covers that
// position, which audit verify checks.
func writeAuditExportParts(send func(url.Values) (int, []byte, error), query url.Values, outPath string, stdout, stderr io.Writer) int {
	base := strings.TrimSuffix(outPath, ".json")
	if base == "" {
		base = defaultAuditExportBase
	}
	q := url.Values{}
	for name, values := range query {
		q[name] = values
	}
	q.Del("limit")
	q.Del("window")
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	limit := auditPartRecords
	chain := ""
	var files []string
	total := 0
	for {
		q.Set("after", strconv.FormatUint(after, 10))
		q.Set("limit", strconv.Itoa(limit))
		if chain != "" {
			q.Set("chain_from", chain)
		}
		status, body, err := send(q)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if auditExportTooLarge(status, body) && limit > 1 {
			limit /= 2
			continue
		}
		if status/100 != 2 {
			writeJSON(stdout, body)
			_, _ = fmt.Fprintln(stderr, refusedLine(status, body))
			return 1
		}
		head, last, count, err := readAuditPart(body)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		name := fmt.Sprintf("%s.part-%03d.json", base, len(files)+1)
		if err := os.WriteFile(name, body, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		files = append(files, name)
		total += count
		if count < limit {
			break
		}
		after, chain = last, head
	}
	summary, _ := json.MarshalIndent(map[string]any{"parts": files, "record_count": total}, "", "  ")
	_, _ = stdout.Write(append(summary, '\n'))
	_, _ = fmt.Fprintf(stderr, "This range is too large for one signed bundle, so it was written as %d signed parts.\nFetch the keys that verify them once: trstctl-cli audit verification-keys > audit.jwks.json\nVerify them together: trstctl-cli audit verify --audit-jwks audit.jwks.json%s\n", len(files), artifactFlags(files))
	return 0
}

func artifactFlags(files []string) string {
	var b strings.Builder
	for _, f := range files {
		b.WriteString(" --artifact " + f)
	}
	return b.String()
}

// readAuditPart reads the chain head, the last record sequence and the record
// count of one saved part. It trusts nothing: audit verify checks the signature.
func readAuditPart(body []byte) (head string, last uint64, count int, err error) {
	var envelope auditanchor.EvidenceEnvelope
	if err = json.Unmarshal(body, &envelope); err != nil {
		return "", 0, 0, fmt.Errorf("the server's answer is not a signed export: %w", err)
	}
	segments := strings.Split(envelope.Bundle, ".")
	if len(segments) != 3 {
		return "", 0, 0, fmt.Errorf("the server's answer holds no signed bundle")
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return "", 0, 0, fmt.Errorf("the signed bundle is unreadable: %w", err)
	}
	var payload auditPartPayload
	if err = json.Unmarshal(raw, &payload); err != nil {
		return "", 0, 0, fmt.Errorf("the signed bundle is unreadable: %w", err)
	}
	if n := len(payload.Records); n > 0 {
		last = payload.Records[n-1].Sequence
	}
	return envelope.ChainHead, last, len(payload.Records), nil
}
