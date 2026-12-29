// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// The served route supplies one latest full CRL per authority. Deliberately
// omit the URLs, delta and shard records. Their counts do not belong in the
// full-list count, and a recorded list is no evidence about one client.
type mcpCRLMetadata struct {
	TenantID     string    `json:"tenant_id"`
	CAID         string    `json:"ca_id"`
	FullNumber   int64     `json:"full_number"`
	ThisUpdate   time.Time `json:"this_update"`
	NextUpdate   time.Time `json:"next_update"`
	RevokedCount *int      `json:"revoked_count"`
	ShardCount   int       `json:"shard_count"`
}

func mcpCRLDistributions(tool string, body []byte) (mcpCallResponse, error) {
	// The empty tenant response currently encodes items as null. A missing
	// field, an unknown selector or a malformed row cannot imply zero.
	var page struct {
		Items      json.RawMessage `json:"items"`
		NextCursor string          `json:"next_cursor"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.NextCursor != "" {
		return mcpCallResponse{}, errMCPCertificateEvidence
	}
	rows := json.NewDecoder(bytes.NewReader(page.Items))
	start, err := rows.Token()
	if err != nil || (start != nil && start != json.Delim('[')) {
		return mcpCallResponse{}, errMCPCertificateEvidence
	}
	const limit = 100
	var tenant string
	seen := make(map[string]bool)
	var refs []string
	var findings []mcpserver.Finding
	for start != nil && len(findings) < limit && rows.More() {
		var row mcpCRLMetadata
		if err := rows.Decode(&row); err != nil {
			return mcpCallResponse{}, errMCPCertificateEvidence
		}
		id, valid := mcpPublicUUID(row.CAID)
		if _, ok := mcpPublicUUID(row.TenantID); !ok || (tenant != "" && tenant != row.TenantID) || !valid || seen[id] {
			return mcpCallResponse{}, errMCPCertificateEvidence
		}
		if row.FullNumber <= 0 || row.ShardCount <= 0 || row.RevokedCount == nil || *row.RevokedCount < 0 ||
			row.ThisUpdate.UTC().Year() <= 1 || row.NextUpdate.UTC().Year() > 9999 || !row.NextUpdate.After(row.ThisUpdate) {
			return mcpCallResponse{}, errMCPCertificateEvidence
		}
		tenant, seen[id] = row.TenantID, true
		number := strconv.FormatInt(row.FullNumber, 10)
		attrs := map[string]string{
			"ca_id": id, "full_number": number, "revoked_count": strconv.Itoa(*row.RevokedCount), "shard_count": strconv.Itoa(row.ShardCount),
			"this_update": row.ThisUpdate.UTC().Format(time.RFC3339Nano), "next_update": row.NextUpdate.UTC().Format(time.RFC3339Nano),
		}
		f := mcpInventoryRecord("crl_distribution", id+":"+number, "revocation_crls", "Latest recorded full CRL for this authority.", row.ThisUpdate, attrs)
		refs = append(refs, f.EvidenceIDs...)
		findings = append(findings, f)
	}
	capped := len(findings) == limit && rows.More()
	text := "Full-list counts can lag local revocations. Verify the exact serial in the signed list and test client rejection separately."
	if len(findings) == 0 {
		text = "No full CRL was returned. Publication is unknown."
	} else if capped {
		text += " More authorities exist. Use the full API listing."
	}
	result := mcpResult(tool, text, refs, findings)
	complete := len(findings) > 0 && !capped
	result.Truncated = capped
	result.Sufficient = &complete
	return result, nil
}
