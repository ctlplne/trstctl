// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/api"
)

// The entries of a ceremony's review record.
const (
	reviewCommonName   = "common name"
	reviewNames        = "permitted DNS domains"
	reviewPathLength   = "path length"
	reviewUsages       = "key usages"
	reviewLifetime     = "lifetime in seconds"
	reviewKeyAlgorithm = "key algorithm"
	reviewOperation    = "operation"
	reviewAuthority    = "authority"
	reviewParent       = "parent"
	reviewReason       = "reason"
)

// reviewedCASettings is how a ceremony remembers the settings that its custodians reviewed: JSON
// text of setting name to value, so that a request that differs can name the setting.
func reviewedCASettings(spec api.CASpec) string {
	return reviewedText(reviewedSettings(spec))
}

func reviewedSettings(spec api.CASpec) map[string]string {
	list := func(values []string) string {
		sorted := slices.Sorted(slices.Values(values))
		return strings.Join(sorted, ", ")
	}
	algorithm := strings.ToLower(spec.SignatureAlgorithm)
	if algorithm == "" {
		algorithm = defaultCAKeyAlgorithm
	}
	return map[string]string{
		reviewCommonName:   spec.CommonName,
		reviewNames:        list(spec.PermittedDNSDomains),
		reviewPathLength:   strconv.Itoa(spec.MaxPathLen),
		reviewUsages:       list(spec.ExtendedKeyUsages),
		reviewLifetime:     strconv.FormatInt(spec.TTLSeconds, 10),
		reviewKeyAlgorithm: algorithm,
	}
}

func reviewedText(record map[string]string) string {
	text, err := json.Marshal(record)
	if err != nil || len(text) > maxReviewedCASettings {
		return ""
	}
	return string(text)
}

// defaultCAKeyAlgorithm is the key a CA gets when the request names none.
const defaultCAKeyAlgorithm = "ecdsa-p256"

// maxReviewedCASettings is what the read model keeps of the settings. A CA with a longer list of
// names has a ceremony that says only that the settings differ.
const maxReviewedCASettings = 16384

// ceremonyReviewRecord is what a custodian reads before deciding: the settings of the new
// authority, and beside them the operation, the authorities it touches and the reason. A request
// is compared only on the settings, so the other entries never count as a difference.
func (h *caHierarchyService) ceremonyReviewRecord(ctx context.Context, tenantID string, req api.CACeremonyStartRequest) (string, error) {
	record := map[string]string{}
	if strings.TrimSpace(req.Spec.CommonName) != "" {
		record = reviewedSettings(req.Spec)
	}
	record[reviewOperation] = req.Operation
	record[reviewReason] = strings.TrimSpace(req.Reason)
	parentID := strings.TrimSpace(req.ParentID)
	if id := strings.TrimSpace(req.AuthorityID); id != "" {
		authority, err := h.store.GetCAAuthority(ctx, tenantID, id)
		if err != nil {
			return "", err
		}
		record[reviewAuthority] = authority.CommonName
		if parentID == "" && authority.ParentID != nil {
			parentID = *authority.ParentID
		}
	}
	if parentID != "" {
		parent, err := h.store.GetCAAuthority(ctx, tenantID, parentID)
		if err != nil {
			return "", err
		}
		record[reviewParent] = parent.CommonName
	}
	return reviewedText(record), nil
}

// ceremonyReview reads the record back. It answers nil for a ceremony that kept none.
func ceremonyReview(text string) *api.CACeremonyReview {
	var record map[string]string
	if text == "" || json.Unmarshal([]byte(text), &record) != nil {
		return nil
	}
	list := func(value string) []string {
		if value == "" {
			return []string{}
		}
		return strings.Split(value, ", ")
	}
	ttl, _ := strconv.ParseInt(record[reviewLifetime], 10, 64)
	out := &api.CACeremonyReview{
		Operation: record[reviewOperation], CommonName: record[reviewCommonName],
		Authority: record[reviewAuthority], Parent: record[reviewParent],
		KeyAlgorithm: record[reviewKeyAlgorithm], TTLSeconds: ttl,
		PermittedDNSDomains: list(record[reviewNames]), ExtendedKeyUsages: list(record[reviewUsages]),
		Reason: record[reviewReason],
	}
	if depth, err := strconv.Atoi(record[reviewPathLength]); err == nil {
		out.MaxPathLen = &depth
	}
	return out
}

// requireSettingsAsReviewed refuses a request whose settings differ from those that the ceremony's
// custodians reviewed, and says which differ. A ceremony that did not keep the settings, or a
// request that matches, is left to the checks that follow.
func (h *caHierarchyService) requireSettingsAsReviewed(ctx context.Context, tenantID, ceremonyID, purpose string, spec api.CASpec) error {
	c, err := h.store.GetKeyCeremony(ctx, tenantID, ceremonyID)
	if err != nil || c.Status != "pending" || c.Purpose == purpose || c.Reviewed == "" {
		return nil
	}
	differs := changedCASettings(c.Reviewed, reviewedCASettings(spec))
	if len(differs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: these settings are not the ones that the custodians approved for ceremony %s: %s. Put the approved settings back, or start a new ceremony for these and have it approved",
		api.ErrCAHierarchyConflict, ceremonyID, strings.Join(differs, "; "))
}

// changedCASettings names, one sentence each, the settings that differ between two texts made by
// reviewedCASettings. It names none when either text is not one.
func changedCASettings(approvedText, requestedText string) []string {
	var approved, requested map[string]string
	if json.Unmarshal([]byte(approvedText), &approved) != nil || json.Unmarshal([]byte(requestedText), &requested) != nil {
		return nil
	}
	var differs []string
	for _, name := range slices.Sorted(maps.Keys(requested)) {
		if value, reviewed := approved[name]; reviewed && value != requested[name] {
			differs = append(differs, fmt.Sprintf("the %s was %q when it was approved and is %q now", name, approved[name], requested[name]))
		}
	}
	return differs
}
