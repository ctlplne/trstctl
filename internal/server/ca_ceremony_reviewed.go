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

// reviewedCASettings is how a ceremony remembers the settings that its custodians reviewed: JSON
// text of setting name to value, so that a request that differs can name the setting.
func reviewedCASettings(spec api.CASpec) string {
	list := func(values []string) string {
		sorted := slices.Sorted(slices.Values(values))
		return strings.Join(sorted, ", ")
	}
	text, err := json.Marshal(map[string]string{
		"common name":           spec.CommonName,
		"permitted DNS domains": list(spec.PermittedDNSDomains),
		"path length":           strconv.Itoa(spec.MaxPathLen),
		"key usages":            list(spec.ExtendedKeyUsages),
		"lifetime in seconds":   strconv.FormatInt(spec.TTLSeconds, 10),
		"key algorithm":         strings.ToLower(spec.SignatureAlgorithm),
	})
	if err != nil || len(text) > maxReviewedCASettings {
		return ""
	}
	return string(text)
}

// maxReviewedCASettings is what the read model keeps of the settings. A CA with a longer list of
// names has a ceremony that says only that the settings differ.
const maxReviewedCASettings = 4096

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
		if approved[name] != requested[name] {
			differs = append(differs, fmt.Sprintf("the %s was %q when it was approved and is %q now", name, approved[name], requested[name]))
		}
	}
	return differs
}
