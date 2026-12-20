// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

// Keep the request fingerprint for every byte, but let reviewers inspect
// the exact public IDs and versions without copying free text or credentials.
func describeMCPReview(r *http.Request, op string, body []byte, intent *orchestrator.OperationApprovalIntent) {
	switch op {
	case "assignOwnership":
		view := r.WithContext(r.Context())
		view.Body = io.NopCloser(bytes.NewReader(body))
		var req struct {
			OwnerID      string   `json:"owner_id"`
			InventoryIDs []string `json:"inventory_ids"`
		}
		if decodeJSON(view, &req) != nil || len(req.InventoryIDs) < 1 || len(req.InventoryIDs) > projections.MaxOwnershipAssignmentAssets {
			return
		}
		owner, ok := mcpPublicUUID(strings.TrimSpace(req.OwnerID))
		if !ok {
			return
		}
		intent.ResourceName = "Assign " + strconv.Itoa(len(req.InventoryIDs)) + " inventory record"
		if len(req.InventoryIDs) != 1 {
			intent.ResourceName += "s"
		}
		intent.ResourceName += " · proposed owner " + owner
		hidden := 0
		for _, raw := range req.InventoryIDs {
			kind, id, ok := strings.Cut(strings.TrimSpace(raw), "/")
			value, public := mcpPublicUUID(id)
			if !ok || !public || (kind != "certificate" && kind != "identity") {
				hidden++
				continue
			}
			ref := kind + ":" + value
			intent.EvidenceRefs = append(intent.EvidenceRefs, "inventory:"+ref)
			if len(req.InventoryIDs) == 1 {
				intent.ResourceName += " · " + kind + " " + value
				if kind == "certificate" {
					intent.EvidenceRefs = append(intent.EvidenceRefs, "proposed-owner:"+owner)
				}
			}
		}
		if hidden > 0 {
			intent.ResourceName += " · " + strconv.Itoa(hidden) + " private references omitted. Check the original request."
		}
	case "restoreProfileVersion":
		view := r.WithContext(r.Context())
		view.Body = io.NopCloser(bytes.NewReader(body))
		source, err := profileVersionFromPath(r)
		if err != nil {
			return
		}
		var req struct {
			ExpectedActiveVersion int `json:"expected_active_version"`
		}
		if decodeJSON(view, &req) != nil || req.ExpectedActiveVersion <= 0 {
			return
		}
		intent.TargetVersion = uint64(req.ExpectedActiveVersion)
		intent.ResourceName += " · restore version " + strconv.Itoa(source) + " over active version " + strconv.Itoa(req.ExpectedActiveVersion)
	}
}

func mcpPublicUUID(value string) (string, bool) {
	id, err := googleuuid.Parse(value)
	if err != nil || id.String() != value {
		return "", false
	}
	return id.String(), true
}
