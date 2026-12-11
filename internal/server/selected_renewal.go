// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"

	"trstctl.com/trstctl/internal/store"
)

// An object-valued origin holds the reviewed inventory command. Historical
// schedulers use a string, and workers that only understand that string
// return a decode error before doing any work on a selected renewal.
func decodeRenewalTrigger(raw []byte) (transitionTrigger, error) {
	var trigger transitionTrigger
	if err := json.Unmarshal(raw, &trigger); err == nil {
		return trigger, nil
	}
	var selected struct {
		transitionTrigger
		Selection *store.ReviewedCertificateRenewal `json:"origin"`
	}
	if err := json.Unmarshal(raw, &selected); err != nil {
		return transitionTrigger{}, err
	}
	if selected.Selection == nil {
		return transitionTrigger{}, errors.New("missing reviewed renewal")
	}
	ref, err := selected.Selection.EvidenceRef()
	if err != nil {
		return transitionTrigger{}, err
	}
	trigger = selected.transitionTrigger
	if trigger.Issuance != nil || (trigger.Approval != nil) != selected.Selection.ApprovalRequired {
		return transitionTrigger{}, errors.New("selected renewal approval does not match the reviewed policy")
	}
	if trigger.Approval != nil {
		found := false
		for _, evidence := range trigger.Approval.EvidenceRefs {
			if evidence == ref {
				found = true
				break
			}
		}
		if !found {
			return transitionTrigger{}, errors.New("selected renewal does not match its approval")
		}
	}
	trigger.SelectedRenewal = selected.Selection
	trigger.Origin = "certificate_inventory"
	trigger.PredecessorFingerprint = selected.Selection.Fingerprint
	return trigger, nil
}

type selectedRenewalTargetKey struct{}

func checkSelectedRenewalTarget(ctx context.Context, target store.DeploymentTarget) error {
	selection, ok := ctx.Value(selectedRenewalTargetKey{}).(store.CertificateRenewalSelection)
	if ok && (target.ID != selection.TargetID || target.RevisionID != selection.TargetRevision || !target.Enabled) {
		return errors.New("server: the deployment destination changed after the selected renewal was reviewed")
	}
	return nil
}
