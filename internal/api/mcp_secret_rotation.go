// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func mcpRotationID(req mcpCallRequest) error {
	id := strings.TrimSpace(req.PathParams["id"])
	if id == "" {
		id = strings.TrimSpace(req.Subject)
	}
	if !validUUIDText(id) {
		return errStatus(http.StatusBadRequest, "supply the id returned by the list tool")
	}
	return nil
}

func mcpRotationSelectors(req mcpCallRequest) error {
	if k, present := req.Query["key"]; present && strings.TrimSpace(k) == "" {
		return errStatus(http.StatusBadRequest, "omit key to list all visible rotations or provide one exact key")
	}
	return nil
}

func mcpDeliverySelector(req mcpCallRequest) error {
	if strings.TrimSpace(req.Query["name"]) == "" {
		return errStatus(http.StatusBadRequest, "supply query.name for one secret")
	}
	return nil
}

// Identifiers can include short namespaces like billing/reader. Do not
// copy private endpoint, credential, account reference or raw error fields.
func mcpRotationLabel(s string) string {
	if len(s) > 128 || s == "" {
		return "[redacted]"
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." || mcpLeaseLabel(part) != part {
			return "[redacted]"
		}
	}
	return s
}

// Qualified rotation providers use the same public source or connector ID
// as their standalone tools. Keep other namespace and reference syntax private.
func mcpRotationProvider(value string) string {
	for _, prefix := range []string{secretDynamicLeaseRotationPrefix, secretConnectorRotationPrefix} {
		if label, found := strings.CutPrefix(value, prefix); found {
			if label == "" || label == "." || label == ".." || mcpLeaseLabel(label) != label {
				return "[redacted]"
			}
			return prefix + label
		}
	}
	return mcpLeaseLabel(value)
}

func mcpRotationTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func mcpRotationJob(raw json.RawMessage) (mcpserver.Finding, error) {
	var job secretStaticRotationView
	bad := errors.New("invalid rotation evidence")
	if json.Unmarshal(raw, &job) != nil || !validUUIDText(job.ID) || job.Provider == "" || job.Key == "" || job.UpdatedAt.IsZero() || job.ResultVersion < 0 || job.ExpectedVersion < 0 || job.RestoredVersion < 0 || job.Terminal != store.SecretStaticRotationPhaseTerminal(job.Phase) {
		return mcpserver.Finding{}, bad
	}
	switch job.Phase {
	case store.SecretStaticRotationPrepared, store.SecretStaticRotationQueued, store.SecretStaticRotationStaged, store.SecretStaticRotationCutover, store.SecretStaticRotationVerified:
	default:
		if !job.Terminal {
			return mcpserver.Finding{}, bad
		}
	}
	if job.CredentialValid != staticRotationCredentialValid(store.SecretStaticRotationCommand{Phase: job.Phase}) || len(job.ConsumerStates) != len(job.Consumers) {
		return mcpserver.Finding{}, bad
	}
	confirmed := 0
	var waiting []string
	for i, c := range job.ConsumerStates {
		if c.Consumer != job.Consumers[i] || c.Consumer == "" || c.VerifiedVersion < 0 || c.Adopted != (job.ResultVersion > 0 && c.VerifiedVersion >= job.ResultVersion) {
			return mcpserver.Finding{}, bad
		}
		if c.Adopted {
			confirmed++
		} else {
			waiting = append(waiting, mcpRotationLabel(c.Consumer))
		}
	}
	adoption := consumerAdoptionNotRequested
	if len(job.Consumers) > 0 {
		adoption = consumerAdoptionPending
		if confirmed == len(job.Consumers) {
			adoption = consumerAdoptionAdopted
		}
	}
	if job.ConsumerAdoption != adoption {
		return mcpserver.Finding{}, bad
	}
	attrs := map[string]string{
		"rotation_id": job.ID, "provider": mcpRotationProvider(job.Provider), "secret_name": mcpRotationLabel(job.Key),
		"rotation_state": job.Phase, "terminal": strconv.FormatBool(job.Terminal),
		"credential_valid": strconv.FormatBool(job.CredentialValid), "consumer_adoption": adoption,
		"applications_confirmed": strconv.Itoa(confirmed), "applications_requested": strconv.Itoa(len(job.Consumers)),
		"applications_waiting": strings.Join(waiting, ", "), "retire_not_before": mcpRotationTime(job.RetireNotBefore),
		"updated_at": mcpRotationTime(&job.UpdatedAt), "terminal_at": mcpRotationTime(job.TerminalAt),
	}
	if job.ResultVersion > 0 {
		attrs["result_version"] = strconv.Itoa(job.ResultVersion)
	}
	if job.RestoredVersion > 0 {
		attrs["restored_version"] = strconv.Itoa(job.RestoredVersion)
	}
	if job.RetirementIssue == "postgres_session_termination_denied" {
		attrs["retirement_issue"] = job.RetirementIssue
	}
	if validUUIDText(job.ScheduleID) {
		attrs["schedule_id"] = job.ScheduleID
	}
	summary := "Rotation is " + job.Phase + "."
	switch adoption {
	case consumerAdoptionNotRequested:
		summary += " Application confirmation was not requested."
	case consumerAdoptionPending:
		summary += " Some requested applications have not confirmed this version or a later one."
	case consumerAdoptionAdopted:
		summary += " All requested applications reported this version or a later one verified."
	}
	return mcpInventoryRecord("secret_rotation", job.ID, "secret_rotations", summary, job.UpdatedAt, attrs), nil
}

// Report delivery evidence per consumer. The service only knows about
// applications that have reported. An empty report proves no adoption.
func mcpRotationDeliveries(tool string, req mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	var report secretDeliveriesResponse
	bad := errors.New("invalid secret delivery evidence")
	if json.Unmarshal(raw, &report) != nil || report.Name == "" || report.Name != strings.TrimSpace(req.Query["name"]) || report.CurrentVersion < 1 || report.Consumers == nil {
		return mcpCallResponse{}, bad
	}
	var rows []mcpserver.Finding
	var refs []string
	seen := make(map[string]bool, len(report.Consumers))
	current := strconv.Itoa(report.CurrentVersion)
	now := time.Now().UTC()
	for i, c := range report.Consumers {
		if c.Consumer == "" || seen[c.Consumer] || c.InjectedVersion < 0 || c.VerifiedVersion < 0 {
			return mcpCallResponse{}, bad
		}
		seen[c.Consumer] = true
		want := "behind"
		if c.VerifiedVersion >= report.CurrentVersion {
			want = "verified"
		} else if c.InjectedVersion >= report.CurrentVersion {
			want = "injected"
		}
		if c.State != want {
			return mcpCallResponse{}, bad
		}
		attrs := map[string]string{"consumer": mcpRotationLabel(c.Consumer), "current_version": current, "application_state": want, "secret_name": mcpRotationLabel(report.Name),
			"injected_at": mcpRotationTime(c.InjectedAt), "verified_at": mcpRotationTime(c.VerifiedAt)}
		if c.InjectedVersion > 0 {
			attrs["injected_version"] = strconv.Itoa(c.InjectedVersion)
		}
		if c.VerifiedVersion > 0 {
			attrs["verified_version"] = strconv.Itoa(c.VerifiedVersion)
		}
		summary := "Application is behind the stored version."
		switch want {
		case "verified":
			summary = "Application reported the current version verified."
		case "injected":
			summary = "Application loaded the current version. Verification is outstanding."
		}
		row := mcpInventoryRecord("secret_delivery", strconv.Itoa(i+1), "secret_deliveries", summary, now, attrs)
		rows = append(rows, row)
		refs = append(refs, row.EvidenceIDs...)
	}
	text := "Stored version " + current + ". Only applications that reported are shown."
	if len(rows) == 0 {
		text = "Stored version " + current + ". No application has reported delivery."
	}
	out := mcpResult(tool, text, refs, rows)
	complete := true
	out.Sufficient = &complete
	return out, nil
}

func mcpRotationSchedule(raw json.RawMessage) (mcpserver.Finding, error) {
	var v secretRotationScheduleResponse
	bad := errors.New("invalid rotation schedule evidence")
	if json.Unmarshal(raw, &v) != nil || !validUUIDText(v.ID) || v.Provider == "" || v.Key == "" || v.IntervalSeconds <= 0 || v.UpdatedAt.IsZero() {
		return mcpserver.Finding{}, bad
	}
	switch v.LastRunStatus {
	case "", "completed", "queued", "failed", "rolled_back", "rollback_failed", "retire_pending", "delivery_failed", "unsupported":
	default:
		return mcpserver.Finding{}, bad
	}
	state := "paused"
	if v.RetiredAt != nil {
		state = "retired"
	} else if v.Enabled {
		if v.NextRunAt.IsZero() {
			return mcpserver.Finding{}, bad
		}
		state = "enabled"
	}
	attrs := map[string]string{"schedule_id": v.ID, "schedule_name": mcpRotationLabel(v.Name), "schedule_state": state, "interval_seconds": strconv.Itoa(v.IntervalSeconds),
		"secret_name": mcpRotationLabel(v.Key), "provider": mcpRotationProvider(v.Provider), "last_run_status": v.LastRunStatus, "last_run_at": mcpRotationTime(v.LastRunAt), "retired_at": mcpRotationTime(v.RetiredAt),
		"applications_requested": strconv.Itoa(len(v.Consumers)), "retire_after_seconds": strconv.Itoa(v.RetireAfterSeconds)}
	if state == "enabled" {
		attrs["next_run_at"] = mcpRotationTime(&v.NextRunAt)
	}
	return mcpInventoryRecord("secret_rotation_schedule", v.ID, "secret_rotation_schedules", "Rotation schedule is "+state+".", v.UpdatedAt, attrs), nil
}

func mcpRotationBody(raw json.RawMessage) error {
	var req secretRotationRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid(raw) || decoder.Decode(&req) != nil || normalizeSecretRotationRequest(&req) != nil {
		return errStatus(http.StatusBadRequest, "provide a rotation draft with provider, key and old_ref, never a credential")
	}
	return nil
}

// Only copy a locally defined remedy. Blocker text can contain raw provider
// details, private identifiers, or an account name.
func mcpRotationRemedy(reason string) string {
	switch reason {
	case staticRotationUnboundOldRefDetail, staticReferenceReviewDetail:
		return "Confirm the current reference and provider endpoint in Secrets."
	case staticRotationSinglePhaseDetail:
		return "Review the immediate loss of the old credential before acknowledging single-phase rotation."
	case staticRotationInFlightDetail:
		return "Wait for the active rotation to finish."
	case staticRotationProviderUnavailableDetail:
		return "Check the configured source and role in Secrets."
	case staticRotationConsumersDetail, staticRotationRetireAfterDetail, staticRotationConsumerDeadlineDetail, staticRotationGateOnlyStaticDetail:
		return "Check the application list and retirement deadline in Secrets."
	case "application secret was not found":
		return "Check the secret name and access."
	default:
		return "Open the rotation plan in Secrets for details."
	}
}

func mcpRotationPlan(req mcpCallRequest, raw json.RawMessage) (mcpserver.Finding, error) {
	var plan secretRotationPreviewResponse
	var draft secretRotationRequest
	invalid := errors.New("invalid rotation preview")
	if json.Unmarshal(req.Body, &draft) != nil || normalizeSecretRotationRequest(&draft) != nil || json.Unmarshal(raw, &plan) != nil ||
		plan.Capability != "F37" || plan.RequiredPermission != "secrets:write" || !plan.EffectFree || plan.Provider != draft.Provider || plan.Key != draft.Key ||
		plan.PreviewWrites == nil || len(plan.PreviewWrites) > 0 || plan.PreviewExternalEffects == nil || len(plan.PreviewExternalEffects) > 0 ||
		plan.Blockers == nil || plan.Ready != (len(plan.Blockers) == 0) || plan.CurrentVersion < 0 || plan.NextVersion < 0 {
		return mcpserver.Finding{}, invalid
	}
	attrs := map[string]string{"provider": mcpRotationProvider(plan.Provider), "secret_name": mcpRotationLabel(plan.Key),
		"ready": strconv.FormatBool(plan.Ready), "effect_free": "true", "applications_requested": strconv.Itoa(len(draft.Consumers)),
		"retire_after_seconds": strconv.Itoa(draft.RetireAfterSeconds)}
	if plan.CurrentVersion > 0 {
		attrs["current_version"] = strconv.Itoa(plan.CurrentVersion)
	}
	if plan.NextVersion > 0 {
		attrs["next_version"] = strconv.Itoa(plan.NextVersion)
	}
	if plan.RotationPhase == "single_phase" || plan.RotationPhase == "two_phase" {
		attrs["rotation_model"] = plan.RotationPhase
	}
	summary := "The preview passed. No credential changed."
	if !plan.Ready {
		summary = "The preview is blocked. No credential changed."
		seen := map[string]bool{}
		var remedies []string
		for _, b := range plan.Blockers {
			help := mcpRotationRemedy(b)
			if !seen[help] {
				remedies = append(remedies, help)
				seen[help] = true
			}
		}
		attrs["blockers"] = strings.Join(remedies, " ")
	}
	return mcpInventoryRecord("secret_rotation_preview", "plan", "secret_rotation_preview", summary, time.Now(), attrs), nil
}
