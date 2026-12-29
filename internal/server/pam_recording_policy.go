// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A session is recorded by the access gateway that relays it, when the control
// plane has somewhere to keep the recording. Every other session runs without
// one, and whoever asks for it, approves it or reads it afterwards is told why.

// pamWithRecordingGap is the broker's configuration with the setting that
// recordings lack, which only the whole configuration knows.
func pamWithRecordingGap(cfg *config.Config) PAMConfig {
	out := pamFromConfig(cfg.PAM)
	out.RecordingGap = cfg.RecordingStorageGap()
	return out
}

// recordingAskedName labels the fact an approver reads beside such a request.
const recordingAskedName = "recording"

// recordingGapText says which setting is missing for recordings, or "" when
// this control plane keeps them.
func (s *pamService) recordingGapText() string {
	switch {
	case s.recordings != nil:
		return ""
	case s.recordingGap != "":
		return s.recordingGap
	}
	return "no object store keeps recordings; set object_store and audit.archive_object_store (TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE=true) and restart"
}

// sessionRecording says why a session to the target will not be recorded, or ""
// when its gateway records it. It refuses a gateway session that would run
// unrecorded unless the deployment chose that recording is optional.
func (s *pamService) sessionRecording(ctx context.Context, tenantID, targetType, targetID string) (string, error) {
	target, err := s.getPAMTarget(ctx, tenantID, targetType, targetID)
	if err != nil {
		return "", err
	}
	switch {
	case target.GatewayAgentID == "":
		return "the target has no access gateway, so the session goes straight to it", nil
	case s.recordings != nil:
		return "", nil
	case !s.gatewayRecordingOptional:
		return "", fmt.Errorf("%w: this session would run through a gateway without a recording, and recording is required: %s. "+
			"To allow unrecorded gateway sessions instead, set pam.gateway_recording to optional", api.ErrPAMInvalid, s.recordingGapText())
	}
	return s.recordingGapText(), nil
}

// templateNeedsRecording refuses a session that its template says must be
// recorded and that cannot be.
func (s *pamService) templateNeedsRecording() error {
	why := s.recordingGapText()
	if why == "" {
		why = "the target has no access gateway that records its sessions"
	}
	return fmt.Errorf("%w: this template requires a recorded gateway session: %s", api.ErrPAMInvalid, why)
}

// recordingReadable says why a session's recording cannot be read: the session
// ran without one, or this control plane has nowhere to read recordings from.
func (s *Server) recordingReadable(ctx context.Context, tenantID, sessionID string) error {
	if s.pam == nil {
		return api.ErrPAMUnavailable
	}
	if validUUID(sessionID) {
		session, err := s.store.GetPAMSession(ctx, tenantID, sessionID)
		if err != nil && !store.IsNotFound(err) {
			return err
		}
		if why := pamUnrecordedReason(session); why != "" {
			return fmt.Errorf("%w: this session was not recorded: %s", api.ErrPAMNotRecorded, why)
		}
	}
	if gap := s.pam.recordingGapText(); gap != "" {
		return fmt.Errorf("%w: this control plane cannot read recordings: %s", api.ErrPAMNotRecorded, gap)
	}
	return nil
}

// A handoff is a recorded gateway operation even though the browser activity
// that follows it is outside the gateway. Keep that distinction in the review.
func sessionRecordingFacts(targetType, unrecorded string) []string {
	if targetType != pamTargetAWSConsole || unrecorded != "" {
		return recordingFacts(unrecorded)
	}
	var asked approvalresource.Asked
	asked.Add(recordingAskedName, "the gateway records the AWS sign-in handoff only. Activity in the browser is outside the recording.")
	return asked
}

// recordingFacts is what a reviewer reads about an unrecorded session.
func recordingFacts(unrecorded string) []string {
	var asked approvalresource.Asked
	if unrecorded != "" {
		asked.Add(recordingAskedName, "this session will not be recorded: "+unrecorded)
	}
	return asked
}
