// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"encoding/json"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SealedKeyCopy is one private key sealed for the one-time key of a receiving
// agent. The control plane carries it and cannot read it.
type SealedKeyCopy struct {
	DestinationID string          `json:"destination_id"`
	AgentID       string          `json:"agent_id"`
	Sealed        json.RawMessage `json:"sealed"`
}

const rolloutHeldReason = "CERTIFICATE_HELD_BY_ROLLOUT"

// RolloutHeldError tells a key home that its certificate is signed and recorded,
// and is handed over when the ordered rollout reaches the switch. The control
// plane has taken the claim back: the agent keeps its key and request, reports
// nothing, and repeats the identical request when the job is offered again.
func RolloutHeldError() error {
	s := status.New(codes.FailedPrecondition, "the certificate is held until the ordered rollout reaches the switch; keep the key and repeat the identical request when this job is offered again")
	withDetails, err := s.WithDetails(&errdetails.ErrorInfo{Domain: "trstctl.agent", Reason: rolloutHeldReason})
	if err != nil {
		return s.Err()
	}
	return withDetails.Err()
}

// RolloutHeld recognizes RolloutHeldError.
func RolloutHeld(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.FailedPrecondition {
		return false
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == "trstctl.agent" && info.Reason == rolloutHeldReason {
			return true
		}
	}
	return false
}
