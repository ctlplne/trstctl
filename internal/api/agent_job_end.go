// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/orchestrator"
)

type agentJobEndRequest struct {
	Reason string `json:"reason"`
}

type agentJobEndResponse struct {
	AgentID string `json:"agent_id"`
	JobID   int64  `json:"job_id"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
}

// endAgentJob is an operator's decision that a job held by an agent is over. It
// is for a job whose agent is gone or never reports. The job is not offered
// again, because its effect may have happened on the host.
//
//trstctl:mutation
func (a *API) endAgentJob(w http.ResponseWriter, r *http.Request) {
	agentID := strings.TrimSpace(r.PathValue("id"))
	jobRef, parseErr := strconv.ParseInt(strings.TrimSpace(r.PathValue("job_id")), 10, 64)
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "ending agent jobs is not configured")
		}
		if parseErr != nil || jobRef <= 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "job_id must be the job number shown in the history")
		}
		var req agentJobEndRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		hold, err := a.orch.EndAgentJob(ctx, tenantID, agentID, jobRef, req.Reason)
		switch {
		case errors.Is(err, orchestrator.ErrAgentJobNotHeld):
			return 0, nil, errWithStatus(http.StatusNotFound, err)
		case errors.Is(err, orchestrator.ErrAgentJobLive):
			return 0, nil, errWithStatus(http.StatusConflict, err)
		case errors.Is(err, orchestrator.ErrAgentJobReason):
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		case err != nil:
			return 0, nil, err
		}
		return http.StatusOK, agentJobEndResponse{AgentID: agentID, JobID: jobRef, Kind: hold.Destination, State: "ended",
			Detail: "The job is ended and will not be offered again. Check the host: the effect may have happened. Then start the action again if it is still needed."}, nil
	})
}
