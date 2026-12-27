// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The preview of a one-time sync says whether the target holds the value of the caller's own
// secret, also under a key that trstctl never wrote. Whoever may write one secret of their own
// tests guesses for every secret that the target's credential reads.
func TestASyncPreviewDoesNotConfirmAGuess(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{"payroll/door-code": {"SecretString": "471108"}}, mayRead: true} // #nosec G101 -- a made-up value of this test (CWE-798)
	server := httptest.NewServer(account)
	t.Cleanup(server.Close)
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)})
	h.request(http.MethodPost, "/api/v1/secrets/store", "mine", map[string]any{"name": "mine/guess", "value": "000000"}, http.StatusCreated)
	ask := func(guess, remoteKey string) string {
		h.request(http.MethodPut, "/api/v1/secrets/store/mine/guess", "guess-"+guess+remoteKey, map[string]any{"value": guess}, http.StatusOK)
		var plan struct {
			AtTarget string `json:"at_target"`
		}
		raw := h.request(http.MethodPost, "/api/v1/secrets/syncs/preview", "", map[string]any{"name": "mine/guess", "target": "aws", "remote_key": remoteKey}, http.StatusOK)
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		return plan.AtTarget
	}
	wrong, right, absent := ask("123456", "payroll/door-code"), ask("471108", "payroll/door-code"), ask("471108", "payroll/none")
	if wrong != right {
		t.Errorf("the preview tells a wrong guess (%s) from the right one (%s) for a value of somebody else that trstctl never wrote; a key that does not exist reads %s", wrong, right, absent)
	}

	// Nor does the outcome of the job: a value that equals what is there stops like any other.
	for key, guess := range map[string]string{"deliver-wrong": "123456", "deliver-right": "471108"} {
		h.request(http.MethodPut, "/api/v1/secrets/store/mine/guess", "set-"+key, map[string]any{"value": guess}, http.StatusOK)
		var queued struct {
			JobID string `json:"job_id"`
		}
		raw := h.request(http.MethodPost, "/api/v1/secrets/syncs", key, map[string]any{"name": "mine/guess", "target": "aws", "remote_key": "payroll/door-code"}, http.StatusOK)
		if err := json.Unmarshal(raw, &queued); err != nil {
			t.Fatal(err)
		}
		h.drain()
		job := string(h.request(http.MethodGet, "/api/v1/secrets/syncs/"+queued.JobID, "", nil, http.StatusOK))
		if !strings.Contains(job, `"status":"failed"`) || !strings.Contains(job, "a value that trstctl did not write") {
			t.Errorf("%s: job = %s", key, job)
		}
	}
}
