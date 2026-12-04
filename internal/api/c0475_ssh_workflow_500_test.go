// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// c0475Workflow fails every read with a driver-style error.
type c0475Workflow struct{ SSHWorkflowService }

var errC0475Driver = errors.New("pq: could not connect to 10.0.0.5:5432 SQLSTATE 08006")

func (c0475Workflow) SSHStatus(context.Context, string) (SSHStatus, error) {
	return SSHStatus{}, errC0475Driver
}

func (c0475Workflow) SSHKRLFleet(context.Context, string) (SSHKRLFleet, error) {
	return SSHKRLFleet{}, errC0475Driver
}

// TestC0475SSHWorkflowUnknownErrorsAreGeneric proves an error the workflow does
// not classify reaches the client as the generic internal error, not its text.
func TestC0475SSHWorkflowUnknownErrorsAreGeneric(t *testing.T) {
	a := &API{
		sshWorkflow: c0475Workflow{},
		tenantFn:    func(*http.Request) (string, error) { return "tenant-a", nil },
	}
	for name, handler := range map[string]http.HandlerFunc{"status": a.getSSHStatus, "krl fleet": a.getSSHKRLFleet} {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		body := rec.Body.String()
		if rec.Code != http.StatusInternalServerError || strings.Contains(body, "10.0.0.5") || strings.Contains(body, "SQLSTATE") {
			t.Fatalf("%s: status %d body %q leaks the cause", name, rec.Code, body)
		}
	}
}
