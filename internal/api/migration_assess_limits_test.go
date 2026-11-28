// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

func TestMigrationAssessmentValidatesMemberIDsBeforeReading(t *testing.T) {
	handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver())
	body, err := json.Marshal(map[string]any{
		"plan_id": "bounded-assessment", "require_full_trust": true,
		"waves": []map[string]any{{"id": "first", "ordinal": 1, "members": []string{"not-an-identity-id"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/migrations/assess", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
	request.Header.Set("X-Roles", "admin")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("assessment member validation = %d %s, want 400", response.Code, response.Body.String())
	}
}
