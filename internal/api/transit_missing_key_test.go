// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/transit"
)

func transitPost(handler http.Handler, path, roles, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "missing-key-"+path+body)
	req.Header.Set("X-Tenant-ID", transitPostureTenant)
	req.Header.Set("X-Subject", "operator-a")
	req.Header.Set("X-Roles", roles)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestTransitDecryptOnAMissingKeyAnswersNotFoundWithTheReason(t *testing.T) {
	ctx := context.Background()
	svc := transit.NewService(auditsink.Nop{})
	t.Cleanup(svc.Destroy)
	if _, err := svc.CreateKey(ctx, transitPostureTenant, "retired", transit.KindAEAD); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteKey(ctx, transitPostureTenant, "retired"); err != nil {
		t.Fatal(err)
	}
	handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver(), api.WithTransit(svc))
	// Decrypt is the one key-name route served without the mutation pipeline;
	// every route maps its errors through the same function.
	for key, want := range map[string]string{"payments": `"payments" does not exist`, "retired": `"retired" was deleted`} {
		rec := transitPost(handler, "/api/v1/transit/decrypt", "admin", `{"key":"`+key+`","ciphertext":"trv:1:AAAA"}`)
		var problem struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &problem)
		if rec.Code != http.StatusNotFound || !strings.Contains(problem.Detail, want) || strings.Contains(problem.Detail, "AEAD") {
			t.Errorf("decrypt %s: status=%d body=%s, want 404 with %q", key, rec.Code, rec.Body.String(), want)
		}
	}
}

func TestTransitDecryptWithoutKeysWriteStaysForbiddenForAMissingKey(t *testing.T) {
	svc := transit.NewService(auditsink.Nop{})
	t.Cleanup(svc.Destroy)
	handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver(), api.WithTransit(svc))
	for _, roles := range []string{"viewer", "auditor"} {
		rec := transitPost(handler, "/api/v1/transit/decrypt", roles, `{"key":"payments","ciphertext":"trv:1:AAAA"}`)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "payments") {
			t.Errorf("%s: status=%d body=%s, want 403 that does not name the key", roles, rec.Code, rec.Body.String())
		}
	}
}
