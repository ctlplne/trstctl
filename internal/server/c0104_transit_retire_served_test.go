// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// C0104: the served trim and delete routes. keys:write, which creates and
// rotates, cannot destroy key material; the keys:approve authority can. A
// trim makes older ciphertext undecryptable and frees the retained-version
// limit; a delete needs the name repeated and destroys the key. Both are
// recorded as lifecycle facts in the event log.
func TestServedTransitTrimAndDeleteNeedTheApproveAuthorityC0104(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	writer := seedServedAPIToken(t, ctx, h.store, h.tenant, "c0104-writer", []string{
		string(authz.KeysRead), string(authz.KeysWrite),
	})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "c0104-approver", []string{
		string(authz.KeysRead), string(authz.KeysApprove),
	})
	run := uuid.NewString()[:8]
	name := "c0104-" + run
	key := func(step string) string { return "c0104-" + run + "-" + step }

	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys", writer, key("create"), map[string]string{
		"name": name, "kind": "aead",
	}); code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, body)
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/encrypt", writer, key("encrypt"), map[string]any{
		"key": name, "plaintext": []byte("old"),
	})
	var old struct {
		Ciphertext string `json:"ciphertext"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &old) != nil {
		t.Fatalf("encrypt = %d %s", code, body)
	}
	for i := 0; i < 31; i++ {
		if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/rotate", writer, key(fmt.Sprintf("rotate-%d", i)), map[string]string{
			"name": name,
		}); code != http.StatusOK {
			t.Fatalf("rotate %d = %d %s", i+2, code, body)
		}
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/rotate", writer, key("rotate-over"), map[string]string{
		"name": name,
	}); code != http.StatusTooManyRequests {
		t.Fatalf("33rd retained version = %d %s", code, body)
	}

	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/trim", writer, key("trim-writer"), map[string]any{
		"name": name, "min_available_version": 31,
	}); code != http.StatusForbidden {
		t.Fatalf("keys:write trimmed key material: %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/trim", approver, key("trim-range"), map[string]any{
		"name": name, "min_available_version": 33,
	}); code != http.StatusBadRequest {
		t.Fatalf("trim beyond the current version = %d %s", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/trim", approver, key("trim"), map[string]any{
		"name": name, "min_available_version": 31,
	})
	var trimmed struct {
		Version             int `json:"version"`
		MinAvailableVersion int `json:"min_available_version"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &trimmed) != nil || trimmed.Version != 32 || trimmed.MinAvailableVersion != 31 {
		t.Fatalf("trim = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/decrypt", writer, "", map[string]any{
		"key": name, "ciphertext": old.Ciphertext,
	}); code != http.StatusBadRequest || !strings.Contains(string(body), "trimmed") {
		t.Fatalf("decrypt under a trimmed version = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/rotate", writer, key("rotate-after-trim"), map[string]string{
		"name": name,
	}); code != http.StatusOK {
		t.Fatalf("rotate after the trim = %d %s", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/transit/keys/"+name+"/versions", writer, "", nil)
	var history struct {
		Versions []struct {
			Version  int  `json:"version"`
			Recorded bool `json:"recorded"`
		} `json:"versions"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &history) != nil || len(history.Versions) != 3 || history.Versions[0].Version != 31 {
		t.Fatalf("versions after trim = %d %s", code, body)
	}

	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/delete", approver, key("delete-unconfirmed"), map[string]string{
		"name": name, "confirm_name": name + "x",
	}); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed delete = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/delete", writer, key("delete-writer"), map[string]string{
		"name": name, "confirm_name": name,
	}); code != http.StatusForbidden {
		t.Fatalf("keys:write deleted a key: %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/keys/delete", approver, key("delete"), map[string]string{
		"name": name, "confirm_name": name,
	}); code != http.StatusOK || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("delete = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/transit/encrypt", writer, key("encrypt-deleted"), map[string]any{
		"key": name, "plaintext": []byte("x"),
	}); code == http.StatusOK {
		t.Fatalf("a deleted key still encrypts: %s", body)
	}
	for _, eventType := range []string{"transit.key.trimmed", "transit.key.deleted"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing lifecycle fact %s", eventType)
		}
	}
}
