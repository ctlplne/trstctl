// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// profiles protect-names makes the approval of a rule from an earlier release cover its names.
// It reads the rule and saves it again with that one setting, which is reviewed like any change.
func runProfileProtectNames(ctx context.Context, name string, env Env, stdout, stderr io.Writer, server, token, tenant, caFile, requestedKey string) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if server == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}
	client, err := httpClientForEnv(env, caFile)
	if err != nil {
		return fail(err)
	}
	status, out, err := do(ctx, client, server, http.MethodGet, "/api/v1/profiles", nil, nil, token, tenant, "", "")
	if err != nil {
		return fail(err)
	}
	var list struct {
		Items []struct {
			Name    string         `json:"name"`
			Version int            `json:"version"`
			Spec    map[string]any `json:"spec"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(out, &list) != nil {
		writeJSON(stderr, out)
		return fail(fmt.Errorf("the rules cannot be read (HTTP %d)", status))
	}
	for _, rule := range list.Items {
		if rule.Name != name {
			continue
		}
		if rule.Spec["requires_approval"] != true {
			return fail(fmt.Errorf("the rule %s asks for no approval; set requires_approval in it first", name))
		}
		rule.Spec["approval_covers"] = "names"
		body, err := json.Marshal(map[string]any{"name": name, "spec": rule.Spec, "expected_active_version": rule.Version})
		if err != nil {
			return fail(err)
		}
		status, out, err = do(ctx, client, server, http.MethodPost, "/api/v1/profiles", nil, body, token, tenant, mutationIdempotencyKey(requestedKey), "")
		if err != nil {
			return fail(err)
		}
		writeJSON(stdout, out)
		if status != http.StatusCreated && status != http.StatusAccepted {
			return 1
		}
		return 0
	}
	return fail(fmt.Errorf("no active rule is named %s", name))
}
