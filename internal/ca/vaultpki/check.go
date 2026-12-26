// SPDX-License-Identifier: BUSL-1.1

package vaultpki

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ ca.Checker = (*backend)(nil)

func (b *backend) get(ctx context.Context, path string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(b.cfg.BaseURL, "/")+path, nil)
	if err != nil {
		return 0, err
	}
	// net/http takes header values as strings; the request and its header are
	// dropped as soon as the answer is read.
	req.Header.Set("X-Vault-Token", string(b.cfg.Token))
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return resp.StatusCode, err
	}
	defer secret.Wipe(data)
	if resp.StatusCode == http.StatusOK && out != nil {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// Check asks Vault whether the token is valid, whether it may sign and revoke
// under the mount, and what the role allows.
func (b *backend) Check(ctx context.Context) []ca.CheckStep {
	status, err := b.get(ctx, "/v1/auth/token/lookup-self", nil)
	if err != nil || status != http.StatusOK {
		return []ca.CheckStep{{Name: "token", Detail: fmt.Sprintf(
			"The token was not accepted (HTTP %d). Check bearer_token_ref and that the token has not expired.", status)}}
	}
	steps := []ca.CheckStep{{Name: "token", OK: true, Detail: "The token is valid."}}
	var role struct {
		Data struct {
			MaxTTL int64 `json:"max_ttl"`
		} `json:"data"`
	}
	status, err = b.get(ctx, "/v1/"+b.cfg.Mount+"/roles/"+b.cfg.Role, &role)
	switch {
	case err == nil && status == http.StatusOK:
		detail := "The role exists."
		if role.Data.MaxTTL > 0 {
			detail += fmt.Sprintf(" Longest certificate: %d seconds.", role.Data.MaxTTL)
		}
		steps = append(steps, ca.CheckStep{Name: "role", OK: true, Detail: detail})
	case status == http.StatusForbidden:
		steps = append(steps, ca.CheckStep{Name: "role", OK: true, Detail: "The token may not read the role, so trstctl cannot check its name or limits."})
	default:
		steps = append(steps, ca.CheckStep{Name: "role", Detail: fmt.Sprintf(
			"There is no role %q under the mount %q (HTTP %d). Check mount and role.", b.cfg.Role, b.cfg.Mount, status)})
	}
	return append(steps, b.checkCapabilities(ctx)...)
}

// checkCapabilities asks Vault what the token may do at the two paths trstctl
// writes to. A policy that keeps the token from asking says nothing either way.
func (b *backend) checkCapabilities(ctx context.Context) []ca.CheckStep {
	sign, revoke := b.cfg.Mount+"/sign/"+b.cfg.Role, b.cfg.Mount+"/revoke"
	body, err := json.Marshal(map[string]any{"paths": []string{sign, revoke}})
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(b.cfg.BaseURL, "/")+"/v1/sys/capabilities-self", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", string(b.cfg.Token))
	resp, err := b.client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return nil
	}
	defer secret.Wipe(data)
	var granted map[string]json.RawMessage
	if resp.StatusCode != http.StatusOK || json.Unmarshal(data, &granted) != nil {
		return nil
	}
	steps := make([]ca.CheckStep, 0, 2)
	for _, need := range []struct{ name, path, purpose string }{{"sign permission", sign, "issue"}, {"revoke permission", revoke, "revoke"}} {
		var can []string
		if json.Unmarshal(granted[need.path], &can) != nil {
			continue
		}
		if slices.Contains(can, "update") || slices.Contains(can, "root") {
			steps = append(steps, ca.CheckStep{Name: need.name, OK: true, Detail: "The token may " + need.purpose + "."})
			continue
		}
		steps = append(steps, ca.CheckStep{Name: need.name, Detail: "The token may not " + need.purpose +
			": its policy needs the update capability on " + need.path + "."})
	}
	return steps
}
