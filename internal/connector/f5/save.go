// SPDX-License-Identifier: BUSL-1.1

package f5

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// WithExclusiveDeviceSave allows a save of the whole running configuration.
// Only use this when other writers are excluded for the entire change.
func WithExclusiveDeviceSave() Option { return func(c *Connector) { c.saveDevice = true } }

func (c *Connector) saveConfiguration(ctx context.Context, sb connector.Sandbox) error {
	if !c.saveDevice {
		return nil
	}
	if err := c.saveRunning(ctx, sb); err != nil {
		return fmt.Errorf("%w: %w", connector.ErrSaveUnconfirmed, err)
	}
	return nil
}
func (c *Connector) saveRunning(ctx context.Context, sb connector.Sandbox) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/mgmt/tm/sys/config", bytes.NewReader([]byte(`{"command":"save"}`)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.user != "" || len(c.pass) > 0 {
		req.Header.Set("Authorization", c.basicAuth())
	}
	resp, err := sb.Request(req)
	if err != nil {
		return fmt.Errorf("f5: running configuration changed but device-wide save was not confirmed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return fmt.Errorf("f5: running configuration changed but save returned status %d, verify startup configuration", resp.StatusCode)
	}
	const limit = 64 << 10
	data, err := secret.ReadBounded(resp.Body, limit+1)
	defer secret.Wipe(data)
	var result saveResult
	if err != nil || len(data) > limit || json.Unmarshal(data, &result) != nil || !result.accepted() {
		return errors.New("f5: running configuration changed but save was not confirmed, verify startup configuration")
	}
	return nil
}

type saveResult struct {
	Kind    string `json:"kind"`
	Command string `json:"command"`
	Code    int    `json:"code"`
	Error   bool   `json:"error"`
	Status  string `json:"status"`
}

func (r saveResult) accepted() bool {
	if r.Error || (r.Code != 0 && r.Code != http.StatusOK) || (r.Status != "" && r.Status != "OK" && r.Status != "SUCCESS") {
		return false
	}
	const kind = "tm:sys:config:savestate"
	return (r.Kind == kind || r.Command == "save") && (r.Kind == "" || r.Kind == kind) && (r.Command == "" || r.Command == "save")
}
