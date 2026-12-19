// SPDX-License-Identifier: BUSL-1.1

package netscaler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// WithExclusiveDeviceSave permits a save of the current partition. The target
// must exclude concurrent administrators for the entire operation.
func WithExclusiveDeviceSave() Option { return func(c *Connector) { c.saveDevice = true } }

const nsConfigPath = "/nitro/v1/config/nsconfig"

// A missing flag is unknown. Treating it as false could persist an unrelated
// edit, or turn an unsuccessful save into an apparently durable renewal.
func (c *Connector) requireClean(ctx context.Context, sb connector.Sandbox, token []byte) error {
	if !c.saveDevice {
		return nil
	}
	if err := c.checkSaveState(ctx, sb, token); err != nil {
		return fmt.Errorf("%w: %w", connector.ErrSaveBlocked, err)
	}
	return nil
}
func (c *Connector) checkSaveState(ctx context.Context, sb connector.Sandbox, token []byte) error {
	var reply struct {
		Config []struct {
			Changed *bool `json:"configchanged"`
		} `json:"nsconfig"`
	}
	found, err := c.readConfig(ctx, sb, token, nsConfigPath, &reply)
	if err != nil {
		return fmt.Errorf("netscaler: read configuration save state: %w", err)
	}
	if !found || len(reply.Config) != 1 || reply.Config[0].Changed == nil {
		return errors.New("netscaler: configuration save state unknown, check nsconfig read permission")
	}
	if *reply.Config[0].Changed {
		return errors.New("netscaler: changes remain unsaved, review the running configuration before retrying")
	}
	return nil
}

func (c *Connector) verifyFiles(ctx context.Context, sb connector.Sandbox, token []byte, target, cert, key string) error {
	var reply struct {
		Keys []struct{ Certkey, Cert, Key string } `json:"sslcertkey"`
	}
	found, err := c.readConfig(ctx, sb, token, "/nitro/v1/config/sslcertkey/"+url.PathEscape(target), &reply)
	if err != nil {
		return err
	}
	if !found || len(reply.Keys) != 1 {
		return errors.New("netscaler: cannot verify the updated certkey")
	}
	entry := reply.Keys[0]
	matches := func(got, want string) bool { return got == want || got == path.Join(c.fileLocation, want) }
	if entry.Certkey != target || !matches(entry.Cert, cert) || !matches(entry.Key, key) {
		return errors.New("netscaler: active certkey differs from the request, inspect the certificate and key files")
	}
	return nil
}

func (c *Connector) persist(ctx context.Context, sb connector.Sandbox, token []byte, target, cert, key string) error {
	if !c.saveDevice {
		return nil
	}
	if err := c.verifyFiles(ctx, sb, token, target, cert, key); err != nil {
		return err
	}
	// Never request an all-partition save.
	data, err := c.call(ctx, sb, http.MethodPost, nsConfigPath+"?action=save", token, map[string]map[string]bool{"nsconfig": {"all": false}})
	defer secret.Wipe(data)
	if err != nil {
		return fmt.Errorf("netscaler: running certkey changed but save was not confirmed: %w", err)
	}
	var reply struct {
		Code *int `json:"errorcode"`
	}
	if json.Unmarshal(data, &reply) != nil || reply.Code == nil || *reply.Code != 0 {
		return errors.New("netscaler: running certkey changed but save was not confirmed, verify startup configuration")
	}
	if err := c.checkSaveState(ctx, sb, token); err != nil {
		return err
	}
	return c.verifyFiles(ctx, sb, token, target, cert, key)
}

// NITRO can return a failure envelope with an HTTP success status. Do not
// include vendor messages in the error. They may echo the submitted data.
func checkNITRO(data []byte) error {
	var envelope struct {
		Code     int    `json:"errorcode"`
		Severity string `json:"severity"`
	}
	if len(data) == 0 {
		return nil
	}
	if json.Unmarshal(data, &envelope) != nil {
		return errors.New("decode response failed (details redacted)")
	}
	if envelope.Code != 0 || strings.EqualFold(envelope.Severity, "ERROR") {
		return fmt.Errorf("NITRO error %d (response message redacted)", envelope.Code)
	}
	return nil
}

// Preview authenticates and checks the intended certkey, a server binding
// and, when configured, a clean starting point. It never writes a config.
func (c *Connector) Preview(ctx context.Context, sb connector.Sandbox, target string) (connector.Preview, error) {
	token, err := c.login(ctx, sb)
	if err != nil {
		return connector.Preview{}, err
	}
	defer secret.Wipe(token)
	defer func() { _ = c.logout(ctx, sb, token) }()
	if err := c.requireClean(ctx, sb, token); err != nil {
		return connector.Preview{}, err
	}
	current, err := c.readInstalled(ctx, sb, token, target)
	if err != nil {
		return connector.Preview{}, err
	}
	if !current.Bound {
		return connector.Preview{}, errors.New("netscaler: check the certkey and virtual server binding")
	}
	save := "review pending changes and save the configuration manually before reboot"
	if c.saveDevice {
		save = "request a device-wide configuration save in this partition after binding verification. Exclude other administrators for the whole change"
	}
	return connector.Preview{Endpoint: c.baseURL, Detail: "The account read the existing certkey and its virtual server binding. Verify write access and the live listener separately.", WouldMutate: []string{"upload the certificate and key into " + c.fileLocation, "update the sslcertkey binding for " + target, save}}, nil
}
