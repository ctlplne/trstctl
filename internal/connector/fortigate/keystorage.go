// SPDX-License-Identifier: BUSL-1.1

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// FortiOS keeps local certificates whose keys are on an HSM in a second table,
// certificate hsm-local, beside certificate local
// (https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/337946356/config-certificate-hsm-local).
// Fortinet's Ansible module reaches it at cmdb/certificate/hsm-local; the older
// name of the local table, which this connector writes to, is vpn.certificate,
// so both are asked.
var hsmLocalPaths = []string{"/api/v2/cmdb/certificate/hsm-local/", "/api/v2/cmdb/vpn.certificate/hsm-local/"}

// ReadKeyStorage reads whether the certificate that a delivery would replace is
// in certificate hsm-local: the one the bound setting names, or without a
// binding the object named after the target. It changes nothing.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(c.host)}
	name := certName(target)
	reading.Binding = connector.PlainKeyName("the local certificate " + name)
	if c.bindTo != "" {
		reading.Binding = "the setting " + c.bindTo.settingField()
		status, body, err := c.get(ctx, sb, c.bindTo.settingPath())
		if err != nil {
			return reading, fmt.Errorf("fortigate: read %s: %w", c.bindTo.settingField(), err)
		}
		if status == http.StatusUnauthorized {
			return reading, errors.New("status 401 (response body redacted)")
		}
		if status != http.StatusOK {
			return unreadable(reading, status), nil
		}
		var answer struct {
			Results map[string]any `json:"results"`
		}
		if json.Unmarshal(body, &answer) != nil || answer.Results == nil {
			reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadFailed
			return reading, nil
		}
		if name, _ = answer.Results[c.bindTo.settingField()].(string); name == "" {
			return reading, nil
		}
		// The setting names a certificate, so one of the tables has to show it.
		held, err := c.certificateStorage(ctx, sb, reading, name)
		if err != nil || held.Storage != connector.KeySoftware {
			return held, err
		}
		status, _, err = c.get(ctx, sb, localCertPath+url.PathEscape(name))
		switch {
		case err != nil:
			return reading, fmt.Errorf("fortigate: read certificate local: %w", err)
		case status == http.StatusUnauthorized:
			return reading, errors.New("fortigate: read certificate local: status 401 (response body redacted)")
		case status == http.StatusNotFound:
			held.Storage, held.Why = connector.KeyUnknown, connector.KeyReadNotFound
		case status != http.StatusOK:
			return unreadable(held, status), nil
		}
		return held, nil
	}
	return c.certificateStorage(ctx, sb, reading, name)
}

// certificateStorage says whether the named certificate is in the HSM table.
func (c *Connector) certificateStorage(ctx context.Context, sb connector.Sandbox, reading connector.KeyReading, name string) (connector.KeyReading, error) {
	reading.Object = connector.PlainKeyName(name)
	for _, path := range hsmLocalPaths {
		status, _, err := c.get(ctx, sb, path+url.PathEscape(name))
		switch {
		case err != nil:
			return reading, fmt.Errorf("fortigate: read certificate hsm-local: %w", err)
		case status == http.StatusOK:
			reading.Storage, reading.Said = connector.KeyHardware, connector.KeyInHardwareHSM
			return reading, nil
		case status == http.StatusUnauthorized:
			return reading, errors.New("fortigate: read certificate hsm-local: status 401 (response body redacted)")
		case status != http.StatusNotFound:
			return unreadable(reading, status), nil
		}
	}
	reading.Storage = connector.KeySoftware
	return reading, nil
}

func unreadable(reading connector.KeyReading, status int) connector.KeyReading {
	reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadFailed
	if status == http.StatusForbidden {
		reading.Why = connector.KeyReadForbidden
	}
	return reading
}

// get reads one resource; a server error is an error, so that the delivery is
// tried again.
func (c *Connector) get(ctx context.Context, sb connector.Sandbox, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", c.token))
	resp, err := sb.Request(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 {
		return resp.StatusCode, nil, errors.New("server error (response body redacted)")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		secret.Wipe(data)
		return 0, nil, err
	}
	return resp.StatusCode, data, nil
}

func (c *Connector) refuseKeyChange(ctx context.Context, sb connector.Sandbox, target string, softwareAllowed bool) error {
	reading, err := c.ReadKeyStorage(ctx, sb, target)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
