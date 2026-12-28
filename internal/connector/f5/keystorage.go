// SPDX-License-Identifier: BUSL-1.1

package f5

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// Where a BIG-IP holds a key is the securityType of its key object, which a
// profile's cert-key-chain names. F5 documents the property for
// sys/file/ssl-key (https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-key.html)
// and its four values for the same object in tmsh
// (https://docs.f5.com/cli/tmsh-reference/13.0.0/modules/sys/sys_file_ssl-key/):
// normal and password are key files, fips is the card in the device and nethsm
// a network HSM. No page lists the words of the REST answer, so any other
// word, or none, is an unknown.
func keyStorageWord(word string) (connector.KeyStorage, string, string) {
	switch strings.ToLower(word) {
	case "normal", "password":
		return connector.KeySoftware, "", ""
	case "fips":
		return connector.KeyHardware, connector.KeyInFIPSCard, ""
	case "nethsm":
		return connector.KeyHardware, connector.KeyInNetworkHSM, ""
	case "":
		return connector.KeyUnknown, "", connector.KeyReadNoField
	}
	return connector.KeyUnknown, "", connector.KeyReadUnknownWord
}

// ReadKeyStorage reads where the key lives that the selected slot of the
// Client SSL profile serves. It changes nothing.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	if target == "" {
		target = c.profile
	}
	p, err := c.readProfile(ctx, sb, target)
	if err == errProfileMissing && c.slot == "" {
		return connector.KeyReading{Storage: connector.KeyUnknown, Why: connector.KeyReadNotFound, Device: c.host,
			Binding: "the client SSL profile " + target}, nil
	}
	if err != nil {
		return connector.KeyReading{}, err
	}
	return c.boundKey(ctx, sb, target, p)
}

// boundKey reads the key object of the slot that a change would replace. A
// slot that stays as it is does not matter.
func (c *Connector) boundKey(ctx context.Context, sb connector.Sandbox, profile string, p profileState) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: c.host, Binding: "the client SSL profile " + profile}
	if p.index < 0 {
		return reading, nil
	}
	if len(p.Chains) > 1 {
		reading.Binding += " (slot " + p.Chains[p.index].Name + ")"
	}
	reading.Object = p.Chains[p.index].Key
	name := reading.Object
	if !strings.HasPrefix(name, "/") {
		name = "/Common/" + name
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/mgmt/tm/sys/file/ssl-key/"+url.PathEscape(strings.ReplaceAll(name, "/", "~")), nil)
	if err != nil {
		return reading, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.basicAuth())
	resp, err := sb.Request(req)
	if err != nil {
		return reading, fmt.Errorf("f5: read where the key is held: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		reading.Storage = connector.KeyUnknown
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			reading.Why = connector.KeyReadForbidden
		case resp.StatusCode == http.StatusNotFound:
			reading.Why = connector.KeyReadNotFound
		case resp.StatusCode >= 500:
			// The device may answer the next attempt.
			return reading, fmt.Errorf("f5: read where the key is held: status %d (response body redacted)", resp.StatusCode)
		default:
			reading.Why = connector.KeyReadFailed
		}
		return reading, nil
	}
	data, err := secret.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return reading, err
	}
	defer secret.Wipe(data)
	var object struct {
		SecurityType string `json:"securityType"`
	}
	if err := json.Unmarshal(data, &object); err != nil {
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadFailed
		return reading, nil
	}
	reading.Storage, reading.Said, reading.Why = keyStorageWord(object.SecurityType)
	return reading, nil
}

// refuseKeyChange stops a change of a slot whose key may not be replaced by a
// software key.
func (c *Connector) refuseKeyChange(ctx context.Context, sb connector.Sandbox, p profileState, softwareAllowed bool) error {
	reading, err := c.boundKey(ctx, sb, c.profile, p)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
