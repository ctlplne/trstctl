// SPDX-License-Identifier: BUSL-1.1

package netscaler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// A certkey says where its key is in two properties of its own beside the file
// name in key: fipskey names a key of the FIPS card and hsmkey a key in an
// external HSM
// (https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/sslcertkey.html).
// A certkey with a key file and neither of the two has a software key.

// ReadKeyStorage reads where the key of the certkey named target lives. Every
// virtual server that uses the certkey, also for SNI, serves that key.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	token, err := c.login(ctx, sb)
	if err != nil {
		return connector.KeyReading{}, fmt.Errorf("netscaler: %w", err)
	}
	defer secret.Wipe(token)
	defer func() { _ = c.logout(ctx, sb, token) }()
	return c.certkeyStorage(ctx, sb, token, target)
}

func (c *Connector) certkeyStorage(ctx context.Context, sb connector.Sandbox, token []byte, certkey string) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(c.host),
		Binding: connector.PlainKeyName("the SSL certkey " + certkey)}
	data, err := c.call(ctx, sb, http.MethodGet, "/nitro/v1/config/sslcertkey/"+url.PathEscape(certkey), token, nil)
	defer secret.Wipe(data)
	var status *statusError
	switch {
	case errors.As(err, &status) && status.code == http.StatusNotFound:
		// A delivery only changes a certkey that is there, so one that is named
		// and not shown may be one the account cannot see.
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadNotFound
		return reading, nil
	case errors.As(err, &status) && status.code == http.StatusForbidden:
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadForbidden
		return reading, nil
	case err != nil:
		return reading, fmt.Errorf("netscaler: read where the key of certkey %q is held: %w", certkey, err)
	}
	var answer struct {
		Sslcertkey []struct {
			Certkey string `json:"certkey"`
			Cert    string `json:"cert"`
			Key     string `json:"key"`
			Fipskey string `json:"fipskey"`
			Hsmkey  string `json:"hsmkey"`
		} `json:"sslcertkey"`
	}
	if json.Unmarshal(data, &answer) != nil || len(answer.Sslcertkey) > 1 {
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadFailed
		return reading, nil
	}
	if len(answer.Sslcertkey) == 0 {
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadNotFound
		return reading, nil
	}
	held := answer.Sslcertkey[0]
	switch {
	case held.Fipskey != "":
		reading.Storage, reading.Said, reading.Object = connector.KeyHardware, connector.KeyInFIPSCard, connector.PlainKeyName(held.Fipskey)
	case held.Hsmkey != "":
		reading.Storage, reading.Said, reading.Object = connector.KeyHardware, connector.KeyInNetworkHSM, connector.PlainKeyName(held.Hsmkey)
	case held.Key != "":
		reading.Storage, reading.Object = connector.KeySoftware, connector.PlainKeyName(held.Key)
	case held.Cert != "":
		reading.Storage, reading.Why, reading.Object = connector.KeyUnknown, connector.KeyReadNoField, connector.PlainKeyName(held.Cert)
	}
	return reading, nil
}

func (c *Connector) refuseKeyChange(ctx context.Context, sb connector.Sandbox, token []byte, certkey string, softwareAllowed bool) error {
	reading, err := c.certkeyStorage(ctx, sb, token, certkey)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
