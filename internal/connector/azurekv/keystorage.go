// SPDX-License-Identifier: BUSL-1.1

package azurekv

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// Key Vault says where a key is in its type: RSA-HSM and EC-HSM keys are held
// in the vault's HSM, RSA and EC keys are software keys
// (https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key).
// The certificate names the key of its current version (kid), and its policy
// names the type of the next one (key_props.kty), which covers every version.
// An import brings a key from outside the vault, so it is refused over either.
func inHSM(kty string) bool { return strings.HasSuffix(strings.ToUpper(kty), "-HSM") }

// ReadKeyStorage reads the type of the key behind the certificate's current
// version, and of its policy. It changes nothing.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return connector.KeyReading{}, fmt.Errorf("azurekv: acquire token: %w", err)
	}
	defer secret.Wipe(token)
	return c.keyStorage(ctx, sb, token, target)
}

func (c *Connector) keyStorage(ctx context.Context, sb connector.Sandbox, token []byte, target string) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(c.host),
		Binding: connector.PlainKeyName("the certificate " + target)}
	var bundle struct {
		Kid    string `json:"kid"`
		Policy struct {
			KeyProps struct {
				Kty string `json:"kty"`
			} `json:"key_props"`
			Issuer struct {
				Name string `json:"name"`
			} `json:"issuer"`
		} `json:"policy"`
	}
	endpoint := c.vaultURL + "/certificates/" + url.PathEscape(target) + "?api-version=" + url.QueryEscape(c.apiVersion)
	status, err := c.getKeyFacts(ctx, sb, token, endpoint, &bundle)
	if err != nil {
		return reading, fmt.Errorf("azurekv: read certificate %q: %w", target, err)
	}
	switch status {
	case http.StatusUnauthorized:
		return reading, fmt.Errorf("azurekv: read certificate %q: status 401 (response body redacted)", target)
	case http.StatusNotFound:
		return reading, nil
	case http.StatusOK:
	default:
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadForbidden
		return reading, nil
	}
	held := func() connector.KeyReading {
		reading.Storage, reading.Said, reading.Why = connector.KeyHardware, connector.KeyInHardwareHSM, ""
		return reading
	}
	unknown := func(why string) connector.KeyReading {
		kty := bundle.Policy.KeyProps.Kty
		if inHSM(kty) {
			return held()
		}
		// An identity that may not read keys sees the policy alone. After an import,
		// which leaves the issuer "Unknown", it names the type of the imported key.
		if why == connector.KeyReadForbidden && bundle.Policy.Issuer.Name == "Unknown" && (kty == "RSA" || kty == "EC") {
			reading.Storage = connector.KeySoftware
			return reading
		}
		reading.Storage, reading.Why = connector.KeyUnknown, why
		return reading
	}
	if bundle.Kid == "" {
		return unknown(connector.KeyReadNoField), nil
	}
	// The key is read at this vault only, whatever address the answer names.
	at := strings.Index(bundle.Kid, "/keys/")
	if at < 0 {
		return unknown(connector.KeyReadUnknownWord), nil
	}
	path := bundle.Kid[at:]
	reading.Object = connector.PlainKeyName(strings.TrimPrefix(path, "/keys/"))
	var key struct {
		Key struct {
			Kty string `json:"kty"`
		} `json:"key"`
	}
	status, err = c.getKeyFacts(ctx, sb, token, c.vaultURL+path+"?api-version="+url.QueryEscape(c.apiVersion), &key)
	if err != nil {
		return reading, fmt.Errorf("azurekv: read the key of certificate %q: %w", target, err)
	}
	switch {
	case status == http.StatusForbidden:
		return unknown(connector.KeyReadForbidden), nil
	case status == http.StatusNotFound:
		return unknown(connector.KeyReadNotFound), nil
	case status != http.StatusOK:
		return unknown(connector.KeyReadFailed), nil
	case inHSM(key.Key.Kty) || inHSM(bundle.Policy.KeyProps.Kty):
		return held(), nil
	case key.Key.Kty == "RSA" || key.Key.Kty == "EC":
		reading.Storage = connector.KeySoftware
		return reading, nil
	case key.Key.Kty == "":
		return unknown(connector.KeyReadNoField), nil
	}
	return unknown(connector.KeyReadUnknownWord), nil
}

// getKeyFacts reads a JSON document and reports the status of a refusal. A
// server error is an error, so that the delivery is tried again.
func (c *Connector) getKeyFacts(ctx context.Context, sb connector.Sandbox, token []byte, endpoint string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token))
	resp, err := sb.Request(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return resp.StatusCode, fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
		}
		return resp.StatusCode, nil
	}
	return resp.StatusCode, decodeVault(resp.Body, out)
}

func (c *Connector) refuseKeyChange(ctx context.Context, sb connector.Sandbox, token []byte, target string, softwareAllowed bool) error {
	reading, err := c.keyStorage(ctx, sb, token, target)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
