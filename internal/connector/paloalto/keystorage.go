// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"fmt"
	"net/url"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// A certificate object whose key is in an HSM carries private-key-on-hsm yes,
// an element that Palo Alto's own SDK names
// (https://github.com/PaloAltoNetworks/pango/blob/98917c80781c0a64e4edc05fcb76b7ea7b6c9958/device/certificate/entry.go).
// An object without it has its key on the firewall.

// ReadKeyStorage reads the mark of the certificate object that a delivery
// would replace: the one the SSL/TLS service profile names, or without a
// profile the object named after the target. It changes nothing.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(c.host)}
	name := certName(target)
	reading.Binding = connector.PlainKeyName("the certificate object " + name)
	if c.sslTLSProfile != "" {
		if err := c.bindingConfigured(); err != nil {
			return reading, err
		}
		reading.Binding = connector.PlainKeyName("the SSL/TLS service profile " + c.sslTLSProfile)
		bound, err := c.profileCertificate(ctx, sb)
		if err != nil {
			return reading, err
		}
		if name = bound; name == "" {
			return reading, nil
		}
	}
	return c.objectStorage(ctx, sb, reading, name)
}

// objectStorage reads the mark of one certificate object.
func (c *Connector) objectStorage(ctx context.Context, sb connector.Sandbox, reading connector.KeyReading, name string) (connector.KeyReading, error) {
	present, err := c.certificateEntryExists(ctx, sb, name)
	if err != nil {
		return reading, fmt.Errorf("paloalto: read where the key of %q is held: %w", name, err)
	}
	if !present {
		// Without a profile the delivery creates the object. A profile that names
		// one which the list does not show has a key somewhere.
		if c.sslTLSProfile != "" {
			reading.Storage, reading.Why, reading.Object = connector.KeyUnknown, connector.KeyReadNotFound, connector.PlainKeyName(name)
		}
		return reading, nil
	}
	reading.Object = connector.PlainKeyName(name)
	mark, err := c.configEntry(ctx, sb, "get", "/config/shared/certificate/entry[@name='"+name+"']/private-key-on-hsm")
	if err != nil {
		return reading, fmt.Errorf("paloalto: read where the key of %q is held: %w", name, err)
	}
	if mark.value() == "yes" {
		reading.Storage, reading.Said = connector.KeyHardware, connector.KeyInHardwareHSM
		return reading, nil
	}
	reading.Storage = connector.KeySoftware
	return reading, nil
}

// profileCertificate is the certificate object that the active SSL/TLS service
// profile names, or nothing.
func (c *Connector) profileCertificate(ctx context.Context, sb connector.Sandbox) (string, error) {
	q := url.Values{}
	q.Set("type", "config")
	q.Set("action", "show")
	q.Set("xpath", "/config/shared/ssl-tls-service-profile/entry[@name='"+c.sslTLSProfile+"']")
	body, err := c.api(ctx, sb, q)
	if err != nil {
		return "", fmt.Errorf("paloalto: read back SSL/TLS service profile %q: %w", c.sslTLSProfile, err)
	}
	defer secret.Wipe(body)
	return activeProfileCertificate(body, c.sslTLSProfile)
}

func (c *Connector) refuseKeyChange(ctx context.Context, sb connector.Sandbox, target string, softwareAllowed bool) error {
	reading, err := c.ReadKeyStorage(ctx, sb, target)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
