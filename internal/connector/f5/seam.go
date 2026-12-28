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

// What code that is attached to this connector may ask of one BIG-IP. Nothing
// here decides anything about a key in hardware: Deploy, Rollback and the
// appliance key of this package keep their rule, and code that binds through
// BindSlot states its own.

// Host is the management host and port of the unit.
func (c *Connector) Host() string { return c.host }

// Profile is the Client SSL profile that the destination names.
func (c *Connector) Profile() string { return c.profile }

// ObjectBase is the name that the crypto objects of a delivery start with.
func (c *Connector) ObjectBase() string { return c.name }

const maxAnswer = 1 << 20

// Call makes one signed-in iControl REST request and returns its status and
// answer. A payload is sent as JSON.
func (c *Connector) Call(ctx context.Context, sb connector.Sandbox, method, path string, payload any) (int, []byte, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return 0, nil, fmt.Errorf("f5: encode request: %w", err)
		}
		defer secret.Wipe(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.basicAuth())
	resp, err := sb.Request(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxAnswer)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

// Slot is the certificate slot of the profile that a change would replace.
type Slot struct {
	// Name is empty for a profile that has no slot yet.
	Name  string
	Cert  string
	Key   string
	Chain string
	// Others names the keys of the slots that stay as they are.
	Others []string
}

// ReadSlot reads the selected slot of the destination's profile.
func (c *Connector) ReadSlot(ctx context.Context, sb connector.Sandbox) (Slot, error) {
	p, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return Slot{}, err
	}
	var out Slot
	for i, b := range p.Chains {
		n := b.normalized()
		if i != p.index {
			out.Others = append(out.Others, n.Key)
			continue
		}
		out.Name, out.Cert, out.Key, out.Chain = b.Name, n.Cert, n.Key, n.Chain
	}
	return out, nil
}

// InstallCertificates installs a certificate, and its issuers when it has any,
// under base, and returns the object names.
func (c *Connector) InstallCertificates(ctx context.Context, sb connector.Sandbox, base string, certPEM []byte) (certName, chainName string, err error) {
	certName = base + ".crt"
	leaf, issuers := connector.SplitChain(certPEM)
	if issuers != nil {
		chainName = base + chainSuffix
	}
	var uploaded []string
	defer func() { err = errors.Join(err, c.removeUploads(ctx, sb, uploaded)) }()
	for _, file := range []struct {
		name string
		data []byte
	}{{certName, leaf}, {chainName, issuers}} {
		if file.name == "" {
			continue
		}
		uploaded = append(uploaded, file.name)
		if err := c.upload(ctx, sb, file.name, file.data); err != nil {
			return "", "", fmt.Errorf("f5: upload %q: %w", file.name, err)
		}
		if err := c.install(ctx, sb, "cert", file.name); err != nil {
			return "", "", fmt.Errorf("f5: install %q: %w", file.name, err)
		}
	}
	return certName, chainName, nil
}

// ReadCSR returns the text of the CSR object name.
func (c *Connector) ReadCSR(ctx context.Context, sb connector.Sandbox, name string) ([]byte, error) {
	return c.downloadCSR(ctx, sb, name)
}

// BindSlot points the destination's slot at the objects, checks the result and
// saves as the destination says. check is asked directly before the change,
// with the slot as it is then, and stops it with an error.
func (c *Connector) BindSlot(ctx context.Context, sb connector.Sandbox, slot, certName, keyName, chainName string,
	check func(current Slot) error) error {
	if check == nil {
		return errors.New("f5: a change of a slot needs a check of the key it replaces")
	}
	return c.bindChecked(ctx, sb, nil, func(p profileState) error {
		var current Slot
		if p.index >= 0 {
			b := p.Chains[p.index].normalized()
			current = Slot{Name: p.Chains[p.index].Name, Cert: b.Cert, Key: b.Key, Chain: b.Chain}
		}
		return check(current)
	}, slot, certName, keyName, chainName)
}

// SubjectAltName renders names in tmsh's subject-alternative-name form.
func SubjectAltName(req connector.ApplianceKeyRequest) string { return f5SubjectAltName(req) }

// Save saves the running configuration where the destination asks for it.
func (c *Connector) Save(ctx context.Context, sb connector.Sandbox) error {
	return c.saveConfiguration(ctx, sb)
}
