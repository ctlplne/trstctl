// SPDX-License-Identifier: BUSL-1.1

package netscaler

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// A NetScaler sends the issuers a certkey is linked to: each issuer is a
// certkey of its own, and "link" joins a certificate to the one that signed it.
// The certkeys a deploy adds are named for the issuer's fingerprint, so they
// are told apart from an administrator's and shared between destinations.

const (
	chainSuffix  = ".chain"
	issuerPrefix = "trstctl-ic-"
)

type certkeyEntry struct {
	Certkey string `json:"certkey"`
	Link    string `json:"linkcertkeyname"`
	Serial  string `json:"serial"`
	Cert    string `json:"cert"`
}

func (c *Connector) certkeys(ctx context.Context, sb connector.Sandbox, token []byte, name string) ([]certkeyEntry, error) {
	resource := "/nitro/v1/config/sslcertkey"
	if name != "" {
		resource += "/" + url.PathEscape(name)
	}
	var out struct {
		Sslcertkey []certkeyEntry `json:"sslcertkey"`
	}
	if _, err := c.readConfig(ctx, sb, token, resource, &out); err != nil {
		return nil, fmt.Errorf("netscaler: read certkeys: %w", err)
	}
	return out.Sslcertkey, nil
}

func (c *Connector) linkedTo(ctx context.Context, sb connector.Sandbox, token []byte, certkey string) (string, error) {
	entries, err := c.certkeys(ctx, sb, token, certkey)
	if err != nil || len(entries) != 1 {
		return "", err
	}
	return entries[0].Link, nil
}

// linkChain makes the appliance hold each issuer and links certkey to them in
// order. A link an administrator made between their own certkeys stays. Issuer
// certkeys of an earlier chain that nothing links any more are removed.
func (c *Connector) linkChain(ctx context.Context, sb connector.Sandbox, token []byte, certkey string, issuers []byte) error {
	var names []string
	for rest := issuers; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		name, err := c.ensureIssuer(ctx, sb, token, pem.EncodeToMemory(block))
		if err != nil {
			return err
		}
		names = append(names, name)
	}
	before, err := c.linkedTo(ctx, sb, token, certkey)
	if err != nil {
		return err
	}
	from := certkey
	for _, to := range names {
		current, err := c.linkedTo(ctx, sb, token, from)
		if err != nil {
			return err
		}
		own := from == certkey || strings.HasPrefix(from, issuerPrefix)
		if current != to && (own || current == "") {
			if err := c.link(ctx, sb, token, from, current, to); err != nil {
				return err
			}
		}
		from = to
	}
	if len(names) == 0 && strings.HasPrefix(before, issuerPrefix) {
		if err := c.certkeyAction(ctx, sb, token, "unlink", map[string]string{"certkey": certkey}); err != nil {
			return err
		}
	}
	c.dropIssuers(ctx, sb, token, before, names)
	return nil
}

func (c *Connector) link(ctx context.Context, sb connector.Sandbox, token []byte, from, current, to string) error {
	if current != "" {
		if err := c.certkeyAction(ctx, sb, token, "unlink", map[string]string{"certkey": from}); err != nil {
			return err
		}
	}
	return c.certkeyAction(ctx, sb, token, "link", map[string]string{"certkey": from, "linkcertkeyname": to})
}

func (c *Connector) certkeyAction(ctx context.Context, sb connector.Sandbox, token []byte, action string, entry map[string]string) error {
	_, err := c.call(ctx, sb, http.MethodPost, "/nitro/v1/config/sslcertkey?action="+action, token, map[string]any{"sslcertkey": entry})
	if err != nil {
		return fmt.Errorf("netscaler: %s certkey %q: %w", action, entry["certkey"], err)
	}
	return nil
}

// ensureIssuer returns the certkey holding the issuer certificate, adding one
// if the appliance has none.
func (c *Connector) ensureIssuer(ctx context.Context, sb connector.Sandbox, token, certPEM []byte) (string, error) {
	name := connector.DeployedObjectName("trstctl-ic", connector.CertificateFingerprint(certPEM))
	existing, err := c.certkeys(ctx, sb, token, name)
	if err != nil || len(existing) == 1 {
		return name, err
	}
	if err := c.upload(ctx, sb, token, name+".crt", certPEM); err != nil {
		return "", fmt.Errorf("netscaler: upload issuer certificate: %w", err)
	}
	_, addErr := c.call(ctx, sb, http.MethodPost, "/nitro/v1/config/sslcertkey", token,
		map[string]any{"sslcertkey": map[string]string{"certkey": name, "cert": c.fileRef(name + ".crt")}})
	if addErr == nil {
		return name, nil
	}
	// The appliance takes a certificate once. If an administrator installed
	// this issuer already, theirs is linked.
	info, err := certinfo.Inspect(certPEM)
	if err != nil {
		return "", err
	}
	all, err := c.certkeys(ctx, sb, token, "")
	if err != nil {
		return "", err
	}
	for _, entry := range all {
		// Two authorities can use one serial number: the certificate
		// itself decides.
		if !sameSerial(entry.Serial, info.SerialNumber) {
			continue
		}
		held, found, err := c.readPublicFile(ctx, sb, token, path.Base(entry.Cert))
		if err == nil && found && connector.CertificateFingerprint(held) == connector.CertificateFingerprint(certPEM) {
			return entry.Certkey, nil
		}
	}
	return "", fmt.Errorf("netscaler: add issuer certkey %q: %w", name, addErr)
}

func sameSerial(a, b string) bool {
	normal := func(s string) string { return strings.TrimLeft(strings.ToLower(strings.ReplaceAll(s, ":", "")), "0") }
	return normal(a) != "" && normal(a) == normal(b)
}

// dropIssuers removes the issuer certkeys of the chain that was linked before
// and is not now. The appliance refuses to remove one that something still
// links, so a failure here leaves a certkey in use where it is.
func (c *Connector) dropIssuers(ctx context.Context, sb connector.Sandbox, token []byte, start string, keep []string) {
	kept := map[string]bool{}
	for _, name := range keep {
		kept[name] = true
	}
	for name, seen := start, 0; strings.HasPrefix(name, issuerPrefix) && !kept[name] && seen < 10; seen++ {
		next, err := c.linkedTo(ctx, sb, token, name)
		if err != nil {
			return
		}
		if _, err := c.call(ctx, sb, http.MethodDelete, "/nitro/v1/config/sslcertkey/"+url.PathEscape(name), token, nil); err != nil {
			return
		}
		file := "/nitro/v1/config/systemfile?args=filename:" + url.PathEscape(name+".crt") +
			",filelocation:" + url.PathEscape(c.fileLocation)
		_, _ = c.call(ctx, sb, http.MethodDelete, file, token, nil)
		name = next
	}
}

// Subject is the part of a certificate request's name that the appliance
// requires and the certificate request of a deploy does not carry.
type Subject struct {
	Country      string
	State        string
	Organization string
}

// WithRequestSubject sets the country, state and organization of the requests
// the appliance makes for keys generated on it.
func WithRequestSubject(subject Subject) Option {
	return func(c *Connector) { c.subject = subject }
}

func (s Subject) check() error {
	return ValidateRequestSubject(s.Country, s.State, s.Organization)
}

// ValidateRequestSubject checks the three fields a NetScaler certificate
// request requires.
func ValidateRequestSubject(country, state, organization string) error {
	if len(strings.TrimSpace(country)) != 2 || strings.TrimSpace(state) == "" || strings.TrimSpace(organization) == "" {
		return errors.New("netscaler: a certificate request made on the appliance needs csr_country (two letters), " +
			"csr_state and csr_organization on the destination")
	}
	return nil
}
