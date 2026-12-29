// SPDX-License-Identifier: BUSL-1.1

package f5

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// WithCertKeyChainName selects an existing Client SSL slot by its stable name.
// An omitted selector is safe only for profiles with at most one entry.
func WithCertKeyChainName(name string) Option { return func(c *Connector) { c.slot = name } }

var errProfileMissing = errors.New("f5: Client SSL profile not found")

var slotName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)

// ValidateCertKeyChainName checks the optional target field before credential use.
func ValidateCertKeyChainName(name string) error {
	if name != "" && !slotName.MatchString(name) {
		return errors.New("f5: invalid cert_key_chain_name, use the exact unqualified name of a Client SSL slot")
	}
	return nil
}

type binding struct {
	Name  string `json:"name"`
	Cert  string `json:"cert"`
	Key   string `json:"key"`
	Chain string `json:"chain,omitempty"`
	Usage string `json:"usage,omitempty"`
	OCSP  string `json:"ocspStaplingParams,omitempty"`
}

// PATCH replaces the entire list. Never silently drop an unfamiliar setting
// or copy a device passphrase into a write. References are generated links.
func (b *binding) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			secret.Wipe(raw)
		}
	}()
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for k, v := range fields {
		var dest *string
		switch k {
		case "name":
			dest = &b.Name
		case "cert":
			dest = &b.Cert
		case "key":
			dest = &b.Key
		case "chain":
			dest = &b.Chain
		case "usage":
			dest = &b.Usage
		case "ocspStaplingParams":
			dest = &b.OCSP
		case "certReference", "keyReference", "chainReference", "ocspStaplingParamsReference":
			continue
		case "passphrase":
			if bytes.Equal(v, []byte(`"none"`)) || bytes.Equal(v, []byte(`""`)) {
				continue
			}
			return errors.New("protected binding")
		default:
			return errors.New("unsupported binding option")
		}
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, dest) != nil {
			return errors.New("invalid binding option")
		}
	}
	if strings.TrimSpace(b.Cert) == "" || strings.TrimSpace(b.Key) == "" {
		return errors.New("incomplete binding")
	}
	return nil
}

type profileState struct {
	Chains []binding `json:"certKeyChain"`
	index  int
	etag   string
}

func (p *profileState) selectSlot(name string) error {
	if name == "" && len(p.Chains) > 1 {
		return errors.New("f5: multiple certificate bindings, configure cert_key_chain_name to select one")
	}
	seen := make(map[string]bool, len(p.Chains))
	p.index = -1
	for i, b := range p.Chains {
		if seen[b.Name] || (len(p.Chains) > 1 && strings.TrimSpace(b.Name) == "") {
			return errors.New("f5: ambiguous certificate slot names")
		}
		seen[b.Name] = true
		if name == "" || b.Name == name {
			if b.Usage != "" && !strings.EqualFold(b.Usage, "server") {
				return errors.New("f5: select a server certificate slot")
			}
			p.index = i
		}
	}
	if name != "" && p.index < 0 {
		return errors.New("f5: configured cert_key_chain_name was not found on this profile")
	}
	return nil
}

func (c *Connector) readProfile(ctx context.Context, sb connector.Sandbox, profile string) (profileState, error) {
	var p profileState
	if err := ValidateCertKeyChainName(c.slot); err != nil {
		return p, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/mgmt/tm/ltm/profile/client-ssl/"+url.PathEscape(profile), nil)
	if err != nil {
		return p, err
	}
	req.Header.Set("Accept", "application/json")
	if c.user != "" || len(c.pass) > 0 {
		req.Header.Set("Authorization", c.basicAuth())
	}
	resp, err := sb.Request(req)
	if err != nil {
		return p, fmt.Errorf("f5: inspect Client SSL profile: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return p, errProfileMissing
	}
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return p, fmt.Errorf("f5: inspect Client SSL profile: status %d (response body redacted)", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := secret.ReadBounded(resp.Body, limit+1)
	if err != nil {
		return p, err
	}
	defer secret.Wipe(data)
	if len(data) > limit || json.Unmarshal(data, &p) != nil || p.Chains == nil {
		return profileState{}, errors.New("f5: incomplete or unsupported Client SSL bindings, check the profile and protected key settings")
	}
	p.etag = resp.Header.Get("ETag")
	if err := p.selectSlot(c.slot); err != nil {
		return profileState{}, err
	}
	return p, nil
}

// BIG-IP can qualify a reference to a default-partition object on read.
func unqualified(name string) string { return strings.TrimPrefix(name, "/Common/") }

func (b binding) normalized() binding {
	b.Cert = unqualified(b.Cert)
	b.Key = unqualified(b.Key)
	b.Chain = unqualified(b.Chain)
	if b.Chain == "none" {
		b.Chain = ""
	}
	b.OCSP = unqualified(b.OCSP)
	if b.Usage == "" || strings.EqualFold(b.Usage, "server") {
		b.Usage = "SERVER"
	}
	return b
}

// A device may reorder entries. Check the full set by name, including the
// unselected entries. A 2xx alone cannot establish that the change stuck.
func (p profileState) matches(got profileState) bool {
	if len(p.Chains) != len(got.Chains) {
		return false
	}
	want := make(map[string]binding, len(p.Chains))
	for _, b := range p.Chains {
		want[b.Name] = b.normalized()
	}
	for _, b := range got.Chains {
		if want[b.Name] != b.normalized() {
			return false
		}
	}
	return true
}

func (p profileState) checkSiblingObjects(cert, key string) error {
	for i, b := range p.Chains {
		isIssuer := cert != "" && unqualified(b.Chain) == cert
		isSibling := i != p.index && (unqualified(b.Cert) == cert || unqualified(b.Key) == key)
		if isIssuer || isSibling {
			return errors.New("f5: another binding uses the destination object, configure a distinct object_name")
		}
	}
	return nil
}

// ownChain reports whether a chain setting names an object a deploy made.
func (c *Connector) ownChain(value string) bool {
	rest, ok := strings.CutPrefix(unqualified(value), c.name+"-")
	return ok && ownChainName.MatchString(rest)
}

var ownChainName = regexp.MustCompile(`^[0-9a-f]{12}\.chain\.crt$`)

// bindProfile points one certificate slot at the objects. chainFile is the
// object with the certificate's issuers; empty leaves an operator's chain
// setting as it is and takes a deploy's own away.
func (c *Connector) bindProfile(ctx context.Context, sb connector.Sandbox, before *profileState, softwareAllowed bool, slot, certName, keyName, chainFile string) error {
	return c.bindChecked(ctx, sb, before, func(p profileState) error {
		return c.refuseKeyChange(ctx, sb, p, softwareAllowed)
	}, slot, certName, keyName, chainFile)
}

// bindChecked is bindProfile with the rule about the key that may be replaced
// left to the caller, who is asked directly before the change.
func (c *Connector) bindChecked(ctx context.Context, sb connector.Sandbox, before *profileState, check func(profileState) error,
	slot, certName, keyName, chainFile string) error {
	p, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return err
	}
	if before != nil && (before.etag != p.etag || !slices.Equal(before.Chains, p.Chains)) {
		return errors.New("f5: profile changed during upload, inspect it before retrying")
	}
	if err := p.checkSiblingObjects(certName, keyName); err != nil {
		return err
	}
	// Asked again here, directly before the change: the key of the slot may
	// have moved into hardware since the delivery began.
	if err := check(p); err != nil {
		return err
	}
	if p.index < 0 {
		p.index = 0
		p.Chains = []binding{{Name: slot}}
	}
	b := &p.Chains[p.index]
	if b.Name == "" {
		b.Name = slot
	}
	b.Cert, b.Key = certName, keyName
	switch {
	case chainFile != "":
		b.Chain = chainFile
	case c.ownChain(b.Chain):
		b.Chain = "none"
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	defer secret.Wipe(body)
	if err := c.callConditional(ctx, sb, http.MethodPatch, "/mgmt/tm/ltm/profile/client-ssl/"+url.PathEscape(c.profile), "application/json", body, p.etag); err != nil {
		return err
	}
	live, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return fmt.Errorf("f5: verify profile after binding: %w", err)
	}
	if !p.matches(live) {
		return errors.New("f5: profile readback differs from the requested bindings, inspect every certificate slot")
	}
	if !c.saveDevice {
		return nil
	}
	if err := c.saveConfiguration(ctx, sb); err != nil {
		return err
	}
	after, err := c.readProfile(ctx, sb, c.profile)
	if err != nil {
		return fmt.Errorf("%w: f5: read back profile after save: %w", connector.ErrSaveUnconfirmed, err)
	}
	if !p.matches(after) {
		return fmt.Errorf("%w: f5: profile changed during save, inspect the running and startup configurations", connector.ErrSaveUnconfirmed)
	}
	return nil
}
