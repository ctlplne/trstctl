// SPDX-License-Identifier: BUSL-1.1

package smallstep

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ ca.Checker = (*backend)(nil)

type provisioner struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Key  struct {
		Kid string `json:"kid"`
	} `json:"key"`
	Claims *struct {
		Min string `json:"minTLSCertDuration"`
		Max string `json:"maxTLSCertDuration"`
	} `json:"claims"`
}

// provisioners reads step-ca's public list, all pages of it.
func (b *backend) provisioners(ctx context.Context) ([]provisioner, error) {
	var out []provisioner
	cursor := ""
	for range 20 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.endpoint("/provisioners")+"?limit=100&cursor="+url.QueryEscape(cursor), nil)
		if err != nil {
			return nil, err
		}
		resp, err := b.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("smallstep: request failed: %w", err)
		}
		data, err := secret.ReadBounded(resp.Body, maxBody)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("smallstep: the provisioner list answered HTTP %d", resp.StatusCode)
		}
		var page struct {
			Provisioners []provisioner `json:"provisioners"`
			NextCursor   string        `json:"nextCursor"`
		}
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, fmt.Errorf("smallstep: decode the provisioner list: %w", err)
		}
		out = append(out, page.Provisioners...)
		if cursor = page.NextCursor; cursor == "" {
			return out, nil
		}
	}
	return out, nil
}

// named returns the JWK provisioner that the settings and the key name.
func (b *backend) named(all []provisioner, kid string) (provisioner, bool) {
	for _, p := range all {
		if p.Type == "JWK" && p.Name == b.cfg.ProvisionerName && (kid == "" || p.Key.Kid == kid) {
			return p, true
		}
	}
	return provisioner{}, false
}

// Check opens the provisioner key and finds its provisioner in step-ca's list.
func (b *backend) Check(ctx context.Context) []ca.CheckStep {
	key, err := jose.LoadTokenKey(b.cfg.ProvisionerKey, b.cfg.ProvisionerPassword)
	if err != nil {
		return []ca.CheckStep{{Name: "provisioner key", Detail: "The key could not be used: " +
			strings.TrimPrefix(err.Error(), "jose: ") + ". Check provisioner_key_ref and provisioner_password_ref."}}
	}
	kid, algorithm := key.KeyID(), key.Algorithm()
	key.Destroy()
	steps := []ca.CheckStep{{Name: "provisioner key", OK: true, Detail: "The key opens and signs with " + algorithm + "."}}
	all, err := b.provisioners(ctx)
	if err != nil {
		return append(steps, ca.CheckStep{Name: "provisioner", Detail: "step-ca did not list its provisioners. Check that the endpoint is step-ca."})
	}
	found, ok := b.named(all, kid)
	if !ok {
		return append(steps, ca.CheckStep{Name: "provisioner", Detail: fmt.Sprintf(
			"step-ca has no JWK provisioner named %q with this key. Run step ca provisioner list, then set provisioner_name and the key of one provisioner.",
			b.cfg.ProvisionerName)})
	}
	detail := "step-ca has the provisioner and it has this key."
	if found.Claims != nil && found.Claims.Max != "" {
		detail += " Longest certificate: " + found.Claims.Max + "."
	} else {
		detail += " It sets no limit of its own, so step-ca's default of 24 hours applies."
	}
	return append(steps, ca.CheckStep{Name: "provisioner", OK: true, Detail: detail})
}

// checkLifetime refuses, before the order, a lifetime outside the limits that
// the provisioner publishes. Where it publishes none, or cannot be read, step-ca
// decides and its answer is passed on.
func (b *backend) checkLifetime(ctx context.Context, ttl time.Duration) error {
	all, err := b.provisioners(ctx)
	if err != nil {
		return nil
	}
	found, ok := b.named(all, "")
	if !ok || found.Claims == nil {
		return nil
	}
	refuse := func(limit, value string) error {
		return ca.Answered(fmt.Errorf("%w: smallstep: lifetime outside the provisioner's limits", ca.ErrIssuanceNotSubmitted),
			fmt.Sprintf("The certificate rule asks for %s, and the step-ca provisioner %q has a %s of %s. Change the rule or the provisioner.",
				ttl, b.cfg.ProvisionerName, limit, value))
	}
	if max, err := time.ParseDuration(found.Claims.Max); err == nil && ttl > max {
		return refuse("maximum", found.Claims.Max)
	}
	if min, err := time.ParseDuration(found.Claims.Min); err == nil && ttl < min {
		return refuse("minimum", found.Claims.Min)
	}
	return nil
}
