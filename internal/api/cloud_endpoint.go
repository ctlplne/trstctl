// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/netsec"
)

// errCloudPlainHTTP names the setting that a laboratory needs.
var errCloudPlainHTTP = errors.New("a cloud endpoint must use https; plain http is allowed only to a loopback laboratory " +
	"address, with allow_private_endpoint set and the address in private_egress_cidrs")

// RefuseCloudPlainHTTP refuses a cloud endpoint that would be spoken to in the clear over a
// network.
func RefuseCloudPlainHTTP(endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Scheme != "http" || netsec.IsLoopbackHost(u.Hostname()) {
		return nil
	}
	return errCloudPlainHTTP
}

// cloudSourceKinds are the discovery sources that call a cloud account's APIs.
var cloudSourceKinds = map[string]bool{"cloud_certificate": true, "cloud_secret": true, "cloud_access_key": true, "cloud_kms_key": true}

// cloudEndpointBlockers says why a run of a cloud source would be refused before it
// connected: plain http over a network, or an address that the private-address guard
// blocks. A hostname is judged when it is resolved.
func cloudEndpointBlockers(providers []cloudSourceEndpoints) []string {
	var out []string
	for _, p := range providers {
		for _, endpoint := range []string{p.Endpoint, p.VaultURL, p.IAMEndpoint} {
			if endpoint == "" {
				continue
			}
			if err := RefuseCloudPlainHTTP(endpoint); err != nil {
				out = append(out, endpoint+": "+err.Error())
				continue
			}
			u, err := url.Parse(strings.TrimSpace(endpoint))
			if err != nil {
				continue
			}
			ip := net.ParseIP(u.Hostname())
			if strings.EqualFold(u.Hostname(), "localhost") {
				ip = net.IPv4(127, 0, 0, 1)
			}
			if ip == nil {
				continue
			}
			var allowed netsec.SafeClientOptions
			if p.AllowPrivateEndpoint {
				for _, raw := range p.PrivateEgressCIDRs {
					if prefix, err := netsec.ParsePrivateEgressPrefix(strings.TrimSpace(raw)); err == nil {
						allowed.AllowPrivateCIDRs = append(allowed.AllowPrivateCIDRs, prefix)
					}
				}
			}
			probe := url.URL{Scheme: "https", Host: u.Host}
			if err := netsec.ValidatePublicHTTPSURLWithOptions(probe.String(), allowed); err != nil {
				out = append(out, endpoint+": the private-address guard blocks this address; a private address needs "+
					"allow_private_endpoint, private_egress_cidrs and the tenant's private egress ceiling")
			}
		}
	}
	return out
}

type cloudSourceEndpoints struct {
	Endpoint             string   `json:"endpoint"`
	VaultURL             string   `json:"vault_url"`
	IAMEndpoint          string   `json:"iam_endpoint"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs"`
}
