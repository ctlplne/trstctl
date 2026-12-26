// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/netsec"
)

// ACMEValidation tunes where the built-in ACME server may connect to check a
// challenge. Both settings are off by default: validation then connects only
// to public addresses and asks the system resolver.
type ACMEValidation struct {
	// PrivateCIDRs are the private or loopback networks that http-01 and
	// tls-alpn-01 validation may connect to. Every other private, loopback,
	// link-local, metadata or shared address stays refused, also on a redirect.
	PrivateCIDRs []string `json:"private_cidrs,omitempty"`
	// Resolver is a DNS server (host:port) that answers the name lookups of
	// validation (http-01, TXT, the CNAME of a delegation and CAA), for a
	// network whose names the system resolver does not know. CAA is read up to
	// the top of each name, and a lookup that fails refuses the order, so it
	// must answer for the parent zones too.
	Resolver string `json:"resolver,omitempty"`
}

// PrivatePrefixes parses PrivateCIDRs.
func (v ACMEValidation) PrivatePrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(v.PrivateCIDRs))
	for _, raw := range v.PrivateCIDRs {
		prefix, err := netsec.ParsePrivateEgressPrefix(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, prefix)
	}
	return out, nil
}

func validateACMEValidation(v ACMEValidation) []error {
	var errs []error
	if _, err := v.PrivatePrefixes(); err != nil {
		errs = append(errs, fmt.Errorf("protocols.acme_validation.private_cidrs: %w", err))
	}
	if resolver := strings.TrimSpace(v.Resolver); resolver != "" {
		host, port, err := net.SplitHostPort(resolver)
		number, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || number < 1 || number > 65535 {
			errs = append(errs, fmt.Errorf("protocols.acme_validation.resolver %q must be host:port, for example 10.0.0.53:53", v.Resolver))
		}
	}
	return errs
}
