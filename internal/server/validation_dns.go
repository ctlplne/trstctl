// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/protocols/acme"
)

// validationDNS is where everything that validation reads in DNS is asked: the
// challenge TXT records, the CNAME of a delegation and CAA. It is the resolver
// the operator configured for validation, or the system's when there is none.
type validationDNS struct {
	net netsec.ExactResolver
	caa acme.CAAResolver
}

func validationDNSFor(cfg config.ACMEValidation) validationDNS {
	address := strings.TrimSpace(cfg.Resolver)
	if address == "" {
		return validationDNS{caa: acme.DefaultCAAResolver()}
	}
	return validationDNS{net: netsec.ExactResolver{Resolver: acme.NewValidationResolver(address)}, caa: acme.DNSCAAResolver{Server: address}}
}
