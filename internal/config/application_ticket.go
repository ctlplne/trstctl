// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/netsec"
)

// A dedicated operator approval for the application ticket protocol. It
// confers no authority to use a CMDB export or issuance intake binding.
type ApplicationTicketBinding struct {
	TenantID             string   `json:"tenant_id"`
	System               string   `json:"system"`
	ApplicationID        string   `json:"application_id"`
	Enabled              bool     `json:"enabled"`
	Endpoint             string   `json:"endpoint"`
	TokenRef             string   `json:"token_ref"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
}

func ValidateApplicationTickets(rows []ApplicationTicketBinding) []error {
	seen := map[[3]string]bool{}
	var errs []error
	for i, b := range rows {
		key := [3]string{b.TenantID, b.System, b.ApplicationID}
		id, err := uuid.Parse(b.TenantID)
		prefix := fmt.Sprintf("itsm.application_tickets[%d]", i)
		if err != nil || id == uuid.Nil || id.String() != b.TenantID || !cmdbExportBindingID.MatchString(b.System) || b.ApplicationID == "" || strings.TrimSpace(b.ApplicationID) != b.ApplicationID || len(b.ApplicationID) > 512 || strings.ContainsAny(b.ApplicationID, "\r\n\x00") || seen[key] {
			errs = append(errs, fmt.Errorf("%s needs a unique tenant UUID, system name and application", prefix))
		}
		seen[key] = true
		u, err := url.Parse(b.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(b.Endpoint, "#") {
			errs = append(errs, fmt.Errorf("%s needs an absolute HTTPS endpoint without credentials, query or fragment", prefix))
		}
		if !strings.HasPrefix(b.TokenRef, "file:") || strings.TrimSpace(strings.TrimPrefix(b.TokenRef, "file:")) == "" {
			if _, err := credref.Parse(b.TokenRef); err != nil {
				errs = append(errs, fmt.Errorf("%s needs a file: or secret:// credential reference", prefix))
			}
		}
		if b.AllowPrivateEndpoint != (len(b.PrivateEgressCIDRs) > 0) {
			errs = append(errs, fmt.Errorf("%s private access requires explicit private ranges", prefix))
		}
		for _, cidr := range b.PrivateEgressCIDRs {
			if _, err := netsec.ParseEgressAllowPrefix(cidr); err != nil {
				errs = append(errs, fmt.Errorf("%s private range: %w", prefix, err))
			}
		}
	}
	return errs
}
