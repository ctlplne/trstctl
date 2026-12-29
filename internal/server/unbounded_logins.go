// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"log/slog"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// warnUnboundedLogins says once, at start, which login methods admit every
// subject of their issuer, and keeps them for the system page.
func (s *Server) warnUnboundedLogins(methods []config.MachineAuthMethod) {
	for _, m := range methods {
		method := api.UnboundedLoginMethod{Method: strings.TrimSpace(m.Name), Issuer: m.Issuer, TenantID: strings.TrimSpace(m.TenantID)}
		s.unboundedLogins = append(s.unboundedLogins, method)
		s.logger.Warn("machine login method accepts every subject of its issuer; set bound_subjects or bound_claims to name your workloads",
			slog.String("method", method.Method), slog.String("issuer", method.Issuer), slog.String("tenant_id", method.TenantID))
	}
}
