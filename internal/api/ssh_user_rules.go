// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	appconfig "trstctl.com/trstctl/internal/config"
)

type sshUserRule = appconfig.SSHUserCertificateRule

// WithSSHUserCertificateRules holds the direct SSH user certificate route to the
// deployment's rules of who may ask for which login names and for how long.
func WithSSHUserCertificateRules(rules []appconfig.SSHUserCertificateRule) Option {
	return func(c *config) { c.sshUserRules = slices.Clone(rules) }
}

// CheckSSHUserRules refuses a direct user certificate that no rule gives the
// authenticated caller. With no rule configured the route's permission alone
// decides. Every direct route calls it before it issues.
func CheckSSHUserRules(ctx context.Context, rules []appconfig.SSHUserCertificateRule, req SSHCertificateRequest) error {
	if len(rules) == 0 || !strings.EqualFold(strings.TrimSpace(req.CertificateType), "user") {
		return nil
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	ttl := time.Duration(min(req.TTLSeconds, 25*60*60)) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	longest := time.Duration(0)
	for _, name := range req.Principals {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		allowed := time.Duration(0)
		for _, rule := range rules {
			if !sshRuleNames(rule, principal) || !slices.Contains(rule.Principals, name) {
				continue
			}
			limit := 24 * time.Hour
			if parsed, err := time.ParseDuration(rule.MaxTTL); err == nil {
				limit = parsed
			}
			allowed = max(allowed, limit)
		}
		if allowed == 0 {
			return errStatus(http.StatusForbidden, fmt.Sprintf("no SSH certificate rule lets %s ask for the login name %q; an administrator adds it to protocols.ssh_user_certificate_rules", principal.Subject, name))
		}
		if longest == 0 || allowed < longest {
			longest = allowed
		}
	}
	if longest > 0 && ttl > longest {
		return errStatus(http.StatusForbidden, fmt.Sprintf("the SSH certificate rules allow these login names for at most %s; ask for ttl_seconds of %d or less", longest, int64(longest.Seconds())))
	}
	return nil
}

func sshRuleNames(rule appconfig.SSHUserCertificateRule, principal authz.Principal) bool {
	if slices.Contains(rule.Subjects, principal.Subject) {
		return true
	}
	return slices.ContainsFunc(principalRoles(principal), func(role string) bool { return slices.Contains(rule.Roles, role) })
}
