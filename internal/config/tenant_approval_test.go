// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestTenantApprovalSettingsAreCheckedTogether(t *testing.T) {
	mentions := func(errs []error, want string) bool {
		for _, err := range errs {
			if strings.Contains(err.Error(), want) {
				return true
			}
		}
		return false
	}
	c := &Config{}
	c.Signer.TenantApproversDir = "/etc/trstctl/tenant-approvers"
	if errs := validateSignerConfig(c); !mentions(errs, "signer.tenant_approval_command is required") {
		t.Fatalf("pinned approvers with no way to reach them were accepted: %v", errs)
	}
	c.Signer.TenantApprovalCommand = "ask-tenant"
	if errs := validateSignerConfig(c); !mentions(errs, "signer.tenant_approval_command must be an absolute path") {
		t.Fatalf("a relative command was accepted: %v", errs)
	}
	c.Signer.TenantApprovalCommand = "/usr/local/bin/ask-tenant"
	if errs := validateSignerConfig(c); mentions(errs, "tenant_appro") {
		t.Fatalf("a complete setting was refused: %v", errs)
	}
	c.Signer.Mode = SignerExternal
	if errs := validateSignerConfig(c); !mentions(errs, "applies to the child signer") {
		t.Fatalf("a child-signer directory was accepted for an external signer: %v", errs)
	}
	c.Signer.TenantApproversDir = ""
	if errs := validateSignerConfig(c); mentions(errs, "tenant_appro") {
		t.Fatalf("an external signer with its own approver directory was refused: %v", errs)
	}
}
