// SPDX-License-Identifier: BUSL-1.1

package profile_test

import (
	"testing"

	"trstctl.com/trstctl/internal/profile"
)

func TestManagedCARequiresExplicitPrivateEnrollment(t *testing.T) {
	valid := profile.CertificateProfile{
		ManagedCAID:      "c3823193-7433-44c2-827f-0723a428cdfe",
		AllowedProtocols: []string{"acme", "scep", "cmp", "est"},
	}
	if err := valid.ValidateDefinition(); err != nil {
		t.Fatalf("managed enrollment rule: %v", err)
	}
	for name, edit := range map[string]func(*profile.CertificateProfile){
		"registry name":     func(p *profile.CertificateProfile) { p.ManagedCAID = "adcs-1" },
		"zero UUID":         func(p *profile.CertificateProfile) { p.ManagedCAID = "00000000-0000-0000-0000-000000000000" },
		"noncanonical UUID": func(p *profile.CertificateProfile) { p.ManagedCAID = "{" + p.ManagedCAID + "}" },
		"no protocol":       func(p *profile.CertificateProfile) { p.AllowedProtocols = nil },
		"mixed channels":    func(p *profile.CertificateProfile) { p.AllowedProtocols = []string{"est", "api"} },
		"SSH":               func(p *profile.CertificateProfile) { p.AllowedProtocols = []string{"ssh"} },
		"another authority": func(p *profile.CertificateProfile) { p.UpstreamExternalCA = "adcs-1" },
		"public trust":      func(p *profile.CertificateProfile) { p.PublicTLS = true },
	} {
		t.Run(name, func(t *testing.T) {
			spec := valid
			edit(&spec)
			if err := spec.ValidateDefinition(); err == nil {
				t.Fatal("invalid managed enrollment rule accepted")
			}
		})
	}
}
