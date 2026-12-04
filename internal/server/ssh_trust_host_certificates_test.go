// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
)

// TestC0510MalformedHostCertificatesAreRefusedAtIngress: an agent's malformed
// host_certificates can never reach the fleet view's strict decoder.
func TestC0510MalformedHostCertificatesAreRefusedAtIngress(t *testing.T) {
	for name, raw := range map[string]string{
		"a string":         `x`,
		"an object":        `{}`,
		"a wrong field":    `[{"serial":"a"}]`,
		"too many entries": "[" + strings.Repeat(`{"path":"/etc/ssh/h"},`, maxSSHTrustHostCertificates) + `{"path":"/etc/ssh/h"}]`,
	} {
		if err := validateSSHTrustHostCertificates(map[string]string{"host_certificates": raw}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, md := range map[string]map[string]string{
		"absent":   {"config_state": "read"},
		"a list":   {"host_certificates": `[{"path":"/etc/ssh/ssh_host_ed25519_key-cert.pub","state":"valid","serial":7}]`},
		"an empty": {"host_certificates": `[]`},
	} {
		if err := validateSSHTrustHostCertificates(md); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
