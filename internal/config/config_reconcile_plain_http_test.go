// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// N0132: allow_insecure_loopback lets a reconcile source speak plain http only to a
// loopback host. A plain-http address on any other host would send the Vault token or
// a cloud bearer token in cleartext, so validation refuses it with the flag set.
func TestReconcileSourcesRefusePlainHTTPToNonLoopbackHosts(t *testing.T) {
	for _, kind := range []string{ReconcileSourceKindVault, ReconcileSourceKindAWSKMS, ReconcileSourceKindGCPKMS, ReconcileSourceKindAzureKV} {
		hasAddressError := func(address string) bool {
			src := &ReconcileAuthoritySource{Kind: kind, Address: address, AllowInsecureLoopback: true}
			for _, err := range validateReconcileAuthoritySource("reconcile.source", src) {
				if strings.Contains(err.Error(), "address") && strings.Contains(err.Error(), "https") {
					return true
				}
			}
			return false
		}
		for _, host := range []string{"http://vault.example.com:8200", "http://10.0.0.5:8200", "http://203.0.113.9"} {
			if !hasAddressError(host) {
				t.Errorf("%s: plain http to %s was accepted with allow_insecure_loopback", kind, host)
			}
		}
		for _, host := range []string{"http://127.0.0.1:8200", "http://localhost:8200", "http://[::1]:8200"} {
			if hasAddressError(host) {
				t.Errorf("%s: plain http to loopback %s was refused", kind, host)
			}
		}
	}
}
