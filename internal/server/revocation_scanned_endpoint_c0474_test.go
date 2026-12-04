// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

func TestC0474ScannedEndpointAllowed(t *testing.T) {
	for endpoint, want := range map[string]bool{
		"http://crl.example.com/ca.crl":      true,
		"https://ocsp.example.com:443/":      true,
		"http://crl.example.com:80/x":        true,
		"http://127.0.0.1/ca.crl":            false,
		"http://[::1]/ca.crl":                false,
		"http://localhost/ca.crl":            false,
		"http://localhost./ca.crl":           false,
		"http://0.0.0.0/":                    false,
		"http://crl.example.com:8080/ca.crl": false,
		"https://10.0.0.5:6379/":             false,
		"ldap:///CN=x,DC=example,DC=com":     true,
		"http://%zz":                         false,
	} {
		if got := scannedEndpointAllowed(endpoint); got != want {
			t.Errorf("scannedEndpointAllowed(%q) = %v, want %v", endpoint, got, want)
		}
	}
}
