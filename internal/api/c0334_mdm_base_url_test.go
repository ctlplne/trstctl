// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0334MDMBaseURLMustBeHTTPS proves a poll schedule cannot send the MDM
// token over cleartext or to a URL that carries credentials.
func TestC0334MDMBaseURLMustBeHTTPS(t *testing.T) {
	for _, bad := range []string{"http://mdm.example.test", "ftp://mdm.example.test", "https://user:pw@mdm.example.test",
		"https://mdm.example.test/?token=x", "https://mdm.example.test/#frag", "https:///path", "mdm.example.test"} {
		if err := requireMDMBaseURL(bad); err == nil {
			t.Errorf("base_url %q accepted", bad)
		}
	}
	for _, good := range []string{"https://mdm.example.test", "https://mdm.example.test:8443/api", "http://127.0.0.1:9999", "http://localhost:8080", "http://[::1]:8080"} {
		if err := requireMDMBaseURL(good); err != nil {
			t.Errorf("base_url %q refused: %v", good, err)
		}
	}
}
