// SPDX-License-Identifier: BUSL-1.1

package mdm

import "testing"

// C0334: the endpoints that carry the MDM bearer refuse cleartext http off loopback.
func TestC0334EndpointsRefuseCleartextBaseURL(t *testing.T) {
	if _, err := IntuneDevicesEndpoint("http://graph.example.test", ""); err == nil {
		t.Fatal("http base URL accepted for Intune devices")
	}
	if _, err := JamfDevicesEndpoint("http://jamf.example.test", ""); err == nil {
		t.Fatal("http base URL accepted for Jamf devices")
	}
	if _, err := IntuneDevicesEndpoint("https://graph.example.test", ""); err != nil {
		t.Fatalf("https refused: %v", err)
	}
	if _, err := IntuneDevicesEndpoint("http://127.0.0.1:8080", ""); err != nil {
		t.Fatalf("loopback stand-in refused: %v", err)
	}
}
