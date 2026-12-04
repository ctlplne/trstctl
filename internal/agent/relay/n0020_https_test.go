// SPDX-License-Identifier: BUSL-1.1

package relay

import "testing"

// N0020: the relay refuses a cleartext appliance endpoint before any connector is built.
func TestN0020RelayRefusesCleartextApplianceEndpoint(t *testing.T) {
	for _, tc := range []struct {
		endpoint, peer string
		ok             bool
	}{
		{"http://appliance.example.test", "", false},
		{"https://appliance.example.test", "http://standby.example.test", false},
		{"https://appliance.example.test", "https://standby.example.test", true},
		{"http://127.0.0.1:8443", "", true},
		{"appliance.example.test:443", "", true},
	} {
		err := requireApplianceHTTPS(TargetConfig{Endpoint: tc.endpoint, PeerEndpoint: tc.peer})
		if (err == nil) != tc.ok {
			t.Errorf("%q %q: err=%v want ok=%v", tc.endpoint, tc.peer, err, tc.ok)
		}
	}
	if _, err := buildRelayConnector("cisco", TargetConfig{Endpoint: "http://ise.example.test"}, nil); err == nil {
		t.Fatal("cisco built against http endpoint")
	}
}
