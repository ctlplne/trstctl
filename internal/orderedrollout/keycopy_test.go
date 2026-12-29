// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import "testing"

// A permission to copy a key names one device, read from the settings that the
// receiving agent works with.
func TestCopyDeviceNamesWhereTheSettingsPutTheKey(t *testing.T) {
	for _, c := range []struct{ connector, config, listener, want string }{
		{"paloalto", `{"endpoint":"https://Firewall.example.com"}`, "", "firewall.example.com:443"},
		{"paloalto", `{"endpoint":"https://b.example:8443","peer_endpoint":"https://a.example"}`, "", "a.example:443+b.example:8443"},
		{"paloalto", `{"endpoint":"https://panorama.example/api","manager":"panorama"}`, "", "panorama.example:443"},
		{"f5", `{"endpoint":"https://[2001:db8::1]"}`, "", "[2001:db8::1]:443"},
		{"kemp", `{"endpoint":"lb.example:444"}`, "", "lb.example:444"},
		{"aws-acm", `{"endpoint":"https://acm.eu-west-1.amazonaws.com","region":"eu-west-1","access_key_id":"AKIAEXAMPLE"}`, "",
			"acm.eu-west-1.amazonaws.com:443/eu-west-1/AKIAEXAMPLE"},
		{"nginx", `{"endpoint":"https://firewall.example.com"}`, "Web2.example.com:443", "local/web2.example.com:443"},
		{"envoy", `{"endpoint":"http://127.0.0.1:9901"}`, "web2.example.com:443", "local/web2.example.com:443/envoy/9901"},
		{"envoy", `{"endpoint":"http://localhost:9901/"}`, "web2.example.com:443", "local/web2.example.com:443/envoy/localhost:9901"},
		{"envoy", `{"endpoint":"https://[::1]"}`, "web2.example.com:443", "local/web2.example.com:443/envoy/[::1]:443"},
		{"kemp", `{"endpoint":"http://127.0.0.1:8080"}`, "", "127.0.0.1:8080"},
	} {
		got, err := CopyDevice(c.connector, []byte(c.config), c.listener)
		if err != nil || got != c.want {
			t.Errorf("%s %s %s = %q, %v; want %q", c.connector, c.config, c.listener, got, err, c.want)
		}
	}
	// Settings that could be read as two addresses, or name none, get no permission.
	for _, config := range []string{`{}`, `{"endpoint":"https://a.example@evil.example"}`, `{"endpoint":"https://a.example#x"}`,
		`{"endpoint":"https://a.example?x=1"}`, `{"endpoint":"ftp://a.example"}`, `{"endpoint":"https://a.example","peer_endpoint":"https://u@b.example"}`} {
		if got, err := CopyDevice("f5", []byte(config), "a.example:443"); err == nil {
			t.Errorf("%s = %q", config, got)
		}
	}
	for _, config := range []string{`{}`, `{"endpoint":"http://collector.example:9901"}`, `{"endpoint":"http://127.0.0.1:9901/acme/x"}`,
		`{"endpoint":"http://127.0.0.1:9901?"}`, `{"endpoint":"127.0.0.1:9901"}`} {
		if got, err := CopyDevice("envoy", []byte(config), "web2.example.com:443"); err == nil {
			t.Errorf("envoy %s = %q", config, got)
		}
	}
	for _, family := range []string{"f5", "aws-acm"} {
		if got, err := CopyDevice(family, []byte(`{"endpoint":"http://device.example.com:443","region":"r","access_key_id":"k"}`), ""); err == nil {
			t.Errorf("%s without TLS = %q", family, got)
		}
	}
	if got, err := CopyDevice("nginx", nil, ""); err == nil {
		t.Errorf("a server without a listener = %q", got)
	}
}
