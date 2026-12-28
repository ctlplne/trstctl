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
	if got, err := CopyDevice("nginx", nil, ""); err == nil {
		t.Errorf("a server without a listener = %q", got)
	}
}
