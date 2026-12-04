// SPDX-License-Identifier: BUSL-1.1

package ticketintake

import (
	"net/url"
	"testing"
)

// C0358: the relay's endpoint builders refuse cleartext instance URLs.
func TestC0358RequireHTTPS(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://snow.example.test": true,
		"http://snow.example.test":  false,
		"http://127.0.0.1:8080":     true,
		"ftp://snow.example.test":   false,
	} {
		u, _ := url.Parse(raw)
		if err := RequireHTTPS(u); (err == nil) != ok {
			t.Errorf("%s: err=%v want ok=%v", raw, err, ok)
		}
	}
}
