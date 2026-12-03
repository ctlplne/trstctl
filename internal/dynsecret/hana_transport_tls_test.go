// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto/dbdsn"
)

// N0179: a HANA DSN with no TLS hint reaches a non-loopback host over verified TLS, not
// a plaintext session; only a loopback lab server may still be reached without it.
func TestHANAProfileUsesVerifiedTLSOffLoopback(t *testing.T) {
	target := func(host string, options map[string]string) dbdsn.Target {
		return dbdsn.Target{Hosts: []string{host}, User: "SYSTEM", Password: []byte("not-a-real-password"), Options: options}
	}
	remote, err := hanaProfileConfig(target("hana.internal.example:39017", map[string]string{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if remote.TLSConfig == nil || remote.TLSConfig.InsecureSkipVerify || remote.TLSConfig.ServerName != "hana.internal.example" {
		t.Fatalf("a remote HANA host with no hint got TLS %+v; want verified TLS for the DSN host", remote.TLSConfig)
	}
	ip, err := hanaProfileConfig(target("10.1.2.3:39017", map[string]string{}), nil)
	if err != nil || ip.TLSConfig == nil {
		t.Fatalf("a remote HANA address with no hint got TLS %v (%v)", ip.TLSConfig, err)
	}
	local, err := hanaProfileConfig(target("127.0.0.1:39017", map[string]string{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if local.TLSConfig != nil {
		t.Fatal("a loopback lab HANA server was forced onto TLS")
	}
}
