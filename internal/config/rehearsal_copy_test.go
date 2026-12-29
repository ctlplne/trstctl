// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestRehearsalCopyReachesNobody(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_REHEARSAL_COPY": "true", "TRSTCTL_SERVER_ADDR": ":8443",
		"TRSTCTL_AGENT_CHANNEL_ENABLED": "true", "TRSTCTL_CA_PUBLICATION_HTTP_ADDR": ":8081",
		"TRSTCTL_PROTOCOLS_PROFILE": "eval", "TRSTCTL_PROTOCOLS_EVAL_TENANT_ID": "11111111-1111-4111-8111-111111111111",
		"TRSTCTL_PROTOCOLS_ACME_ENABLED": "true",
		"TRSTCTL_SERVER_PUBLIC_ORIGIN":   "https://pki.example.com",
	}
	c, err := Load(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyRehearsalCopy(); err != nil {
		t.Fatal(err)
	}
	if c.Server.Addr != "127.0.0.1:0" || c.Server.PublicOrigin != "" || c.AgentChannel.Enabled ||
		c.CA.PublicationHTTPAddr != "" || c.Protocols.Profile != "" || c.Protocols.ACME.Enabled || c.Protocols.KMIP.Enabled {
		t.Fatalf("a rehearsal copy can still be reached: %+v %+v", c.Server, c.Protocols)
	}
	if c.Postgres.Mode == PostgresBundled && (c.Postgres.Port == 0 || c.Postgres.Port == 5432) {
		t.Fatalf("the bundled database keeps port %d", c.Postgres.Port)
	}

	env["TRSTCTL_REHEARSAL_COPY_ADDR"] = "0.0.0.0:8443"
	if c, err = Load(func(name string) string { return env[name] }); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyRehearsalCopy(); err != nil || c.Server.Addr != "0.0.0.0:8443" {
		t.Fatalf("addr %q %v", c.Server.Addr, err)
	}

	plain, err := Load(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	before := plain.Server.Addr
	if err := plain.ApplyRehearsalCopy(); err != nil || plain.Server.Addr != before || strings.HasSuffix(before, ":0") {
		t.Fatalf("an ordinary start changed: %q %v", plain.Server.Addr, err)
	}
}
