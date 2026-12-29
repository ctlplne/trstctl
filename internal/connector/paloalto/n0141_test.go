// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
)

func TestN0141ProfileAndAdminAreHeldToTheObjectNameAlphabet(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	ops := connector.NewHTTPOps(srv.Client())
	for _, tc := range []struct{ profile, admin string }{
		{"web'] | /config/devices/entry[@name='x", "trstctl"},
		{"web-profile", "trstctl</member></admin></partial></commit><commit><force>"},
		{"web-profile", "a<b"},
	} {
		c := paloalto.New(srv.URL(), testAPIKey, paloalto.WithSSLTLSProfile(tc.profile, tc.admin))
		t.Cleanup(c.Close)
		if _, err := connector.RunReadback(context.Background(), c, ops, "web"); err == nil {
			t.Errorf("readback accepted profile %q admin %q", tc.profile, tc.admin)
		}
		dep := connector.NewDeployment("web", []byte("-----BEGIN CERTIFICATE-----\nn0141\n-----END CERTIFICATE-----\n"), sampleKey)
		if _, err := connector.Run(context.Background(), c, ops, dep); err == nil {
			t.Errorf("deploy accepted profile %q admin %q", tc.profile, tc.admin)
		}
	}
	if srv.Commits() != 0 {
		t.Fatalf("a commit reached the firewall: %d", srv.Commits())
	}
}
