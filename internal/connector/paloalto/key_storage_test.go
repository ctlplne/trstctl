// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
)

// private-key-on-hsm marks a certificate object whose key is in an HSM. No
// delivery, restore or appliance key outside the ordered rollout replaces it.
func TestPANOSNeverReplacesAnHSMKeyOutsideARollout(t *testing.T) {
	ctx := context.Background()
	onHSM := func(t *testing.T, srv *paloaltotest.Server, name string) {
		t.Helper()
		if err := srv.Change("operator", "set", "/config/shared/certificate/entry[@name='"+name+"']", "<private-key-on-hsm>yes</private-key-on-hsm>"); err != nil {
			t.Fatal(err)
		}
		if err := srv.Commit("operator"); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := serverCertificate("web.example.test")

	t.Run("imported over in place", func(t *testing.T) {
		srv := paloaltotest.New(testAPIKey)
		defer srv.Close()
		onHSM(t, srv, "web")
		c := paloalto.New(srv.URL(), testAPIKey)
		t.Cleanup(c.Close)
		dep := connector.NewDeployment("web", cert, key)
		dep.SoftwareKeyAllowed = true
		_, err := connector.Run(ctx, c, connector.NewHTTPOps(srv.Client()), dep)
		if !errors.Is(err, connector.ErrKeyStorageRefused) || len(srv.Imports()) != 0 {
			t.Fatalf("delivery = %v with %d imports", err, len(srv.Imports()))
		}
	})

	t.Run("profile bound to an HSM key", func(t *testing.T) {
		srv := paloaltotest.New(testAPIKey)
		defer srv.Close()
		c := paloalto.New(srv.URL(), testAPIKey, paloalto.WithSSLTLSProfile("web-profile", "trstctl"))
		t.Cleanup(c.Close)
		ops := connector.NewHTTPOps(srv.Client())
		first := connector.NewDeployment("web", cert, key)
		if _, err := connector.Run(ctx, c, ops, first); err != nil {
			t.Fatal(err)
		}
		nextCert, nextKey := serverCertificate("web.example.test")
		second := connector.NewDeployment("web", nextCert, nextKey)
		if _, err := connector.Run(ctx, c, ops, second); err != nil {
			t.Fatal(err)
		}
		bound := connector.DeployedObjectName("web", second.Fingerprint)
		onHSM(t, srv, bound)
		got, err := connector.RunReadback(ctx, c, ops, "web")
		if err != nil || got.Key == nil || got.Key.Storage != connector.KeyHardware {
			t.Errorf("readback = %+v %+v (%v)", got, got.Key, err)
		}
		imports, commits := len(srv.Imports()), srv.Commits()
		thirdCert, thirdKey := serverCertificate("web.example.test")
		paths := map[string]func() error{
			"delivery": func() error {
				_, err := connector.Run(ctx, c, ops, connector.NewDeployment("web", thirdCert, thirdKey))
				return err
			},
			"restore": func() error {
				_, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "web", PredecessorFingerprint: first.Fingerprint})
				return err
			},
			"key made on the firewall": func() error {
				_, _, err := connector.RunApplianceKey(ctx, c, ops, connector.ApplianceKeyRequest{ObjectName: "trstctl-0f3c9a71-j7", CommonName: "web.example.test"})
				return err
			},
		}
		for path, run := range paths {
			if err := run(); !errors.Is(err, connector.ErrKeyStorageRefused) {
				t.Errorf("%s = %v, want a refusal", path, err)
			}
		}
		if len(srv.Imports()) != imports || srv.Commits() != commits || srv.ProfileCertificate("web-profile") != bound {
			t.Errorf("a refused change wrote to the firewall")
		}
	})
}

// A profile that names a certificate which the list of objects does not show
// may well have its key in the HSM: that is not "nothing is bound".
func TestPANOSKeyOfACertificateThatIsNotShownIsUnknown(t *testing.T) {
	ctx := context.Background()
	srv := paloaltotest.New(testAPIKey)
	defer srv.Close()
	c := paloalto.New(srv.URL(), testAPIKey, paloalto.WithSSLTLSProfile("web-profile", "trstctl"))
	t.Cleanup(c.Close)
	ops := connector.NewHTTPOps(srv.Client())
	cert, key := serverCertificate("web.example.test")
	// The first delivery: the profile has no certificate yet.
	first := connector.NewDeployment("web", cert, key)
	if _, err := connector.Run(ctx, c, ops, first); err != nil {
		t.Fatal(err)
	}
	bound := connector.DeployedObjectName("web", first.Fingerprint)
	srv.Answer(func(q url.Values) bool {
		return q.Get("action") == "get" && strings.HasSuffix(q.Get("xpath"), "/certificate/entry/@name")
	}, []byte(`<response status="success"><result/></response>`))
	nextCert, nextKey := serverCertificate("web.example.test")
	next := connector.NewDeployment("web", nextCert, nextKey)
	_, err := connector.Run(ctx, c, ops, next)
	var refused *connector.KeyStorageError
	if !errors.As(err, &refused) || refused.Reading.Storage != connector.KeyUnknown || refused.Reading.Why != connector.KeyReadNotFound {
		t.Fatalf("delivery = %v, want unknown because the certificate is not shown", err)
	}
	if srv.ProfileCertificate("web-profile") != bound {
		t.Errorf("a refused delivery changed the profile")
	}
	next.SoftwareKeyAllowed = true
	if _, err := connector.Run(ctx, c, ops, next); err != nil {
		t.Errorf("with a permission: %v", err)
	}
}
