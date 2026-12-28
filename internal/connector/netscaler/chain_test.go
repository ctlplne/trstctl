// SPDX-License-Identifier: BUSL-1.1

package netscaler_test

import (
	"context"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/netscaler"
	"trstctl.com/trstctl/internal/connector/netscaler/netscalertest"
	"trstctl.com/trstctl/internal/crypto/certtest"
)

// A change of the issuing CA moves the certkey's link to the new issuer, a
// rollback moves it back, and an issuer an administrator installed is linked
// as it is.
func TestDeployLinksTheIssuerAndFollowsAChangeOfCA(t *testing.T) {
	first, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	second, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	srv := netscalertest.New("admin", "secret", "shop")
	defer srv.Close()
	srv.AddIssuer("admins-ca", second.IntermediatePEM)
	c := netscaler.New(srv.URL(), "admin", []byte("secret"))
	ops := connector.NewHTTPOps(srv.Client())
	ctx := context.Background()
	deploy := func(issuer *certtest.Issuer) connector.Deployment {
		chain, key, err := issuer.Server("shop.test")
		if err != nil {
			t.Fatal(err)
		}
		dep := connector.NewDeployment("shop", chain, key)
		if _, err := connector.Run(ctx, c, ops, dep); err != nil {
			t.Fatal(err)
		}
		return dep
	}
	ownIssuer := connector.DeployedObjectName("trstctl-ic", connector.CertificateFingerprint(first.IntermediatePEM))

	old := deploy(first)
	if got := srv.Chain("shop"); !slices.Equal(got, []string{ownIssuer}) {
		t.Fatalf("chain = %v, want %s", got, ownIssuer)
	}
	deploy(second)
	if got := srv.Chain("shop"); !slices.Equal(got, []string{"admins-ca"}) {
		t.Fatalf("chain after the change of CA = %v", got)
	}
	if _, held := srv.Binding(ownIssuer); held {
		t.Fatal("the issuer certkey nothing links any more was kept")
	}
	if _, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "shop", PredecessorFingerprint: old.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if got := srv.Chain("shop"); !slices.Equal(got, []string{ownIssuer}) {
		t.Fatalf("chain after rollback = %v", got)
	}
	if _, held := srv.Binding("admins-ca"); !held {
		t.Fatal("the administrator's certkey was removed")
	}
}
