// SPDX-License-Identifier: BUSL-1.1

package f5_test

import (
	"bytes"
	"context"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/crypto/certtest"
)

// Each deploy installs its issuers as an object of its own and points the
// profile's chain at it, a rollback brings the predecessor's chain back, a
// takedown removes it, and no uploaded file stays in the download folder.
func TestDeployInstallsTheChainAndLeavesNoUpload(t *testing.T) {
	for _, denied := range []bool{false, true} {
		issuer, err := certtest.NewIssuer()
		if err != nil {
			t.Fatal(err)
		}
		srv := f5test.New("admin", "secret", "shop")
		defer srv.Close()
		if denied {
			srv.DenyRemove()
		}
		c := f5.New(srv.URL(), "shop", f5.WithBasicAuthBytes("admin", []byte("secret")))
		ops := connector.NewHTTPOps(srv.Client())
		ctx := context.Background()
		var deployed []connector.Deployment
		for range 2 {
			chain, key, err := issuer.Server("shop.test")
			if err != nil {
				t.Fatal(err)
			}
			dep := connector.NewDeployment("shop", chain, key)
			deployed = append(deployed, dep)
			if _, err := connector.Run(ctx, c, ops, dep); err != nil {
				t.Fatalf("deploy (rm denied: %v): %v", denied, err)
			}
			base := connector.DeployedObjectName("shop", dep.Fingerprint)
			bound, _ := srv.Profile("shop")
			if bound.Chain != base+".chain.crt" {
				t.Fatalf("chain = %q, want the object of this deploy", bound.Chain)
			}
			sent, _ := srv.Uploaded(base + ".chain.crt")
			leaf, _ := srv.Uploaded(base + ".crt")
			if !bytes.Equal(bytes.TrimSpace(sent), bytes.TrimSpace(issuer.IntermediatePEM)) || bytes.Count(leaf, []byte("BEGIN CERTIFICATE")) != 1 {
				t.Fatalf("leaf and issuers were not sent apart: %q / %q", leaf, sent)
			}
			for name, data := range srv.Left() {
				if !denied || len(data) > 1 {
					t.Fatalf("%s stays in the download folder with %d bytes (rm denied: %v)", name, len(data), denied)
				}
			}
		}
		if _, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "shop", PredecessorFingerprint: deployed[0].Fingerprint}); err != nil {
			t.Fatal(err)
		}
		first := connector.DeployedObjectName("shop", deployed[0].Fingerprint)
		if bound, _ := srv.Profile("shop"); bound.Chain != first+".chain.crt" || bound.Cert != first+".crt" {
			t.Fatalf("after rollback: %+v", bound)
		}
		second := connector.DeployedObjectName("shop", deployed[1].Fingerprint)
		if _, err := connector.RunTakedown(ctx, c, ops, connector.Takedown{Target: "shop", Fingerprint: deployed[1].Fingerprint}); err != nil {
			t.Fatal(err)
		}
		if srv.InstalledCert(second+".chain.crt") || !srv.InstalledCert(first+".chain.crt") {
			t.Fatal("takedown did not remove exactly its own chain object")
		}
	}
}
