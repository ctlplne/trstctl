// SPDX-License-Identifier: BUSL-1.1

package azurekv_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
)

// An import makes a new version with a key from outside the vault, so it never
// goes over a certificate whose key, or whose policy, is in the vault's HSM.
func TestKeyVaultNeverImportsOverAnHSMKey(t *testing.T) {
	for _, sample := range []struct {
		name, kty, policy string
		issuer            string
		refuseRead        int
		storage           connector.KeyStorage
	}{
		{name: "RSA in the HSM", kty: "RSA-HSM", policy: "RSA-HSM", storage: connector.KeyHardware},
		{name: "EC in the HSM", kty: "EC-HSM", policy: "EC-HSM", storage: connector.KeyHardware},
		{name: "policy asks for the HSM next", kty: "RSA", policy: "RSA-HSM", storage: connector.KeyHardware},
		{name: "HSM key under a software policy", kty: "RSA-HSM", policy: "RSA", storage: connector.KeyHardware},
		{name: "HSM policy, key may not be read", kty: "RSA", policy: "EC-HSM", refuseRead: http.StatusForbidden, storage: connector.KeyHardware},
		{name: "key may not be read, made by the vault", kty: "RSA", policy: "RSA", issuer: "Self", refuseRead: http.StatusForbidden, storage: connector.KeyUnknown},
		{name: "key may not be read, imported", kty: "RSA", policy: "RSA", refuseRead: http.StatusForbidden, storage: connector.KeySoftware},
		{name: "unknown type", kty: "oct-next", policy: "RSA", storage: connector.KeyUnknown},
		{name: "software", kty: "RSA", policy: "RSA", storage: connector.KeySoftware},
	} {
		t.Run(sample.name, func(t *testing.T) {
			ctx := context.Background()
			srv := azurekvtest.New(token)
			t.Cleanup(srv.Close)
			srv.SeedKey(certName, sample.kty, sample.policy)
			srv.RefuseKeyReads(sample.refuseRead)
			if sample.issuer != "" {
				srv.SetIssuer(certName, sample.issuer)
			}
			c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte(token)))
			ops := connector.NewHTTPOps(srv.Client())
			got, err := connector.RunReadback(ctx, c, ops, certName)
			if err != nil || got.Key == nil || got.Key.Storage != sample.storage {
				t.Errorf("readback = %+v %+v (%v)", got, got.Key, err)
			}
			dep := connector.NewDeployment(certName, sampleCert, sampleKey)
			_, err = connector.Run(ctx, c, ops, dep)
			if sample.storage == connector.KeySoftware {
				if err != nil {
					t.Fatalf("over a software key: %v", err)
				}
				return
			}
			if !errors.Is(err, connector.ErrKeyStorageRefused) || srv.Calls() != 0 {
				t.Fatalf("import = %v with %d imports", err, srv.Calls())
			}
			_, err = connector.RunRollback(ctx, c, ops, connector.Rollback{Target: certName, PredecessorFingerprint: dep.Fingerprint})
			if !errors.Is(err, connector.ErrKeyStorageRefused) || srv.Calls() != 0 {
				t.Fatalf("restore = %v with %d imports", err, srv.Calls())
			}
			dep.SoftwareKeyAllowed = true
			_, err = connector.Run(ctx, c, ops, dep)
			if (sample.storage == connector.KeyUnknown) != (err == nil) {
				t.Fatalf("with a software key allowed = %v", err)
			}
		})
	}
}
