// SPDX-License-Identifier: BUSL-1.1

package fortigate_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/fortigate"
	"trstctl.com/trstctl/internal/connector/fortigate/fortigatetest"
)

// A certificate in certificate hsm-local has its key on an HSM. Neither the
// object nor a setting that names it is changed to a software key.
func TestFortiGateNeverReplacesAnHSMCertificate(t *testing.T) {
	ctx := context.Background()
	for name, sample := range map[string]struct {
		options []fortigate.Option
		seed    [2]string // name in hsm-local, setting that names it
	}{
		"in place":      {nil, [2]string{"web-prod", ""}},
		"admin setting": {[]fortigate.Option{fortigate.WithBindTo(fortigate.BindAdmin)}, [2]string{"gui-on-hsm", "admin-server-cert"}},
		"SSL-VPN":       {[]fortigate.Option{fortigate.WithBindTo(fortigate.BindSSLVPN)}, [2]string{"vpn-on-hsm", "servercert"}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := fortigatetest.New(apiToken)
			t.Cleanup(srv.Close)
			srv.SeedHSM(sample.seed[0], sample.seed[1])
			c := fortigate.New(srv.URL(), apiToken, sample.options...)
			ops := connector.NewHTTPOps(srv.Client())
			certPEM, keyPEM := material(t)
			dep := connector.NewDeployment("web-prod", certPEM, keyPEM)
			dep.SoftwareKeyAllowed = true
			if _, err := connector.Run(ctx, c, ops, dep); !errors.Is(err, connector.ErrKeyStorageRefused) {
				t.Errorf("delivery = %v, want a refusal", err)
			}
			if sample.seed[1] != "" {
				_, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "web-prod", PredecessorFingerprint: dep.Fingerprint})
				if !errors.Is(err, connector.ErrKeyStorageRefused) {
					t.Errorf("restore = %v, want a refusal", err)
				}
				if srv.Bound(sample.seed[1]) != sample.seed[0] {
					t.Errorf("the setting moved to %q", srv.Bound(sample.seed[1]))
				}
			}
			if srv.Writes() != 0 {
				t.Errorf("a refused change wrote to the appliance %d times", srv.Writes())
			}
		})
	}
}

// A setting that names a certificate which neither table shows says nothing
// about where its key is.
func TestFortiGateKeyOfACertificateThatIsNotShownIsUnknown(t *testing.T) {
	ctx := context.Background()
	srv := fortigatetest.New(apiToken)
	t.Cleanup(srv.Close)
	srv.SetBound("admin-server-cert", "not-shown")
	c := fortigate.New(srv.URL(), apiToken, fortigate.WithBindTo(fortigate.BindAdmin))
	ops := connector.NewHTTPOps(srv.Client())
	certPEM, keyPEM := material(t)
	dep := connector.NewDeployment("web-prod", certPEM, keyPEM)
	_, err := connector.Run(ctx, c, ops, dep)
	var refused *connector.KeyStorageError
	if !errors.As(err, &refused) || refused.Reading.Storage != connector.KeyUnknown || refused.Reading.Why != connector.KeyReadNotFound {
		t.Fatalf("delivery = %v, want unknown because the certificate is not shown", err)
	}
	if srv.Writes() != 0 {
		t.Errorf("a refused change wrote to the appliance %d times", srv.Writes())
	}
	dep.SoftwareKeyAllowed = true
	if _, err := connector.Run(ctx, c, ops, dep); err != nil {
		t.Errorf("with a permission: %v", err)
	}
}
