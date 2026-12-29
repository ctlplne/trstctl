// SPDX-License-Identifier: BUSL-1.1

package netscaler_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/netscaler"
	"trstctl.com/trstctl/internal/connector/netscaler/netscalertest"
)

// A certkey whose key is in the FIPS card (fipskey) or an external HSM (hsmkey)
// is never given a software key, on no path, also where it serves SNI.
func TestNetScalerNeverReplacesAKeyInHardware(t *testing.T) {
	for name, held := range map[string][3]string{
		"FIPS card":    {"fips-key-1", "", connector.KeyInFIPSCard},
		"external HSM": {"", "luna-key-1", connector.KeyInNetworkHSM},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			srv := netscalertest.New("nsroot", "secret", "web-vip")
			t.Cleanup(srv.Close)
			c := netscaler.New(srv.URL(), "nsroot", []byte("secret"),
				netscaler.WithRequestSubject(netscaler.Subject{Country: "US", State: "Ohio", Organization: "Example"}))
			ops := connector.NewHTTPOps(srv.Client())
			dep := connector.NewDeployment("web-vip", sampleCert, sampleKey)
			if _, err := connector.Run(ctx, c, ops, dep); err != nil {
				t.Fatalf("a software key: %v", err)
			}
			srv.SeedCertkey("web-vip", "hsm.crt", "hsm.key", held[0], held[1])
			srv.BindVServer("web-vip", "vs-sni-shop")
			before := len(srv.Changes())
			got, err := connector.RunReadback(ctx, c, ops, "web-vip")
			if err != nil || got.Key == nil || got.Key.Storage != connector.KeyHardware || got.Key.Said != held[2] {
				t.Errorf("readback = %+v %+v (%v)", got, got.Key, err)
			}
			paths := map[string]func() error{
				"delivery": func() error {
					dep.SoftwareKeyAllowed = true // no permission counts for hardware
					_, err := connector.Run(ctx, c, ops, dep)
					return err
				},
				"restore": func() error {
					_, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "web-vip", PredecessorFingerprint: dep.Fingerprint})
					return err
				},
				"older name": func() error {
					_, _, err := connector.RunRollbackWithResult(ctx, c, ops, connector.Rollback{Target: "web-vip", PredecessorFingerprint: strings.Repeat("ab", 32), AllowLegacyObject: true})
					return err
				},
				"key made on the appliance": func() error {
					_, _, err := connector.RunApplianceKey(ctx, c, ops, connector.ApplianceKeyRequest{ObjectName: "trstctl-0f3c9a71-j7", CommonName: "web.example.test", Target: "web-vip"})
					return err
				},
			}
			for path, run := range paths {
				if err := run(); !errors.Is(err, connector.ErrKeyStorageRefused) || !strings.Contains(err.Error(), "Nothing was changed") {
					t.Errorf("%s = %v, want a refusal", path, err)
				}
			}
			if made := srv.Changes()[before:]; len(made) != 0 {
				t.Errorf("a refused change wrote to the appliance: %v", made)
			}
		})
	}
}

// A delivery only changes a certkey that is there. One that is named and not
// shown says nothing about its key.
func TestNetScalerKeyOfACertkeyThatIsNotShownIsUnknown(t *testing.T) {
	srv := netscalertest.New("nsroot", "secret", "web-vip")
	t.Cleanup(srv.Close)
	c := netscaler.New(srv.URL(), "nsroot", []byte("secret"))
	_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(srv.Client()), connector.NewDeployment("not-shown", sampleCert, sampleKey))
	var refused *connector.KeyStorageError
	if !errors.As(err, &refused) || refused.Reading.Storage != connector.KeyUnknown || refused.Reading.Why != connector.KeyReadNotFound {
		t.Fatalf("delivery = %v, want unknown because the certkey is not shown", err)
	}
	if got := len(srv.Changes()); got != 0 {
		t.Errorf("a refused delivery made %d changes", got)
	}
}
