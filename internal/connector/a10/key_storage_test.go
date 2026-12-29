// SPDX-License-Identifier: BUSL-1.1

package a10_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/a10"
	"trstctl.com/trstctl/internal/connector/a10/a10test"
)

// A client-SSL template that names an HSM type or an HSM template says its key
// is in an HSM. It is not given a software key.
func TestA10NeverReplacesAKeyOfAnHSMTemplate(t *testing.T) {
	for name, held := range map[string][2]string{"hsm-type": {"thales-hwcrhk", ""}, "template-hsm": {"", "hsm-1"}} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			srv := a10test.New("admin", "secret", "web-ssl")
			t.Cleanup(srv.Close)
			c := a10.New(srv.URL(), "admin", []byte("secret"))
			ops := connector.NewHTTPOps(srv.Client())
			first := connector.NewDeployment("web-ssl", a10Cert, a10Key)
			if _, err := connector.Run(ctx, c, ops, first); err != nil {
				t.Fatalf("no HSM named: %v", err)
			}
			srv.SetHSM("web-ssl", held[0], held[1])
			before := srv.Certificates("web-ssl")
			second := connector.NewDeployment("web-ssl", append([]byte("x"), a10Cert...), a10Key)
			second.SoftwareKeyAllowed = true
			if _, err := connector.Run(ctx, c, ops, second); !errors.Is(err, connector.ErrKeyStorageRefused) {
				t.Errorf("delivery = %v, want a refusal", err)
			}
			if srv.HasFile("ssl-key", connector.DeployedObjectName("web-ssl", second.Fingerprint)+".key") {
				t.Error("a refused delivery uploaded a key")
			}
			_, err := connector.RunRollback(ctx, c, ops, connector.Rollback{Target: "web-ssl", PredecessorFingerprint: first.Fingerprint})
			if !errors.Is(err, connector.ErrKeyStorageRefused) {
				t.Errorf("restore = %v, want a refusal", err)
			}
			_, _, err = connector.RunRollbackWithResult(ctx, c, ops, connector.Rollback{Target: "web-ssl", PredecessorFingerprint: second.Fingerprint, AllowLegacyObject: true})
			if !errors.Is(err, connector.ErrKeyStorageRefused) {
				t.Errorf("restore under the older name = %v, want a refusal", err)
			}
			if got := srv.Certificates("web-ssl"); len(got) != 1 || got[0] != before[0] {
				t.Errorf("the template changed from %v to %v", before, got)
			}
		})
	}
}

// A template that the device does not show says nothing about its key.
func TestA10KeyOfATemplateThatIsNotShownIsUnknown(t *testing.T) {
	srv := a10test.New("admin", "secret", "web-ssl")
	t.Cleanup(srv.Close)
	c := a10.New(srv.URL(), "admin", []byte("secret"))
	_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(srv.Client()), connector.NewDeployment("no-such-template", a10Cert, a10Key))
	var refused *connector.KeyStorageError
	if !errors.As(err, &refused) || refused.Reading.Storage != connector.KeyUnknown || refused.Reading.Why != connector.KeyReadNotFound {
		t.Fatalf("delivery = %v, want unknown because the template is not shown", err)
	}
}
