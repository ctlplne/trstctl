// SPDX-License-Identifier: BUSL-1.1

package f5_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
)

// Removing an installed certificate deletes its key object, and deleting a key
// object in the FIPS card deletes the key in the card. So a takedown reads the
// object first and removes nothing when the key is in hardware or the device
// does not tell.
func TestF5TakedownDoesNotDeleteAKeyInHardware(t *testing.T) {
	ctx := context.Background()
	srv := f5test.New(user, pass, profile)
	t.Cleanup(srv.Close)
	c := f5.New(srv.URL(), profile, f5.WithBasicAuthBytes(user, []byte(pass)))
	ops := connector.NewHTTPOps(srv.Client())
	old := connector.NewDeployment("app", sampleCert, sampleKey)
	if _, err := connector.Run(ctx, c, ops, old); err != nil {
		t.Fatal(err)
	}
	object := connector.DeployedObjectName(profile, old.Fingerprint)
	srv.SeedSlot("clientssl_other", "default", "other.crt", "other.key", "normal", "")
	srv.BindProfile(profile, "other.crt")
	takedown := connector.Takedown{Target: "app", Fingerprint: old.Fingerprint}
	for name, held := range map[string]func(){
		"FIPS card":    func() { srv.SetKeyStorage(object+".key", "fips", "") },
		"network HSM":  func() { srv.SetKeyStorage(object+".key", "nethsm", "p1") },
		"no field":     func() { srv.SetKeyStorage(object+".key", "", "") },
		"may not read": func() { srv.SetKeyStorage(object+".key", "normal", ""); srv.RefuseKeyReads(http.StatusForbidden) },
	} {
		held()
		changes := len(srv.Changes())
		if _, err := connector.RunTakedown(ctx, c, ops, takedown); !errors.Is(err, connector.ErrKeyStorageRefused) {
			t.Fatalf("%s: takedown = %v, want a refusal", name, err)
		}
		if made := srv.Changes()[changes:]; len(made) != 0 || !srv.InstalledKey(object+".key") || !srv.InstalledCert(object+".crt") {
			t.Fatalf("%s: a refused takedown removed something: %v", name, made)
		}
		srv.RefuseKeyReads(0)
	}
	srv.SetKeyStorage(object+".key", "normal", "")
	if _, err := connector.RunTakedown(ctx, c, ops, takedown); err != nil || srv.InstalledKey(object+".key") {
		t.Fatalf("a software key is removed as before: %v", err)
	}
	// Objects that are gone are reported as before.
	if _, err := connector.RunTakedown(ctx, c, ops, takedown); !errors.Is(err, connector.ErrTakedownNotInstalled) {
		t.Fatalf("second takedown = %v", err)
	}
}
