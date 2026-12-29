// SPDX-License-Identifier: BUSL-1.1

package f5_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
)

func boundTo(t *testing.T, securityType string) (*f5test.Server, *f5.Connector, connector.Ops) {
	t.Helper()
	srv := f5test.New(user, pass, profile)
	t.Cleanup(srv.Close)
	srv.SeedSlot(profile, "default", "site.crt", "site.key", securityType, "")
	return srv, f5.New(srv.URL(), profile, f5.WithBasicAuthBytes(user, []byte(pass))), connector.NewHTTPOps(srv.Client())
}

// Only a software key is replaced. A key in hardware is refused whatever was
// allowed, and one whose place cannot be read is refused unless an
// administrator allowed a software key for the destination.
func TestF5ReadsWhereTheKeyIsHeldBeforeItChangesAnything(t *testing.T) {
	for _, sample := range []struct {
		name, securityType string
		refuseRead         int
		forget             bool
		storage            connector.KeyStorage
		said, why          string
	}{
		{name: "software", securityType: "normal", storage: connector.KeySoftware},
		{name: "passphrase", securityType: "password", storage: connector.KeySoftware},
		{name: "FIPS card", securityType: "fips", storage: connector.KeyHardware, said: connector.KeyInFIPSCard},
		{name: "network HSM", securityType: "nethsm", storage: connector.KeyHardware, said: connector.KeyInNetworkHSM},
		{name: "no field", securityType: "", storage: connector.KeyUnknown, why: connector.KeyReadNoField},
		{name: "unknown word", securityType: "tpm", storage: connector.KeyUnknown, why: connector.KeyReadUnknownWord},
		{name: "account may not read, 401", securityType: "normal", refuseRead: http.StatusUnauthorized, storage: connector.KeyUnknown, why: connector.KeyReadForbidden},
		{name: "account may not read, 403", securityType: "normal", refuseRead: http.StatusForbidden, storage: connector.KeyUnknown, why: connector.KeyReadForbidden},
		{name: "key object not found", securityType: "normal", forget: true, storage: connector.KeyUnknown, why: connector.KeyReadNotFound},
	} {
		t.Run(sample.name, func(t *testing.T) {
			srv, c, ops := boundTo(t, sample.securityType)
			srv.RefuseKeyReads(sample.refuseRead)
			if sample.forget {
				srv.ForgetKey("site.key")
			}
			ctx := context.Background()
			got, err := connector.RunReadback(ctx, c, ops, profile)
			if err != nil || got.Key == nil || got.Key.Storage != sample.storage || got.Key.Said != sample.said || got.Key.Why != sample.why {
				t.Fatalf("readback = %+v %+v (%v)", got, got.Key, err)
			}
			dep := connector.NewDeployment("app", sampleCert, sampleKey)
			_, err = connector.Run(ctx, c, ops, dep)
			if sample.storage == connector.KeySoftware {
				if err != nil {
					t.Fatalf("deploy over a software key: %v", err)
				}
				return
			}
			var refusal *connector.KeyStorageError
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatalf("deploy = %v, want a refusal", err)
			}
			if made := srv.Changes(); len(made) != 0 {
				t.Fatalf("a refused delivery changed the device: %v", made)
			}
			dep.SoftwareKeyAllowed = true
			_, err = connector.Run(ctx, c, ops, dep)
			if (sample.storage == connector.KeyUnknown) != (err == nil) {
				t.Fatalf("with a software key allowed, deploy = %v", err)
			}
		})
	}
}

// A delivery that starts over a software key is asked again directly before the
// profile changes.
func TestF5AsksAgainBeforeTheProfileChanges(t *testing.T) {
	srv, c, ops := boundTo(t, "normal")
	moved := &movesKeyOnUpload{Ops: ops, requester: ops.(connector.Requester), device: srv}
	_, err := connector.Run(context.Background(), c, moved, connector.NewDeployment("app", sampleCert, sampleKey))
	if !errors.Is(err, connector.ErrKeyStorageRefused) {
		t.Fatalf("deploy = %v, want a refusal before the profile changes", err)
	}
	if chain, _ := srv.Profile(profile); chain.Key != "site.key" {
		t.Fatalf("the profile moved to %+v", chain)
	}
}

type movesKeyOnUpload struct {
	connector.Ops
	requester connector.Requester
	device    *f5test.Server
}

func (m *movesKeyOnUpload) Request(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, "/mgmt/shared/file-transfer/uploads/") {
		m.device.SetKeyStorage("site.key", "fips", "")
	}
	return m.requester.Request(req)
}

// A pair changes on neither unit when either holds a key that may not be
// replaced, on delivery and on restore.
func TestF5PairAsksBothUnits(t *testing.T) {
	for _, held := range []int{0, 1} {
		ctx := context.Background()
		devices := []*f5test.Server{f5test.New(user, pass, profile), f5test.New(user, pass, profile)}
		var peers []*f5.Connector
		for i, device := range devices {
			t.Cleanup(device.Close)
			securityType := "normal"
			if i == held {
				securityType = "nethsm"
			}
			device.SeedSlot(profile, "default", "site.crt", "site.key", securityType, "partition_1")
			peers = append(peers, f5.New(device.URL(), profile, f5.WithBasicAuthBytes(user, []byte(pass))))
		}
		pair := f5.NewHAPair(peers...)
		ops := connector.NewHTTPOps(http.DefaultClient)
		if _, err := connector.Run(ctx, pair, ops, connector.NewDeployment("app", sampleCert, sampleKey)); !errors.Is(err, connector.ErrKeyStorageRefused) {
			t.Fatalf("unit %d held: deploy = %v", held, err)
		}
		got, err := connector.RunReadback(ctx, pair, ops, profile)
		if err != nil || got.Key == nil || got.Key.Storage != connector.KeyHardware || got.Key.Device != strings.TrimPrefix(devices[held].URL(), "http://") {
			t.Fatalf("unit %d held: readback = %+v (%v)", held, got.Key, err)
		}
		_, err = connector.RunRollback(ctx, pair, ops, connector.Rollback{Target: "app", PredecessorFingerprint: strings.Repeat("ab", 32)})
		if err == nil {
			t.Fatalf("unit %d held: restored", held)
		}
		for i, device := range devices {
			if made := device.Changes(); len(made) != 0 {
				t.Fatalf("unit %d held: unit %d changed: %v", held, i, made)
			}
		}
	}
}

// A restore of an older object, named by its certificate or by the name an
// earlier release used, does not replace a key in hardware.
func TestF5RestoreDoesNotReplaceAKeyInHardware(t *testing.T) {
	ctx := context.Background()
	srv := f5test.New(user, pass, profile)
	t.Cleanup(srv.Close)
	c := f5.New(srv.URL(), profile, f5.WithBasicAuthBytes(user, []byte(pass)))
	ops := connector.NewHTTPOps(srv.Client())
	// The older objects: one under the certificate's name, one under the
	// target's, as an earlier release left it.
	older := connector.NewDeployment("app", sampleCert, sampleKey)
	if _, err := connector.Run(ctx, c, ops, older); err != nil {
		t.Fatal(err)
	}
	legacy := connector.LegacyObjectName(profile)
	srv.SeedSlot("clientssl_other", "default", legacy+".crt", legacy+".key", "normal", "")
	srv.SetKeyStorage(connector.DeployedObjectName(profile, older.Fingerprint)+".key", "fips", "")
	// The key that the profile serves now is in the card.
	before, changes := srv.Chains(profile), len(srv.Changes())
	for name, restore := range map[string]connector.Rollback{
		"by certificate": {Target: "app", PredecessorFingerprint: older.Fingerprint},
		"older name":     {Target: "app", PredecessorFingerprint: strings.Repeat("ab", 32), AllowLegacyObject: true},
	} {
		if _, _, err := connector.RunRollbackWithResult(ctx, c, ops, restore); !errors.Is(err, connector.ErrKeyStorageRefused) {
			t.Fatalf("%s: restore = %v", name, err)
		}
	}
	if !slices.Equal(srv.Chains(profile), before) || len(srv.Changes()) != changes {
		t.Fatalf("a refused restore changed the device: %v", srv.Changes()[changes:])
	}
}

// The reading costs one read before anything is sent and one directly before
// the profile changes, on each unit.
func TestF5KeyReadsPerDelivery(t *testing.T) {
	srv, c, ops := boundTo(t, "normal")
	counted := &countsKeyReads{Requester: ops.(connector.Requester), Ops: ops}
	if _, err := connector.Run(context.Background(), c, counted, connector.NewDeployment("app", sampleCert, sampleKey)); err != nil {
		t.Fatal(err)
	}
	if counted.keys != 2 {
		t.Fatalf("a delivery read the key %d times, want 2", counted.keys)
	}
	t.Logf("a delivery over one unit made %d calls, %d of them key reads", srv.Calls(), counted.keys)
}

type countsKeyReads struct {
	connector.Ops
	Requester connector.Requester
	keys      int
}

func (c *countsKeyReads) Request(req *http.Request) (*http.Response, error) {
	if strings.HasPrefix(req.URL.Path, "/mgmt/tm/sys/file/ssl-key/") {
		c.keys++
	}
	return c.Requester.Request(req)
}

// A profile that the device does not show says nothing about the key behind it.
func TestF5KeyOfAProfileThatIsNotShownIsUnknown(t *testing.T) {
	srv, _, ops := boundTo(t, "normal")
	c := f5.New(srv.URL(), "not-shown", f5.WithBasicAuthBytes(user, []byte(pass)))
	_, err := connector.Run(context.Background(), c, ops, connector.NewDeployment("not-shown", sampleCert, sampleKey))
	var refused *connector.KeyStorageError
	if !errors.As(err, &refused) || refused.Reading.Storage != connector.KeyUnknown || refused.Reading.Why != connector.KeyReadNotFound {
		t.Fatalf("delivery = %v, want unknown because the profile is not shown", err)
	}
	if made := srv.Changes(); len(made) != 0 {
		t.Errorf("a refused delivery changed the device: %v", made)
	}
}
