// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantseal"
)

func TestPasskeyRegistrationAuthenticatesEveryLookupFieldAtIngress(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const id = "registration-receipt"
	key, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	access, err := tenantseal.NewAccess(pqcIngressDomainStore{}, key, registry)
	if err != nil {
		t.Fatal(err)
	}
	pl := projections.LocalPasskeyRegistered{Subject: "first-admin", RPID: "console.example.test", CredentialID: []byte("public-id"), UserHandle: bytes.Repeat([]byte{9}, 32), RegisteredAt: time.Now().UTC()}
	aad, err := projections.LocalPasskeyAAD(tenant, pl.Subject, pl.RPID, id, pl.CredentialID, pl.UserHandle)
	if err != nil {
		t.Fatal(err)
	}
	err = access.WithTenant(t.Context(), tenant, func(c tenantseal.Cipher) error {
		pl.SealedVerifier, err = c.Seal([]byte("public authenticator verifier fixture"), aad)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	event := events.Event{TenantID: tenant, ID: id, SchemaVersion: 1, Type: projections.EventLocalWebAuthnRegistered}
	check := func(t *testing.T, e events.Event, data projections.LocalPasskeyRegistered, want bool) {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		e.Data = raw
		if !events.SealedBearingEvent(e) {
			t.Fatal("missing custody classification")
		}
		if err := validateSealedIngressCandidate(t.Context(), access, e); (err == nil) != want {
			t.Fatalf("accepted=%v err=%v", err == nil, err)
		}
	}
	check(t, event, pl, true)
	changed := event
	changed.ID = "next-registration"
	check(t, changed, pl, false)
	changed = event
	changed.TenantID = "22222222-2222-4222-8222-222222222222"
	check(t, changed, pl, false)
	changed = event
	changed.SchemaVersion = 2
	check(t, changed, pl, false)
	for name, change := range map[string]func(*projections.LocalPasskeyRegistered){
		"account":         func(p *projections.LocalPasskeyRegistered) { p.Subject = "another-member" },
		"relying party":   func(p *projections.LocalPasskeyRegistered) { p.RPID = "new.example.test" },
		"handle":          func(p *projections.LocalPasskeyRegistered) { p.UserHandle = bytes.Repeat([]byte{8}, 32) },
		"credential id":   func(p *projections.LocalPasskeyRegistered) { p.CredentialID = []byte("another-public-id") },
		"absent verifier": func(p *projections.LocalPasskeyRegistered) { p.SealedVerifier = nil },
	} {
		t.Run(name, func(t *testing.T) { modified := pl; change(&modified); check(t, event, modified, false) })
	}
}
