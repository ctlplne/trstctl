// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
)

// previousNewestVersions is the table of the release that first refused a newer
// version of a known type and did not yet know the KEM request's reference
// version: the current table with that request at version 1.
func previousNewestVersions() map[string]int {
	previous := make(map[string]int, len(newestVersion))
	for typ, v := range newestVersion {
		previous[typ] = v
	}
	previous[TypeKEMRewrapRequested] = KEMRewrapRequestedSchemaV1
	return previous
}

// N-1 (C0543): a replica of the previous release refuses a KEM re-wrap request
// that names its inventory by reference instead of skipping it, and still
// decodes the version it writes itself.
func TestPreviousReleaseRefusesTheKEMRequestReferenceVersion(t *testing.T) {
	previous := previousNewestVersions()
	e, err := Encode(KEMRewrapRequestedV2{TenantID: "t", IdentityID: "id", RequestID: "r", RequestDigest: bytes.Repeat([]byte{1}, 32),
		Stages: []string{"default"}, InventoryRef: 1<<52 + 5})
	if err != nil {
		t.Fatal(err)
	}
	if e.SchemaVersion != KEMRewrapRequestedSchemaV2 {
		t.Fatalf("schema version = %d, want %d", e.SchemaVersion, KEMRewrapRequestedSchemaV2)
	}
	if p, err := decode(e, previous); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) || p != nil {
		t.Fatalf("previous release decoded the reference version: (%v, %v)", p, err)
	}
	got, err := Decode(e)
	if v2, ok := got.(KEMRewrapRequestedV2); err != nil || !ok || v2.InventoryRef != 1<<52+5 {
		t.Fatalf("this release does not decode its own version: (%#v, %v)", got, err)
	}
	v1, err := Encode(KEMRewrapRequestedV1{TenantID: "t", IdentityID: "id", RequestID: "r", RequestDigest: bytes.Repeat([]byte{1}, 32), Stages: []string{"default"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decode(v1, previous); err != nil {
		t.Fatalf("previous release refuses its own version: %v", err)
	}
	for typ, v := range newestVersion {
		if typ != TypeKEMRewrapRequested && previous[typ] != v {
			t.Errorf("%s: previous %d, current %d; only the KEM request moved", typ, previous[typ], v)
		}
	}
	for typ, v := range previous {
		if _, err := decode(eventspec.Event{Type: typ, SchemaVersion: v + 1, Data: []byte(`{}`)}, previous); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
			t.Errorf("%s v%d: previous release error = %v", typ, v+1, err)
		}
	}
}

// Version 1 events and digests keep verifying; version 2 binds under its own
// domain; and neither the version 2 digest nor the version 2 event bytes let a
// reader confirm a guess of the raw inventory position.
func TestKEMRewrapRequestDigestVersions(t *testing.T) {
	const raw = uint64(4242)
	const ref = uint64(1<<52 + 987654321)
	reqJSON := func(inventory uint64) []byte {
		b, err := json.Marshal(struct {
			IdentityID        string `json:"identity_id"`
			PredecessorEpoch  uint64 `json:"predecessor_epoch"`
			InventorySequence uint64 `json:"inventory_sequence,omitempty"`
		}{"id", 1, inventory})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// A retained version 1 digest is the plain SHA-256 of the request JSON, as ever.
	legacy := KEMRewrapRequestDigest(KEMRewrapRequestedSchemaV1, reqJSON(raw))
	if !bytes.Equal(legacy, crypto.SHA256Sum(reqJSON(raw))) {
		t.Fatal("the version 1 digest is no longer the plain SHA-256 of the request JSON; retained events would stop verifying")
	}
	zero := KEMRewrapRequestDigest(KEMRewrapRequestedSchemaV1, reqJSON(0))
	if bytes.Equal(zero, legacy) {
		t.Fatal("the inventory position is not in the version 1 digest")
	}
	v2 := KEMRewrapRequestDigest(KEMRewrapRequestedSchemaV2, reqJSON(ref))
	if bytes.Equal(v2, KEMRewrapRequestDigest(KEMRewrapRequestedSchemaV1, reqJSON(ref))) {
		t.Fatal("version 2 reuses the version 1 digest domain")
	}
	if len(v2) != 32 {
		t.Fatalf("version 2 digest length = %d", len(v2))
	}
	// The guess check a tenant could run against a version 1 digest: hash the
	// request with each candidate position. It must not match the version 2 digest
	// for any candidate, in either domain.
	for guess := uint64(0); guess < 20000; guess++ {
		for _, version := range []int{KEMRewrapRequestedSchemaV1, KEMRewrapRequestedSchemaV2} {
			if bytes.Equal(KEMRewrapRequestDigest(version, reqJSON(guess)), v2) {
				t.Fatalf("a guess of position %d reproduces the version 2 digest (domain v%d)", guess, version)
			}
		}
	}
	if bytes.Contains(reqJSON(ref), []byte(strconv.FormatUint(raw, 10))) {
		t.Fatal("fixture: the reference contains the raw position")
	}
}
