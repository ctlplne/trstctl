// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/succession"
	succapi "trstctl.com/trstctl/internal/succession/api"
	pcaskem "trstctl.com/trstctl/internal/succession/kem"
	"trstctl.com/trstctl/internal/tenantview"
)

// Registering a data-key envelope needs the epoch's recorded KEM public key,
// is first-writer fenced per target, lists back as ciphertext only, and is
// refused once a re-wrap request has fenced the epoch's inventory.
func TestKEMDataKeyRegistrationFenceAndReadback(t *testing.T) {
	ctx := context.Background()
	cs := openStorePCAS(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	svc := succapi.NewService(cs, log, orchestrator.NewOutbox(cs))
	const identity = "spiffe://qa.local/kem-data-keys"

	// No KEM epoch yet: registration is refused before anything is written.
	kemKey, err := pqc.GenerateKEMKey(crypto.Algorithm("ML-KEM-768"))
	if err != nil {
		t.Fatal(err)
	}
	defer kemKey.Destroy()
	dek := []byte("data-key-for-the-orders-backup!!")
	envelope := func(epoch uint64, ref string) succapi.KEMDataKeyRequest {
		ct, ss, err := pqc.Encapsulate(kemKey.Public())
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := crypto.KEMDataKeySeal(ss, dek, succession.KEMDataKeyAAD(identity, epoch, ref))
		if err != nil {
			t.Fatal(err)
		}
		return succapi.KEMDataKeyRequest{IdentityID: identity, Epoch: epoch, TargetRef: ref, KEMCiphertext: ct, WrappedDEK: wrapped, DEKSHA256: crypto.SHA256Sum(dek)}
	}
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, envelope(1, "backup:a")); !isStatus(err, http.StatusConflict) || !strings.Contains(err.Error(), "no KEM public key") {
		t.Fatalf("registration without a KEM epoch: %v", err)
	}

	// A row naming a KEM key without the signed paired record is what a
	// database writer could plant: it is refused on read, not served (M0008).
	forged, _ := json.Marshal(map[string]any{"KEMAlg": "ML-KEM-768", "KEMPub": kemKey.Public().DER})
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO succession_records
			(tenant_id, identity_id, epoch, predecessor_epoch, predecessor_alg, successor_alg, successor_pub, record, idempotency_key, source_sequence)
			VALUES (current_setting('trstctl.tenant_id')::uuid, $1, 1, 0, 'ECDSA-P384', 'ECDSA-P384', $2, $3, 'seed', 1)`,
			identity, []byte("pub"), forged)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := svc.KEMPublicKey(ctx, tenantA, identity, 1); err == nil || found {
		t.Fatalf("an unsigned KEM key row was served: found=%v err=%v", found, err)
	}
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, envelope(1, "backup:a")); err == nil {
		t.Fatal("a data key was registered against an unsigned KEM key row")
	}

	// The signed paired record for epoch 1 publishes the KEM public key.
	be := crypto.NewSoftwareBackend()
	pred, err := be.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	paired, err := pcaskem.MintPairedThroughSigner(succession.CommitmentFields{
		DeploymentScope: "spiffe://qa.local", IdentityID: identity, TenantID: tenantA, PredecessorEpoch: 0, Epoch: 1,
		PredecessorAlg: pred.Algorithm(), PredecessorPub: pred.Public().DER,
		PolicyRef: "p", HashAlg: succession.HashAlgSHA256, NotBefore: 1, NotAfter: 1000,
	}, pred, fixedKEMCustody{be: be, pub: kemKey.Public().DER}, "paired-1", "kem-1", "ML-KEM-768")
	if err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(paired)
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE succession_records SET record = $2
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1 AND epoch = 1`, identity, record)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pub, found, err := svc.KEMPublicKey(ctx, tenantA, identity, 1)
	if err != nil || !found || !bytes.Equal(pub.PairedRecord, record) || pub.KEMAlgorithm != "ML-KEM-768" || !bytes.Equal(pub.PublicKeyDER, kemKey.Public().DER) || !strings.Contains(pub.AADTemplate, identity) {
		t.Fatalf("public key: found=%v %+v err=%v", found, pub, err)
	}

	first := envelope(1, "backup:a")
	saved, err := svc.RegisterKEMDataKey(ctx, tenantA, first)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if saved.Epoch != 1 || saved.TargetRef != "backup:a" || saved.Stage != "default" || saved.ReadbackVerified || !bytes.Equal(saved.DEKSHA256, crypto.SHA256Sum(dek)) {
		t.Fatalf("registered row: %+v", saved)
	}
	if again, err := svc.RegisterKEMDataKey(ctx, tenantA, first); err != nil || again.SourceSequence != saved.SourceSequence {
		t.Fatalf("identical replay must return the same row: %+v err=%v", again, err)
	}
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, envelope(1, "backup:a")); !isStatus(err, http.StatusConflict) {
		t.Fatalf("a different envelope at an occupied target must conflict: %v", err)
	}
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, succapi.KEMDataKeyRequest{IdentityID: identity, Epoch: 1, TargetRef: "bad", KEMCiphertext: []byte{1}, WrappedDEK: []byte{2}, DEKSHA256: []byte{3}}); !isStatus(err, http.StatusBadRequest) {
		t.Fatalf("a malformed envelope must be refused: %v", err)
	}
	list, err := svc.ListKEMDataKeys(ctx, tenantA, identity, 1, "", "", 0)
	if err != nil || len(list.Items) != 1 || list.Items[0].TargetRef != "backup:a" || len(list.Items[0].KEMCiphertext) == 0 {
		t.Fatalf("list: %+v err=%v", list, err)
	}
	if bytes.Contains(list.Items[0].WrappedDEK, dek) || bytes.Contains(list.Items[0].KEMCiphertext, dek) {
		t.Fatal("the listing carries the data key in clear")
	}

	// An accepted re-wrap request snapshots the epoch's inventory: a later
	// registration is accepted but belongs to the next request.
	seedKEMIdentity(t, cs, identity, 1)
	if _, err := svc.RequestKEMRewrap(ctx, tenantA, succapi.KEMRewrapRequest{
		IdentityID: identity, PredecessorEpoch: 1, SigningAlgorithm: string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768",
	}); err != nil {
		t.Fatalf("request re-wrap: %v", err)
	}
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, envelope(1, "backup:b")); err != nil {
		t.Fatalf("registration after the snapshot: %v", err)
	}
	// N0277: the per-epoch envelope cap refuses a new target but still
	// replays an identical, already-registered envelope.
	restore := succapi.SetMaxKEMDataKeysPerEpochForTest(2)
	if _, err := svc.RegisterKEMDataKey(ctx, tenantA, envelope(1, "backup:c")); !isStatus(err, http.StatusTooManyRequests) {
		t.Fatalf("N0277: registration past the cap = %v, want 429", err)
	}
	restore()
	status, err := svc.RewrapStatus(ctx, tenantA, identity, 1)
	if err != nil || len(status.Jobs) != 1 || status.Jobs[0].DataKeys != 2 || status.Jobs[0].DataKeysRewrapped != 0 || status.Complete {
		t.Fatalf("status before the data half: %+v err=%v", status, err)
	}
	requestSource, found, err := log.EventByID(ctx, succession.KEMRewrapRequestEventID(tenantA, status.Jobs[0].JobID))
	if err != nil || !found {
		t.Fatalf("request source: found=%v err=%v", found, err)
	}
	if decoded, err := succession.Decode(requestSource); err != nil {
		t.Fatal(err)
	} else if position, shown := tenantview.Unmask(tenantA, tenantview.StreamPosition, saved.SourceSequence); !shown {
		// The readback shows the tenant's masked form of the shared stream
		// position (C0543).
		t.Fatalf("source_sequence %d is not this tenant's masked position", saved.SourceSequence)
	} else if p, ok := decoded.(succession.KEMRewrapRequestedV2); !ok || requestSource.SchemaVersion != succession.KEMRewrapRequestedSchemaV2 ||
		p.InventoryRef == position || !tenantview.IsRef(int64(p.InventoryRef)) { // #nosec G115 -- a test value far below MaxInt64 (CWE-190)
		// C0543: the event the tenant reads names the snapshot by its keyed
		// reference, never by the raw stream position.
		t.Fatalf("request must snapshot the inventory at acceptance by reference: %+v (position %d, shown as %d)", decoded, position, saved.SourceSequence)
	} else if back, ok := projections.SequenceAt(tenantA, requestSource.Type, requestSource.SchemaVersion, p.InventoryRef); !ok || back != position {
		t.Fatalf("the snapshot reference resolves to (%d, %v), want the position %d", back, ok, position)
	} else if !bytes.Equal(p.RequestDigest, succession.KEMRewrapRequestDigest(succession.KEMRewrapRequestedSchemaV2, requestJSONOf(t, p))) {
		t.Fatalf("the request digest is not the version 2 digest of the request the worker re-marshals")
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(requestSource.Data, &wire); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(requestSource.Data, []byte(`"inventory_sequence":`+strconv.FormatUint(position0(t, tenantA, saved.SourceSequence), 10)+`,`)) ||
		bytes.Contains(requestSource.Data, []byte(`"inventory_sequence":`+strconv.FormatUint(position0(t, tenantA, saved.SourceSequence), 10)+`}`)) {
		t.Fatalf("the raw inventory position is in the event bytes: %s", requestSource.Data)
	}
	// The job row keeps the raw position: it bounds the re-wrap in SQL and is RLS-protected.
	var rowInventory int64
	if err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT inventory_sequence FROM pcas_rewrap_job
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND job_id = $1`, status.Jobs[0].JobID).Scan(&rowInventory)
	}); err != nil || uint64(rowInventory) != position0(t, tenantA, saved.SourceSequence) { // #nosec G115 -- a non-negative stream position (CWE-190)
		t.Fatalf("job row inventory_sequence = %d (%v), want the raw position %d", rowInventory, err, position0(t, tenantA, saved.SourceSequence))
	}
}

// position0 is the raw stream position the tenant's masked view of a row names.
func position0(t *testing.T, tenant string, masked uint64) uint64 {
	t.Helper()
	position, ok := tenantview.Unmask(tenant, tenantview.StreamPosition, masked)
	if !ok {
		t.Fatalf("%d is not this tenant's masked position", masked)
	}
	return position
}

// requestJSONOf rebuilds the request JSON the API digested for the recorded
// event: the request as the worker's payload struct marshals it, with the
// inventory field exactly as the event carries it.
func requestJSONOf(t *testing.T, p succession.KEMRewrapRequestedV2) []byte {
	t.Helper()
	b, err := json.Marshal(succapi.KEMRewrapRequest{
		IdentityID: p.IdentityID, PredecessorHandle: succession.TenantKeyHandle(p.TenantID, p.IdentityID, p.PredecessorEpoch),
		PredecessorEpoch:    p.PredecessorEpoch,
		SuccessorSignHandle: succession.TenantKeyHandle(p.TenantID, p.IdentityID, p.PredecessorEpoch+1),
		SuccessorKEMHandle:  succession.TenantKEMKeyHandle(p.TenantID, p.IdentityID, p.PredecessorEpoch+1),
		SigningAlgorithm:    string(crypto.ECDSAP384), KEMAlgorithm: "ML-KEM-768", Stages: p.Stages,
		EmptyInventoryAttested: p.EmptyInventoryAttested, InventorySequence: p.InventoryRef,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixedKEMCustody mints a paired record around a KEM key the test holds.
type fixedKEMCustody struct {
	be  crypto.Backend
	pub []byte
}

func (c fixedKEMCustody) GeneratePairedSigningKey(string) (crypto.Signer, error) {
	return c.be.GenerateKey(crypto.ECDSAP384)
}

func (c fixedKEMCustody) GenerateKEMSuccessor(string, string) ([]byte, error) { return c.pub, nil }

func isStatus(err error, want int) bool {
	return err != nil && api.ErrorStatus(err) == want
}
