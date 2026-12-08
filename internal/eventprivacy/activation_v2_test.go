// SPDX-License-Identifier: BUSL-1.1

package eventprivacy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/eventstest"
)

// C0543 / M0067: activation schema version 2 names the retained request by its
// event ID only. These tests run with NO tenant-view (mask) key attached: the
// source authority must never need one.

const (
	v2TenantA = "11111111-aaaa-4aaa-8aaa-111111111111"
	v2TenantB = "22222222-bbbb-4bbb-8bbb-222222222222"
)

type activationEnv struct {
	log  *events.Log
	keys *eventprotect.FileAuthority
}

func newActivationEnv(t *testing.T) activationEnv {
	t.Helper()
	base := t.TempDir()
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(base, "events")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	keys, err := eventprotect.NewFileAuthority(eventprotect.FileAuthorityConfig{Directory: filepath.Join(base, "keys"), BackupRoots: []string{filepath.Join(base, "events")}, Locker: &sourceFixtureLocker{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	return activationEnv{log: log, keys: keys}
}

type activationOpts struct {
	version      int                           // activation schema version written
	tamper       func(*eventprivacy.Activated) // change the body before it is encoded
	rawTamper    func([]byte) []byte           // change the encoded bytes
	requestAfter bool                          // append the request AFTER the activation
	storeVersion int                           // envelope schema version when it differs from version
}

type activationResult struct {
	registration, request, activation events.Event
	body                              eventprivacy.Activated
	ref                               eventprotect.KeyRef
}

func (env activationEnv) addTenant(t *testing.T, tenant string, o activationOpts) activationResult {
	t.Helper()
	appendFor := func(event events.Event) events.Event {
		event.TenantID = tenant
		stored, err := env.log.Append(t.Context(), event)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	regWire, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{"fixture " + tenant})
	registration := appendFor(events.Event{ID: "v2-registration-" + tenant, Type: "tenant.registered", Time: time.Now().UTC().Add(-2 * time.Second), Data: regWire})
	request, err := eventprivacy.NewRequested(tenant, registration.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reqWire, _ := json.Marshal(request)
	requestedAt := registration.Time.Add(time.Second)
	requestEvent := events.Event{ID: eventprivacy.RequestedEventID(request), Type: eventprivacy.EventRequested, Time: requestedAt, Data: reqWire}
	var requested events.Event
	if !o.requestAfter {
		requested = appendFor(requestEvent)
	} else {
		requested = requestEvent
		requested.TenantID = tenant
	}
	ref := eventprotect.KeyRef{TenantID: tenant, ID: request.KeyID}
	if err := env.keys.Provision(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	creation, err := env.keys.CreationEvidence(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	body := eventprivacy.Activated{RegistrationIdentity: request.RegistrationIdentity, OperationID: request.OperationID, KeyID: request.KeyID,
		RetentionNanos: request.RetentionNanos, RequestedEventID: requested.ID, RequestedAt: requestedAt, Creation: creation, SchemaVersion: o.version}
	if o.version == eventprivacy.ActivatedSchemaV1 {
		body.RequestedSequence = requested.Sequence
	}
	if o.tamper != nil {
		o.tamper(&body)
	}
	wire, err := body.Wire()
	if err != nil {
		t.Fatal(err)
	}
	if o.rawTamper != nil {
		wire = o.rawTamper(wire)
	}
	envelope := o.version
	if o.storeVersion != 0 {
		envelope = o.storeVersion
	}
	activation := appendFor(events.Event{ID: request.KeyID, Type: eventprivacy.EventActivated, SchemaVersion: envelope, Time: creation.CreatedAt, Data: wire})
	if o.requestAfter {
		requested = appendFor(requestEvent)
	}
	return activationResult{registration: registration, request: requested, activation: activation, body: body, ref: ref}
}

func TestActivationV2WireCarriesNoStreamPosition(t *testing.T) {
	env := newActivationEnv(t)
	v2 := env.addTenant(t, v2TenantA, activationOpts{version: eventprivacy.ActivatedSchemaV2})
	if v2.activation.SchemaVersion != 2 {
		t.Fatalf("stored schema version = %d", v2.activation.SchemaVersion)
	}
	if bytes.Contains(v2.activation.Data, []byte("sequence")) || bytes.Contains(v2.activation.Data, []byte("requested_sequence")) {
		t.Fatalf("version 2 bytes carry a stream position: %s", v2.activation.Data)
	}
	if !bytes.Contains(v2.activation.Data, []byte(`"requested_event_id":"`+v2.request.ID+`"`)) {
		t.Fatalf("version 2 does not name the request by event ID: %s", v2.activation.Data)
	}
	// No other number in the payload equals the request's or the activation's
	// real stream position.
	for _, seq := range []uint64{v2.request.Sequence, v2.activation.Sequence} {
		var generic map[string]any
		if err := json.Unmarshal(v2.activation.Data, &generic); err != nil {
			t.Fatal(err)
		}
		for key, value := range generic {
			if number, ok := value.(float64); ok && uint64(number) == seq && key != "retention_ns" {
				t.Fatalf("field %s equals the stream position %d", key, seq)
			}
		}
	}
	parsed, err := eventprivacy.ParseActivated(v2.activation)
	if err != nil || parsed.SchemaVersion != 2 || parsed.RequestedSequence != 0 || parsed.RequestedEventID != v2.request.ID {
		t.Fatalf("version 2 did not parse: %+v %v", parsed, err)
	}
	if again, err := parsed.Wire(); err != nil || !bytes.Equal(again, v2.activation.Data) {
		t.Fatalf("version 2 does not re-encode byte for byte: %v", err)
	}
	// Version 1 keeps its shape and bytes exactly (retained history).
	v1 := env.addTenant(t, v2TenantB, activationOpts{version: eventprivacy.ActivatedSchemaV1})
	if !bytes.Contains(v1.activation.Data, []byte(`"requested_sequence":`)) {
		t.Fatalf("version 1 lost its position: %s", v1.activation.Data)
	}
	legacy, err := json.Marshal(v1.body)
	if err != nil || !bytes.Equal(legacy, v1.activation.Data) {
		t.Fatalf("version 1 bytes changed: %v", err)
	}
	parsedV1, err := eventprivacy.ParseActivated(v1.activation)
	if err != nil || parsedV1.SchemaVersion != 1 || parsedV1.RequestedSequence != v1.request.Sequence {
		t.Fatalf("version 1 did not parse: %+v %v", parsedV1, err)
	}
}

func TestActivationV1AndV2BothReplayInOneDeployment(t *testing.T) {
	env := newActivationEnv(t)
	a := env.addTenant(t, v2TenantA, activationOpts{version: eventprivacy.ActivatedSchemaV1})
	b := env.addTenant(t, v2TenantB, activationOpts{version: eventprivacy.ActivatedSchemaV2})
	policy := eventprivacy.SourcePolicy{Log: env.log}
	reader := eventprivacy.SourceKeys{Policy: policy, Custody: env.keys}
	plain := []byte("mixed history")
	for _, tc := range []struct {
		tenant  string
		result  activationResult
		version int
	}{{v2TenantA, a, 1}, {v2TenantB, b, 2}} {
		life, err := policy.LatestLifetime(t.Context(), tc.tenant)
		if err != nil || life.Activation == nil || life.Activation.Body.SchemaVersion != tc.version || life.Activation.Meta.SchemaVersion != tc.version ||
			life.Request == nil || life.Request.Meta.ID != tc.result.request.ID || life.Request.Meta.Sequence != tc.result.request.Sequence {
			t.Fatalf("tenant %s v%d lifetime: %+v %v", tc.tenant, tc.version, life, err)
		}
		byKey, found, err := policy.LifetimeForKey(t.Context(), tc.result.ref)
		if err != nil || !found || byKey.Activation == nil {
			t.Fatalf("tenant %s v%d key lookup: %v", tc.tenant, tc.version, err)
		}
		var sealed []byte
		if err := reader.WithKey(t.Context(), tc.result.ref, func(wrapper seal.KeyWrapper) error {
			var err error
			sealed, err = seal.SealDomain(wrapper, plain, []byte("ctx"), []byte("dom"))
			return err
		}); err != nil || len(sealed) == 0 {
			t.Fatalf("tenant %s v%d key readback: %v", tc.tenant, tc.version, err)
		}
	}
	if err := reader.VerifyCurrentCustody(t.Context()); err != nil {
		t.Fatalf("current custody over mixed history: %v", err)
	}
	// Backup verification and restore preflight read the same history from a
	// verified artifact, with no mask key and no live log.
	var artifact bytes.Buffer
	artifactKey := []byte("fixture-mixed-history-hmac-key!!")
	if _, err := backup.WriteLogWithKey(t.Context(), env.log, &artifact, artifactKey); err != nil {
		t.Fatal(err)
	}
	if err := backup.WithVerifiedHistoryReader(t.Context(), bytes.NewReader(artifact.Bytes()), artifactKey, func(history *backup.VerifiedHistoryReader) error {
		artifactReader := eventprivacy.SourceKeys{Policy: eventprivacy.SourcePolicy{Reader: history}, Custody: env.keys}
		for _, result := range []activationResult{a, b} {
			if err := artifactReader.WithKey(t.Context(), result.ref, func(seal.KeyWrapper) error { return nil }); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("artifact reader over mixed history: %v", err)
	}
	// Offboarding builds the same destruction request for both versions.
	for _, tenant := range []string{v2TenantA, v2TenantB} {
		wire, _ := json.Marshal(struct {
			RowsDeleted int `json:"rows_deleted"`
		}{0})
		if _, err := env.log.Append(t.Context(), events.Event{ID: "v2-offboard-" + tenant, TenantID: tenant, Type: "tenant.offboarded", Time: time.Now().UTC().Add(time.Second), Data: wire}); err != nil {
			t.Fatal(err)
		}
		life, err := policy.LatestLifetime(t.Context(), tenant)
		if err != nil || life.Offboard == nil {
			t.Fatalf("offboarded lifetime of %s: %v", tenant, err)
		}
		if _, err := eventprivacy.NewDestructionRequest(life); err != nil {
			t.Fatalf("destruction request for %s: %v", tenant, err)
		}
	}
}

func TestActivationV2RefusesInjectedStreamPosition(t *testing.T) {
	env := newActivationEnv(t)
	result := env.addTenant(t, v2TenantA, activationOpts{
		version: eventprivacy.ActivatedSchemaV2,
		rawTamper: func(wire []byte) []byte {
			return bytes.Replace(wire, []byte(`"requested_at"`), []byte(`"requested_sequence":3,"requested_at"`), 1)
		},
	})
	if _, err := eventprivacy.ParseActivated(result.activation); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("version 2 with a position parsed: %v", err)
	}
	if _, err := (eventprivacy.SourcePolicy{Log: env.log}).LatestLifetime(t.Context(), v2TenantA); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("version 2 with a position gained authority: %v", err)
	}
	// The same position through the typed field is refused at encode time.
	body := result.body
	body.RequestedSequence = 3
	body.SchemaVersion = eventprivacy.ActivatedSchemaV2
	if _, err := body.Wire(); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("Wire encoded a version 2 position: %v", err)
	}
	// And a version 1 body must carry one.
	body.RequestedSequence = 0
	body.SchemaVersion = eventprivacy.ActivatedSchemaV1
	if _, err := body.Wire(); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("Wire encoded a version 1 body with no position: %v", err)
	}
}

func TestActivationShapeMustMatchEnvelopeVersion(t *testing.T) {
	// Version 1 bytes under a version 2 envelope, and version 2 bytes under a
	// version 1 envelope, are both refused: the shape is strict per version.
	env := newActivationEnv(t)
	v1Bytes := env.addTenant(t, v2TenantA, activationOpts{version: eventprivacy.ActivatedSchemaV1, storeVersion: eventprivacy.ActivatedSchemaV2})
	if _, err := eventprivacy.ParseActivated(v1Bytes.activation); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("version 1 bytes accepted as version 2: %v", err)
	}
	v2Bytes := env.addTenant(t, v2TenantB, activationOpts{version: eventprivacy.ActivatedSchemaV2, storeVersion: eventprivacy.ActivatedSchemaV1})
	if _, err := eventprivacy.ParseActivated(v2Bytes.activation); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("version 2 bytes accepted as version 1: %v", err)
	}
	for _, tenant := range []string{v2TenantA, v2TenantB} {
		if _, err := (eventprivacy.SourcePolicy{Log: env.log}).LatestLifetime(t.Context(), tenant); !errors.Is(err, eventprivacy.ErrSource) {
			t.Fatalf("mismatched shape gained authority for %s: %v", tenant, err)
		}
	}
}

func TestActivationUnknownNewerVersionIsRefusedWithTypedError(t *testing.T) {
	env := newActivationEnv(t)
	result := env.addTenant(t, v2TenantA, activationOpts{version: eventprivacy.ActivatedSchemaV2, storeVersion: 3})
	_, err := eventprivacy.ParseActivated(result.activation)
	if !errors.Is(err, eventprivacy.ErrSource) || !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("version 3 error = %v, want ErrSource and ErrUnknownSchemaVersion", err)
	}
	var typed *eventspec.UnknownSchemaVersionError
	if !errors.As(err, &typed) || typed.Version != 3 || typed.Known != eventprivacy.ActivatedSchemaV2 {
		t.Fatalf("typed error = %+v", typed)
	}
	if _, err := (eventprivacy.SourcePolicy{Log: env.log}).LatestLifetime(t.Context(), v2TenantA); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("version 3 gained authority: %v", err)
	}
	for _, version := range []int{0, -1} {
		event := result.activation
		event.SchemaVersion = version
		if _, err := eventprivacy.ParseActivated(event); !errors.Is(err, eventprivacy.ErrSource) {
			t.Fatalf("version %d accepted: %v", version, err)
		}
	}
}

func TestActivationV2RefusesAWrongOrLateRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts activationOpts
	}{
		{"request id of another operation", activationOpts{version: 2, tamper: func(a *eventprivacy.Activated) { a.RequestedEventID = "someone-elses:requested" }}},
		{"id of the registration event", activationOpts{version: 2, tamper: func(a *eventprivacy.Activated) { a.RequestedEventID = "v2-registration-" + v2TenantA }}},
		{"other tenant request id", activationOpts{version: 2, tamper: func(a *eventprivacy.Activated) {
			other, _ := eventprivacy.NewRequested(v2TenantB, "other-registration", time.Hour)
			a.RequestedEventID = eventprivacy.RequestedEventID(other)
		}}},
		{"request time changed", activationOpts{version: 2, tamper: func(a *eventprivacy.Activated) { a.RequestedAt = a.RequestedAt.Add(-time.Second) }}},
		{"request appended after the activation", activationOpts{version: 2, requestAfter: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newActivationEnv(t)
			env.addTenant(t, v2TenantA, tc.opts)
			if _, err := (eventprivacy.SourcePolicy{Log: env.log}).LatestLifetime(t.Context(), v2TenantA); !errors.Is(err, eventprivacy.ErrSource) {
				t.Fatalf("invalid version 2 parent accepted: %v", err)
			}
		})
	}
	// A version 1 activation that follows its request still works, and one
	// that names a request after itself is refused as before.
	env := newActivationEnv(t)
	env.addTenant(t, v2TenantA, activationOpts{version: 1})
	if _, err := (eventprivacy.SourcePolicy{Log: env.log}).LatestLifetime(t.Context(), v2TenantA); err != nil {
		t.Fatalf("version 1 history stopped replaying: %v", err)
	}
}

func TestActivationNamesRequestIsExact(t *testing.T) {
	now := time.Now().UTC()
	meta := events.EnvelopeMetadata{ID: "op:requested", Type: eventprivacy.EventRequested, Sequence: 9, Time: now, SchemaVersion: 1}
	v2 := eventprivacy.Activated{RequestedEventID: "op:requested", RequestedAt: now, SchemaVersion: 2}
	if !v2.NamesRequest(meta) {
		t.Fatal("matching version 2 refused")
	}
	for name, change := range map[string]func(*events.EnvelopeMetadata){
		"type":     func(m *events.EnvelopeMetadata) { m.Type = "tenant.registered" },
		"id":       func(m *events.EnvelopeMetadata) { m.ID = "other" },
		"time":     func(m *events.EnvelopeMetadata) { m.Time = m.Time.Add(time.Nanosecond) },
		"sequence": func(m *events.EnvelopeMetadata) { m.Sequence = 0 },
	} {
		m := meta
		change(&m)
		if v2.NamesRequest(m) {
			t.Errorf("version 2 accepted a request with a different %s", name)
		}
	}
	withPosition := v2
	withPosition.RequestedSequence = 9
	if withPosition.NamesRequest(meta) {
		t.Error("version 2 with a position accepted")
	}
	v1 := eventprivacy.Activated{RequestedEventID: "op:requested", RequestedAt: now, RequestedSequence: 9, SchemaVersion: 1}
	if !v1.NamesRequest(meta) {
		t.Error("matching version 1 refused")
	}
	v1.RequestedSequence = 10
	if v1.NamesRequest(meta) {
		t.Error("version 1 with the wrong position accepted")
	}
}

func TestActivationV2WireNamesNoPositionInPlaintextPolicyShape(t *testing.T) {
	wire, err := json.Marshal(eventprivacy.ActivatedV2{})
	if err != nil || strings.Contains(string(wire), "sequence") {
		t.Fatalf("version 2 wire struct has a position field: %s %v", wire, err)
	}
}
