// SPDX-License-Identifier: BUSL-1.1

// Package kmip implements the served KMIP operation model (S18.2, F66) and a
// bounded TTLV decoder/encoder for the key-management clients that organizations run. Operations
// are gated by verified TLS client-certificate authentication, tenant-scoped
// (AN-1), audited through the event log (AN-2), and mounted by the server package
// behind the protocols bulkhead (AN-7).
package kmip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	kmipStateCreatedEventType    = "kmip.state.object.created"
	kmipStateRegisteredEventType = "kmip.state.object.registered"
	kmipStateRekeyedEventType    = "kmip.state.object.rekeyed"
	kmipStateRevokedEventType    = "kmip.state.object.revoked"
	kmipStateDestroyedEventType  = "kmip.state.object.destroyed"
	// A197: activation and the attributes a client sets.
	kmipStateActivatedEventType  = "kmip.state.object.activated"
	kmipStateAttributesEventType = "kmip.state.object.attributes"
)

var errNotAuthenticated = errors.New("kmip: client certificate not authenticated")

// errAuditUnavailable is returned when a key release or signature could not be
// audited; the key or signature is withheld (N0039).
var errAuditUnavailable = errors.New("kmip: audit record could not be written")

// Authenticator authenticates a KMIP client by its TLS client certificate.
type Authenticator interface {
	Authenticate(clientCertDER []byte) (clientID string, ok bool)
}

// VerifiedClientCertAuthenticator admits any non-empty certificate DER supplied
// by the mTLS layer after chain verification. The returned ID is a stable
// fingerprint for audit correlation; authorization policy can narrow this later
// without changing the KMIP wire handler.
type VerifiedClientCertAuthenticator struct{}

// Authenticate implements Authenticator.
func (VerifiedClientCertAuthenticator) Authenticate(clientCertDER []byte) (string, bool) {
	if len(clientCertDER) == 0 {
		return "", false
	}
	return "sha256:" + crypto.SHA256Hex(clientCertDER), true
}

// ObjectState is the lifecycle state of a managed object.
type ObjectState string

const (
	StateActive    ObjectState = "active"
	StateRevoked   ObjectState = "revoked" // KMIP Deactivated
	StateDestroyed ObjectState = "destroyed"
	// A197: a key pair starts Pre-Active and is used only once activated; a
	// revocation for key or CA compromise leaves it Compromised.
	StatePreActive   ObjectState = "pre-active"
	StateCompromised ObjectState = "compromised"
)

// ObjectType is a managed object's KMIP object type (A197). The zero value is
// the symmetric key, the original profile's only type, so every earlier event
// replays unchanged.
type ObjectType string

const (
	ObjectSymmetricKey ObjectType = ""
	ObjectPublicKey    ObjectType = "public_key"
	ObjectPrivateKey   ObjectType = "private_key"
)

// ManagedObject is a KMIP managed cryptographic object: a symmetric key, or
// one half of a key pair the server generated (A197).
type ManagedObject struct {
	ID        string
	Algorithm string // AES, RSA or ECDSA
	State     ObjectState
	Version   int
	sealedKey []byte // ciphertext only; plaintext is opened for one fenced request

	// Owner is the identity of the client that created or registered the
	// object (C0136): "registration:<id>" for a client admitted through a
	// tenant registration, "subject:<sha256 of the subject DN>" for a client
	// the deployment's client CA issued. Both survive certificate renewal. An
	// object recorded before owners existed has none and stays usable by every
	// client of its tenant.
	Owner string

	Type      ObjectType
	Length    int    // bits: 256 for AES, the RSA modulus, the ECDSA curve
	UsageMask int32  // KMIP Cryptographic Usage Mask; zero places no limit
	Link      string // the other half of a key pair
	PublicDER []byte // a public key's SubjectPublicKeyInfo; public, never sealed
	// Extractable is whether Get may return the key; NeverExtractable records
	// that it never was.
	Extractable      bool
	NeverExtractable bool
	Initial          time.Time
	Activated        time.Time
	LastChange       time.Time
	// The attributes a client sets (A197): names, contact information and
	// x- custom attributes with text values.
	Names   []string
	Contact string
	Custom  []CustomAttribute
}

// CustomAttribute is one client-created x- attribute with a text value.
type CustomAttribute struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ManagedObjectView is a copy-safe view of an active KMIP object. Key must be
// wiped by the caller after encoding or using it.
type ManagedObjectView struct {
	ID          string
	Algorithm   string
	Version     int
	Key         []byte
	Extractable bool
}

// Server is the KMIP server.
type Server struct {
	tenantServiceCheck tenancy.ServiceCheck
	// writable reports whether the listener may still change state
	// (C0431). Nil means always writable.
	writable func() bool
	tenantID string
	auth     Authenticator
	audit    auditsink.Auditor
	log      *events.Log
	wrapper  seal.KeyWrapper
	crypto   tenantseal.Access
	// sharedObjects (protocols.kmip.shared_objects) makes every object usable
	// by every client of the tenant, for clusters that share keys. Owners are
	// still recorded and audited.
	sharedObjects bool
	mu            sync.Mutex
	objects       map[string]*ManagedObject
	n             int
	through       uint64
	catchUpErr    error
	// applied counts this tenant's object-state events replayed from the shared
	// stream (not its own appends). persistState uses it to tell an unrelated
	// event on the shared stream (safe to retry past) from a change to this
	// tenant's KMIP state (the caller's decision is stale) (C0429).
	applied uint64
	// orphans are private halves of a key pair whose public half could not be
	// recorded and whose compensating destroy event is still unwritten. They are
	// already unusable in memory; the next catch-up retries the event (C0429).
	orphans  []orphanedKeyHalf
	settling bool
}

type orphanedKeyHalf struct {
	id      string
	version int
}

// maxFenceAttempts bounds how often a state write re-reads the shared stream
// head after an unrelated event moved it.
const maxFenceAttempts = 8

const maxKMIPManagedObjectsPerTenant = 10_000

func (s *Server) requireManagedObjectCapacityLocked(add int) error {
	if len(s.objects) > maxKMIPManagedObjectsPerTenant-add {
		return wireError{reason: resultReasonGeneralFailure,
			message: "tenant KMIP managed-object capacity reached"}
	}
	return nil
}

// New constructs a KMIP Server.
func New(tenantID string, auth Authenticator, audit auditsink.Auditor) *Server {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	return &Server{tenantID: tenantID, auth: auth, audit: audit, objects: map[string]*ManagedObject{}}
}

// NewDurable constructs a KMIP server whose managed-object lifecycle is rebuilt
// from the tenant's append-only event stream. Key bytes are envelope-sealed by a
// stable KeyWrapper before entering an event; plaintext is never persisted.
func NewDurable(ctx context.Context, tenantID string, auth Authenticator, audit auditsink.Auditor, log *events.Log, wrapper seal.KeyWrapper, tenantCrypto ...tenantseal.Access) (*Server, error) {
	if log == nil {
		return nil, errors.New("kmip: durable server requires an event log")
	}
	if wrapper == nil {
		return nil, errors.New("kmip: durable server requires a key wrapper")
	}
	s := New(tenantID, auth, audit)
	s.log = log
	s.wrapper = wrapper
	if len(tenantCrypto) > 0 {
		s.crypto = tenantCrypto[0]
	}
	if err := s.replay(ctx, 0); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

type tenantCipherContextKey struct{}

type legacyTenantCipher struct{ wrapper seal.KeyWrapper }

func (c legacyTenantCipher) Seal(plaintext, aad []byte) ([]byte, error) {
	return seal.Seal(c.wrapper, plaintext, aad)
}

func (c legacyTenantCipher) Open(container, aad []byte) ([]byte, error) {
	return seal.Open(c.wrapper, container, aad)
}

func (s *Server) withTenantCipher(ctx context.Context, fn func(context.Context, tenantseal.Cipher) error) error {
	if cipher, ok := ctx.Value(tenantCipherContextKey{}).(tenantseal.Cipher); ok {
		return fn(ctx, cipher)
	}
	if s.crypto != nil {
		return s.crypto.WithTenant(ctx, s.tenantID, func(cipher tenantseal.Cipher) error {
			return fn(context.WithValue(ctx, tenantCipherContextKey{}, cipher), cipher)
		})
	}
	if s.wrapper == nil {
		return errors.New("kmip: tenant cryptographic access is not configured")
	}
	return fn(ctx, legacyTenantCipher{wrapper: s.wrapper})
}

type kmipStateEvent struct {
	ID        string      `json:"id"`
	Owner     string      `json:"owner,omitempty"`
	Algorithm string      `json:"algorithm,omitempty"`
	State     ObjectState `json:"state,omitempty"`
	Version   int         `json:"version,omitempty"`
	SealedKey []byte      `json:"sealed_key,omitempty"`
	// A197: a key pair's halves. An event without object_type is a symmetric
	// key, extractable, 256 bits.
	ObjectType  ObjectType `json:"object_type,omitempty"`
	Length      int        `json:"length,omitempty"`
	UsageMask   int32      `json:"usage_mask,omitempty"`
	Link        string     `json:"link,omitempty"`
	PublicKey   []byte     `json:"public_key,omitempty"`
	Extractable *bool      `json:"extractable,omitempty"`
}

// kmipAttributesEvent is the whole set of client attributes after a change
// (A197). Names, contact information and custom values are client text, so
// they live in their own event, whose privacy policy can clear them, and never
// beside sealed key material.
type kmipAttributesEvent struct {
	ID          string            `json:"id"`
	Names       []string          `json:"names,omitempty"`
	Contact     string            `json:"contact_information,omitempty"`
	Custom      []CustomAttribute `json:"custom,omitempty"`
	Extractable *bool             `json:"extractable,omitempty"`
}

type clientOwnerContextKey struct{}

// withClientOwner carries the owner identity the listener resolved for a
// request: the tenant registration a client was admitted through. The
// listener sets it from its own registry, never from the request frame.
func withClientOwner(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, clientOwnerContextKey{}, owner)
}

// ownerIdentity is the caller's owner identity (C0136). A registered client
// is "registration:<id>", supplied by the listener. Any other client is
// "subject:<sha256 of the raw subject DN>", so a renewed certificate with the
// same subject keeps its objects. A certificate that does not parse (only a
// library caller can present one; TLS has verified every served certificate)
// falls back to the authenticator's identifier, which is never shared.
func ownerIdentity(ctx context.Context, clientCertDER []byte, authID string) string {
	if owner, ok := ctx.Value(clientOwnerContextKey{}).(string); ok && owner != "" {
		return owner
	}
	if digest, err := certinfo.SubjectSHA256(clientCertDER); err == nil {
		return "subject:" + digest
	}
	return "client:" + authID
}

// callerOwner resolves the caller's owner identity without running the
// authentication and tenant checks, for lookups that follow authClient.
func (s *Server) callerOwner(ctx context.Context, clientCertDER []byte) string {
	authID, _ := s.auth.Authenticate(clientCertDER)
	return ownerIdentity(ctx, clientCertDER, authID)
}

// authClient authenticates the caller and returns its owner identity.
func (s *Server) authClient(ctx context.Context, op string, clientCertDER []byte) (string, error) {
	id, ok := s.auth.Authenticate(clientCertDER)
	if !ok {
		_ = auditsink.Emit(ctx, s.audit, nil, "kmip.unauthenticated", s.tenantID, []byte(fmt.Sprintf(`{"op":%q}`, op)))
		return "", errNotAuthenticated
	}
	if err := s.tenantServiceCheck.Check(ctx, s.tenantID); err != nil {
		return "", err
	}
	if err := s.catchUp(ctx); err != nil {
		return "", err
	}
	return ownerIdentity(ctx, clientCertDER, id), nil
}

// visibleTo reports whether the owner may use obj. An object with no owner was
// recorded before owners existed and stays usable by every client of the
// tenant; shared_objects keeps the earlier tenant-wide access.
func (s *Server) visibleTo(obj *ManagedObject, owner string) bool {
	return s.sharedObjects || obj.Owner == "" || obj.Owner == owner
}

// lookupLocked returns the object a caller may use. An object owned by another
// client is answered exactly as an unknown one, so a client cannot learn that
// another client's object exists. The caller holds s.mu.
func (s *Server) lookupLocked(id, owner string) (*ManagedObject, bool) {
	obj, ok := s.objects[id]
	if !ok || !s.visibleTo(obj, owner) {
		return nil, false
	}
	return obj, true
}

// auditObject renders a kmip.object.* audit payload that names the acting
// client.
func auditObject(owner string, fields string) []byte {
	return []byte(fmt.Sprintf(`{%s,"client":%q}`, fields, owner))
}

// auditDenied records a refused operation on an object, with the client that
// asked (N0039).
func (s *Server) auditDenied(ctx context.Context, owner, op, id, reason string) {
	_ = auditsink.Emit(ctx, s.audit, nil, "kmip.object.denied", s.tenantID,
		auditObject(owner, fmt.Sprintf(`"op":%q,"id":%q,"reason":%q`, op, id, reason)))
}

// auditRelease records that key material or a signature left the server. A
// release the audit log cannot record is refused (N0039).
func (s *Server) auditRelease(ctx context.Context, owner, eventType string, fields string) error {
	if err := auditsink.Emit(ctx, s.audit, nil, eventType, s.tenantID, auditObject(owner, fields)); err != nil {
		return fmt.Errorf("%w: %w", errAuditUnavailable, err)
	}
	return nil
}

// DecodeTTLVRequest authenticates a KMIP client certificate and decodes a bounded
// TTLV RequestMessage. It is the server-side library ingress a future network
// listener must call before dispatching operations.
func (s *Server) DecodeTTLVRequest(ctx context.Context, clientCertDER []byte, frame []byte) (RequestMessage, error) {
	if _, err := s.authClient(ctx, "decode_ttlv", clientCertDER); err != nil {
		return RequestMessage{}, err
	}
	return DecodeRequestMessage(frame)
}

// Create generates a new symmetric key and returns its unique identifier.
func (s *Server) Create(ctx context.Context, clientCertDER []byte, algorithm string) (string, error) {
	owner, err := s.authClient(ctx, "create", clientCertDER)
	if err != nil {
		return "", err
	}
	key, err := crypto.RandomBytes(32)
	if err != nil {
		return "", err
	}
	return s.register(ctx, owner, algorithm, key, "kmip.object.created", kmipStateCreatedEventType)
}

// Register stores a client-supplied key and returns its unique identifier.
func (s *Server) Register(ctx context.Context, clientCertDER []byte, algorithm string, key []byte) (string, error) {
	owner, err := s.authClient(ctx, "register", clientCertDER)
	if err != nil {
		return "", err
	}
	if algorithm != "AES" || len(key) != 32 {
		return "", wireError{reason: resultReasonInvalidField, message: "Register supports only AES-256 key material"}
	}
	return s.register(ctx, owner, algorithm, append([]byte(nil), key...), "kmip.object.registered", kmipStateRegisteredEventType)
}

func (s *Server) register(ctx context.Context, owner, algorithm string, key []byte, auditEventType, stateEventType string) (string, error) {
	defer secret.Wipe(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	// A different writer can advance the shared stream while this key is sealed.
	// Rebuild the object view and choose its ID again before another append.
	for attempt := 0; attempt < 8; attempt++ {
		if err := s.catchUpLocked(ctx); err != nil {
			return "", err
		}
		if err := s.requireManagedObjectCapacityLocked(1); err != nil {
			return "", err
		}
		id := s.nextObjectIDLocked()
		now := time.Now().UTC()
		obj := &ManagedObject{ID: id, Owner: owner, Algorithm: algorithm, State: StateActive, Version: 1,
			Length: 256, Extractable: true, Initial: now, Activated: now, LastChange: now}
		sealedKey, err := s.persistKeyState(ctx, stateEventType, obj, key)
		if errors.Is(err, events.ErrAppendPositionChanged) {
			continue
		}
		if err != nil {
			return "", err
		}
		obj.sealedKey = sealedKey
		s.objects[id] = obj
		_ = auditsink.Emit(ctx, s.audit, nil, auditEventType, s.tenantID, auditObject(owner, fmt.Sprintf(`"id":%q,"alg":%q`, id, algorithm)))
		return id, nil
	}
	return "", fmt.Errorf("kmip: shared state kept advancing while registering a key: %w", events.ErrAppendPositionChanged)
}

// Get returns the key material of an active managed object to an authenticated
// client (the KMIP model: the client holds the key).
func (s *Server) Get(ctx context.Context, clientCertDER []byte, id string) ([]byte, error) {
	obj, err := s.GetObject(ctx, clientCertDER, id)
	if err != nil {
		return nil, err
	}
	return obj.Key, nil
}

// GetObject returns an active object's metadata and key material copy.
func (s *Server) GetObject(ctx context.Context, clientCertDER []byte, id string) (ManagedObjectView, error) {
	owner, err := s.authClient(ctx, "get", clientCertDER)
	if err != nil {
		return ManagedObjectView{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.catchUpLocked(ctx); err != nil {
		return ManagedObjectView{}, err
	}
	obj, ok := s.lookupLocked(id, owner)
	if !ok || obj.State != StateActive || obj.Type != ObjectSymmetricKey {
		return ManagedObjectView{}, fmt.Errorf("kmip: object %q not available", id)
	}
	var key []byte
	if s.log == nil {
		key = append([]byte(nil), obj.sealedKey...)
	} else {
		err = s.withTenantCipher(ctx, func(_ context.Context, cipher tenantseal.Cipher) (err error) {
			key, err = cipher.Open(obj.sealedKey, s.stateAAD(obj.ID, obj.Version))
			return err
		})
	}
	if err != nil {
		secret.Wipe(key)
		return ManagedObjectView{}, fmt.Errorf("kmip: open managed object: %w", err)
	}
	if len(key) != 32 {
		secret.Wipe(key)
		return ManagedObjectView{}, errors.New("kmip: managed AES key has invalid length")
	}
	if err := s.auditRelease(ctx, owner, "kmip.object.get", fmt.Sprintf(`"id":%q,"alg":%q,"version":%d,"type":"symmetric_key"`, obj.ID, obj.Algorithm, obj.Version)); err != nil {
		secret.Wipe(key)
		return ManagedObjectView{}, err
	}
	return ManagedObjectView{
		ID:          obj.ID,
		Algorithm:   obj.Algorithm,
		Version:     obj.Version,
		Key:         key,
		Extractable: obj.Extractable,
	}, nil
}

// Locate returns the ids of active and pre-active objects of the given
// algorithm.
func (s *Server) Locate(ctx context.Context, clientCertDER []byte, algorithm string) ([]string, error) {
	return s.LocateMatching(ctx, clientCertDER, LocateFilter{Algorithm: algorithm})
}

// ReKey rotates an object's key material, returning the new version.
func (s *Server) ReKey(ctx context.Context, clientCertDER []byte, id string) (int, error) {
	owner, err := s.authClient(ctx, "rekey", clientCertDER)
	if err != nil {
		return 0, err
	}
	key, err := crypto.RandomBytes(32)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.catchUpLocked(ctx); err != nil {
		secret.Wipe(key)
		return 0, err
	}
	obj, ok := s.lookupLocked(id, owner)
	if !ok || obj.State != StateActive || obj.Type != ObjectSymmetricKey {
		secret.Wipe(key)
		return 0, fmt.Errorf("kmip: object %q not active", id)
	}
	version := obj.Version + 1
	sealedKey, err := s.persistKeyState(ctx, kmipStateRekeyedEventType, &ManagedObject{ID: obj.ID, Owner: obj.Owner, Algorithm: obj.Algorithm, State: obj.State, Version: version, Length: obj.Length, Extractable: true}, key)
	secret.Wipe(key)
	if err != nil {
		return 0, err
	}
	secret.Wipe(obj.sealedKey)
	obj.sealedKey = sealedKey
	obj.Version = version
	obj.LastChange = time.Now().UTC()
	_ = auditsink.Emit(ctx, s.audit, nil, "kmip.object.rekeyed", s.tenantID, auditObject(owner, fmt.Sprintf(`"id":%q,"version":%d`, id, obj.Version)))
	return obj.Version, nil
}

// Revoke marks an object revoked (no longer usable, still present).
func (s *Server) Revoke(ctx context.Context, clientCertDER []byte, id string) error {
	return s.transition(ctx, clientCertDER, "revoke", id, StateRevoked)
}

// RevokeCompromised revokes an object for key or CA compromise (A197): the
// KMIP Compromised state, which no operation may use.
func (s *Server) RevokeCompromised(ctx context.Context, clientCertDER []byte, id string) error {
	return s.transition(ctx, clientCertDER, "revoke", id, StateCompromised)
}

// Destroy zeroizes and removes an object's key material.
func (s *Server) Destroy(ctx context.Context, clientCertDER []byte, id string) error {
	owner, err := s.authClient(ctx, "destroy", clientCertDER)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.catchUpLocked(ctx); err != nil {
		return err
	}
	obj, ok := s.lookupLocked(id, owner)
	if !ok {
		return fmt.Errorf("kmip: object %q not found", id)
	}
	if err := s.persistState(ctx, kmipStateDestroyedEventType, kmipStateEvent{ID: id, State: StateDestroyed, Version: obj.Version}); err != nil {
		return err
	}
	secret.Wipe(obj.sealedKey)
	obj.sealedKey = nil
	obj.State = StateDestroyed
	obj.LastChange = time.Now().UTC()
	_ = auditsink.Emit(ctx, s.audit, nil, "kmip.object.destroyed", s.tenantID, auditObject(owner, fmt.Sprintf(`"id":%q`, id)))
	return nil
}

// Close zeroizes every in-memory managed object. The served KMIP listener keeps
// key material in RAM only for this process lifetime; shutdown must scrub it.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, obj := range s.objects {
		secret.Wipe(obj.sealedKey)
		obj.sealedKey = nil
		obj.State = StateDestroyed
	}
	clear(s.objects)
}

// Standalone tests retain their numbered IDs. Durable replicas use a
// collision-resistant NUID rather than deriving a number from their separate
// projections. Replay refuses a duplicate created ID if one ever occurs.
func (s *Server) nextObjectIDLocked() string {
	if s.log == nil {
		s.n++
		return fmt.Sprintf("kmip-%d", s.n)
	}
	for {
		id := "kmip-" + events.NewID()
		if s.objects[id] == nil {
			return id
		}
	}
}

func (s *Server) transition(ctx context.Context, clientCertDER []byte, op, id string, to ObjectState) error {
	owner, err := s.authClient(ctx, op, clientCertDER)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.catchUpLocked(ctx); err != nil {
		return err
	}
	obj, ok := s.lookupLocked(id, owner)
	if !ok {
		return fmt.Errorf("kmip: object %q not found", id)
	}
	if obj.State == StateDestroyed {
		return wireError{reason: resultReasonPermissionDenied, message: "a destroyed object cannot be revoked"}
	}
	// Compromised is terminal except for destruction (N0198): a plain revoke
	// must not return a compromised key to Deactivated, where its public half
	// would verify again and its State attribute would stop showing the
	// compromise.
	if obj.State == StateCompromised && to != StateCompromised {
		s.auditDenied(ctx, owner, op, id, "object is compromised")
		return wireError{reason: resultReasonPermissionDenied, message: "a compromised object can only be destroyed"}
	}
	stateEventType := kmipStateRevokedEventType
	if err := s.persistState(ctx, stateEventType, kmipStateEvent{ID: id, State: to, Version: obj.Version}); err != nil {
		return err
	}
	obj.State = to
	obj.LastChange = time.Now().UTC()
	_ = auditsink.Emit(ctx, s.audit, nil, "kmip.object."+op, s.tenantID, auditObject(owner, fmt.Sprintf(`"id":%q,"state":%q`, id, to)))
	return nil
}

func (s *Server) persistKeyState(ctx context.Context, eventType string, obj *ManagedObject, key []byte) ([]byte, error) {
	if s.log == nil {
		return append([]byte(nil), key...), nil
	}
	var sealed []byte
	err := s.withTenantCipher(ctx, func(scoped context.Context, cipher tenantseal.Cipher) (err error) {
		sealed, err = cipher.Seal(key, s.stateAAD(obj.ID, obj.Version))
		if err != nil {
			return err
		}
		return s.persistState(scoped, eventType, stateEventFor(obj, sealed))
	})
	if err != nil {
		secret.Wipe(sealed)
		return nil, fmt.Errorf("kmip: persist state key: %w", err)
	}
	return sealed, nil
}

func (s *Server) persistState(ctx context.Context, eventType string, payload any) error {
	if s.log == nil {
		return nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	// The stream is shared by every tenant and subsystem, so its head moves for
	// reasons that have nothing to do with this tenant's KMIP objects. Fence on
	// the head, but when the fence misses, replay what arrived: if none of it
	// was this tenant's KMIP state, the caller's decision still holds and the
	// append is retried at the new head. If this tenant's own state changed, the
	// decision is stale and the caller must start over (C0429).
	decided := s.applied
	for attempt := 0; attempt < maxFenceAttempts; attempt++ {
		position, err := s.log.ObserveAppendStream(ctx, s.tenantID)
		if err != nil {
			return fmt.Errorf("kmip: observe shared state head: %w", err)
		}
		if position.Sequence() == s.through {
			appended, err := s.log.AppendAtStreamPosition(ctx, events.Event{Type: eventType, TenantID: s.tenantID, Data: data}, position)
			if err == nil {
				s.through = appended.Sequence
				return nil
			}
			if !errors.Is(err, events.ErrAppendPositionChanged) {
				return fmt.Errorf("kmip: append state event: %w", err)
			}
		}
		if err := s.catchUpLocked(ctx); err != nil {
			return err
		}
		if s.applied != decided {
			return fmt.Errorf("kmip: shared state changed during operation: %w", events.ErrAppendPositionChanged)
		}
	}
	return fmt.Errorf("kmip: shared state kept advancing during operation: %w", events.ErrAppendPositionChanged)
}

func (s *Server) catchUp(ctx context.Context) error {
	if s.log == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.catchUpLocked(ctx)
}

func (s *Server) catchUpLocked(ctx context.Context) error {
	if s.log == nil {
		return nil
	}
	if s.catchUpErr != nil {
		return s.catchUpErr
	}
	head, err := s.log.LastSequence(ctx)
	if err != nil {
		return fmt.Errorf("kmip: read shared state head: %w", err)
	}
	if head > s.through {
		if err := s.replay(ctx, s.through+1); err != nil {
			replayErr := fmt.Errorf("kmip: shared state replay failed closed: %w", err)
			// A request deadline can interrupt a valid replay. Its successor
			// must finish from the last applied event before serving an object.
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				s.catchUpErr = replayErr
			}
			return replayErr
		}
	}
	s.settleOrphansLocked(ctx)
	return nil
}

// settleOrphansLocked writes the destroy event of a key pair's private half
// whose compensation could not be recorded earlier. A failure leaves it queued
// for the next catch-up; the half is already unusable in memory. The caller
// holds s.mu.
func (s *Server) settleOrphansLocked(ctx context.Context) {
	if s.settling || len(s.orphans) == 0 {
		return
	}
	s.settling = true
	defer func() { s.settling = false }()
	remaining := s.orphans[:0]
	for _, o := range s.orphans {
		err := s.persistState(ctx, kmipStateDestroyedEventType, kmipStateEvent{ID: o.id, State: StateDestroyed, Version: o.version})
		if err != nil {
			remaining = append(remaining, o)
		}
	}
	s.orphans = remaining
}

// replay is called during construction or while s.mu is held. through tracks
// all tenants' stream positions. A successful conditional local append advances
// through by exactly one, so replay never applies that event twice.
func (s *Server) replay(ctx context.Context, from uint64) error {
	return s.log.Replay(ctx, from, func(ev events.Event) error {
		if ev.TenantID != s.tenantID {
			if ev.Sequence > s.through {
				s.through = ev.Sequence
			}
			return nil
		}
		objectChanged := true
		switch ev.Type {
		case kmipStateCreatedEventType, kmipStateRegisteredEventType, kmipStateRekeyedEventType:
			var payload kmipStateEvent
			if err := json.Unmarshal(ev.Data, &payload); err != nil {
				return fmt.Errorf("kmip: replay key state: %w", err)
			}
			obj, err := replayedObject(payload, ev.Time)
			if err != nil {
				return err
			}
			old := s.objects[payload.ID]
			if ev.Type != kmipStateRekeyedEventType && old != nil {
				secret.Wipe(obj.sealedKey)
				return fmt.Errorf("kmip: replay duplicate created object ID %q", payload.ID)
			}
			if ev.Type == kmipStateRekeyedEventType && (old == nil || old.State != StateActive || obj.Version != old.Version+1) {
				secret.Wipe(obj.sealedKey)
				return fmt.Errorf("kmip: replay rekey of unavailable object %q", payload.ID)
			}
			if old != nil {
				secret.Wipe(old.sealedKey)
				if ev.Type == kmipStateRekeyedEventType {
					obj.Initial, obj.Activated, obj.Names, obj.Contact, obj.Custom = old.Initial, old.Activated, old.Names, old.Contact, old.Custom
					obj.Owner = old.Owner
				}
			}
			s.objects[payload.ID] = obj
			s.observeNumericID(payload.ID)
		case kmipStateRevokedEventType, kmipStateDestroyedEventType, kmipStateActivatedEventType:
			var payload kmipStateEvent
			if err := json.Unmarshal(ev.Data, &payload); err != nil {
				return fmt.Errorf("kmip: replay lifecycle state: %w", err)
			}
			obj := s.objects[payload.ID]
			if obj == nil {
				return fmt.Errorf("kmip: replay lifecycle references unknown object %q", payload.ID)
			}
			replayLifecycle(obj, ev.Type, payload.State, ev.Time)
		case kmipStateAttributesEventType:
			var payload kmipAttributesEvent
			if err := json.Unmarshal(ev.Data, &payload); err != nil {
				return fmt.Errorf("kmip: replay attributes: %w", err)
			}
			obj := s.objects[payload.ID]
			if obj == nil {
				return fmt.Errorf("kmip: replay attributes reference unknown object %q", payload.ID)
			}
			applyAttributes(obj, payload)
			obj.LastChange = ev.Time.UTC()
		default:
			// Audit and other subsystem events advance the stream without
			// changing the object on which a pending write was decided.
			objectChanged = false
		}
		if objectChanged {
			s.applied++
		}
		if ev.Sequence > s.through {
			s.through = ev.Sequence
		}
		return nil
	})
}

func (s *Server) stateAAD(id string, version int) []byte {
	return []byte("trstctl.kmip.state.v1|" + s.tenantID + "|" + id + "|" + strconv.Itoa(version))
}

func (s *Server) observeNumericID(id string) {
	raw, ok := strings.CutPrefix(id, "kmip-")
	if !ok {
		return
	}
	n, err := strconv.Atoi(raw)
	if err == nil && n > s.n {
		s.n = n
	}
}
