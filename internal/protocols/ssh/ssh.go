// SPDX-License-Identifier: BUSL-1.1

// Package ssh implements the SSH certificate authority (S13.1, F43): it signs
// short-lived OpenSSH host and user certificates — a first-class credential type
// distinct from X.509 — with principals, validity windows, and critical
// options/extensions, and maintains a key-revocation list (KRL).
//
// The SSH CA is chainless and is another implementation behind the
// internal/crypto boundary (AN-3), not a parallel crypto stack: signing routes
// through crypto.SignSSHCertificate and the CA key is a DigestSigner that can live
// in the isolated signer (AN-4) and be HSM-backed (AN-8). Issuance is
// profile-governed, audited (AN-2), and bulkheaded (AN-7).
package ssh

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
)

// ErrAuditUnavailable means a certificate was signed but withheld because its
// sole issuance audit event could not be appended. Callers may retry after
// restoring the event log; no certificate bytes are returned to the caller.
var ErrAuditUnavailable = errors.New("ssh: issuance audit append unavailable")

var errSSHWorkerFailed = errors.New("ssh: issuance worker failed")

// Profile governs SSH issuance.
type Profile struct {
	Name              string
	MaxTTL            time.Duration
	AllowUserCerts    bool
	AllowHostCerts    bool
	DefaultExtensions map[string]string // e.g. permit-pty, permit-port-forwarding
}

// IssueRequest is a request to issue an SSH certificate.
type IssueRequest struct {
	SubjectPublicKey []byte // the subject's SSH public key (authorized_keys form)
	KeyID            string
	Principals       []string
	TTL              time.Duration
	CriticalOptions  map[string]string // e.g. force-command, source-address
	Extensions       map[string]string
}

// Issued is the result of an SSH issuance.
type Issued struct {
	Certificate []byte // authorized_keys form
	Serial      uint64
	KeyID       string
	ValidBefore time.Time
}

// Config configures the SSH CA.
type Config struct {
	TenantID string
	Signer   crypto.DigestSigner // the SSH CA key (HSM-backed where configured)
	Pool     *bulkhead.Pool
	Audit    auditsink.Auditor
	KRL      *KRL
	Clock    func() time.Time
}

// CA is the SSH certificate authority.
type CA struct {
	cfg    Config
	mu     sync.Mutex
	serial uint64
}

// New validates configuration and constructs a CA.
func New(cfg Config) (*CA, error) {
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("ssh: TenantID required (AN-1)")
	}
	if cfg.Signer == nil {
		return nil, fmt.Errorf("ssh: CA Signer required")
	}
	if cfg.Audit == nil {
		cfg.Audit = auditsink.Nop{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	seed, err := randomSerialSeed()
	if err != nil {
		return nil, err
	}
	return &CA{cfg: cfg, serial: seed}, nil
}

// randomSerialSeed picks the starting point for this CA's certificate serials,
// mirroring internal/tsa's fix for the same defect (AUD-201 follow-up C2/V20).
//
// The counter used to start at zero, in memory, persisted nowhere — so every
// process restart reissued serials 1, 2, 3. Revocation is SERIAL-based and the
// distributed KRL outlives the process: after a restart a fresh certificate
// could take a serial already revoked in a host-held KRL (born revoked), and a
// revoke-by-serial issued after a restart killed a certificate from the
// previous run.
//
// Seeding randomly and then incrementing keeps serials monotonic within a run
// while making cross-restart collisions negligible (48 random bits; the top 16
// are cleared so a serial survives JSON number round-trips exactly, matching
// the TSA's bound).
func randomSerialSeed() (uint64, error) {
	b, err := crypto.RandomBytes(8)
	if err != nil {
		return 0, fmt.Errorf("ssh: seed certificate serial: %w", err)
	}
	return binary.BigEndian.Uint64(b) >> 16, nil
}

// AuthorityKey returns the CA's SSH public key (authorized_keys form), for use in
// sshd's TrustedUserCAKeys and @cert-authority known_hosts lines.
func (ca *CA) AuthorityKey() ([]byte, error) {
	return crypto.SSHPublicKeyFromSigner(ca.cfg.Signer)
}

// SignKRL appends the CA's signature to a revocation list, so a host that pins
// the CA key can tell who made the list it holds.
func (ca *CA) SignKRL(krl []byte) ([]byte, error) { return crypto.SignSSHKRL(ca.cfg.Signer, krl) }

// IssueUserCert signs an SSH user certificate under the profile.
func (ca *CA) IssueUserCert(ctx context.Context, profile Profile, req IssueRequest) (Issued, error) {
	if !profile.AllowUserCerts {
		return Issued{}, fmt.Errorf("ssh: profile %q does not allow user certificates", profile.Name)
	}
	return ca.issue(ctx, profile, req, crypto.SSHUserCert)
}

// IssueHostCert signs an SSH host certificate under the profile.
func (ca *CA) IssueHostCert(ctx context.Context, profile Profile, req IssueRequest) (Issued, error) {
	if !profile.AllowHostCerts {
		return Issued{}, fmt.Errorf("ssh: profile %q does not allow host certificates", profile.Name)
	}
	return ca.issue(ctx, profile, req, crypto.SSHHostCert)
}

func (ca *CA) issue(ctx context.Context, profile Profile, req IssueRequest, certType uint32) (Issued, error) {
	if len(req.Principals) == 0 {
		return Issued{}, fmt.Errorf("ssh: at least one principal is required")
	}
	ttl := req.TTL
	if ttl <= 0 {
		return Issued{}, fmt.Errorf("ssh: TTL required")
	}
	if profile.MaxTTL > 0 && ttl > profile.MaxTTL {
		return Issued{}, fmt.Errorf("ssh: TTL %s exceeds profile max %s", ttl, profile.MaxTTL)
	}

	var out Issued
	err := ca.run(ctx, func() error {
		now := ca.cfg.Clock()
		ca.mu.Lock()
		ca.serial++
		serial := ca.serial
		ca.mu.Unlock()

		ext := map[string]string{}
		for k, v := range profile.DefaultExtensions {
			ext[k] = v
		}
		for k, v := range req.Extensions {
			ext[k] = v
		}
		validAfter, validBefore := now.Add(-time.Minute), now.Add(ttl)
		certB, err := crypto.SignSSHCertificate(ca.cfg.Signer, crypto.SSHCertParams{
			SubjectPublicKey: req.SubjectPublicKey,
			KeyID:            req.KeyID,
			Principals:       req.Principals,
			CertType:         certType,
			ValidAfter:       validAfter,
			ValidBefore:      validBefore,
			CriticalOptions:  req.CriticalOptions,
			Extensions:       ext,
			Serial:           serial,
		})
		if err != nil {
			return err
		}
		out = Issued{Certificate: certB, Serial: serial, KeyID: req.KeyID, ValidBefore: validBefore}
		kind := "user"
		if certType == crypto.SSHHostCert {
			kind = "host"
		}
		// json.Marshal, not Sprintf: KeyID is client-supplied. Go's %q emits Go
		// string syntax, not JSON — a KeyID carrying a control byte or invalid
		// UTF-8 renders as \x1b or \xff, which no JSON parser accepts, so the
		// audit record for that issuance becomes unreadable.
		// principals stays the count earlier events carried; principal_names and
		// the validity window say which logins the certificate grants and when,
		// so the record answers "who could log in as root, until when" (RV-08f).
		// The event actor is attached by the event log from ctx.
		payload, marshalErr := json.Marshal(struct {
			Type           string   `json:"type"`
			KeyID          string   `json:"key_id"`
			Serial         uint64   `json:"serial"`
			Principals     int      `json:"principals"`
			PrincipalNames []string `json:"principal_names"`
			ValidAfter     string   `json:"valid_after"`
			ValidBefore    string   `json:"valid_before"`
			Profile        string   `json:"profile"`
		}{
			Type: kind, KeyID: req.KeyID, Serial: serial, Principals: len(req.Principals),
			PrincipalNames: append([]string{}, req.Principals...),
			ValidAfter:     validAfter.UTC().Format(time.RFC3339),
			ValidBefore:    validBefore.UTC().Format(time.RFC3339),
			Profile:        profile.Name,
		})
		if marshalErr != nil {
			return fmt.Errorf("%w: %w", ErrAuditUnavailable, marshalErr)
		}
		if err := auditsink.Emit(ctx, ca.cfg.Audit, nil, "ssh.cert.issued", ca.cfg.TenantID, payload); err != nil {
			return fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return Issued{}, err
	}
	return out, nil
}

func (ca *CA) run(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	runTask := func() (err error) {
		defer func() {
			if recover() != nil {
				err = errSSHWorkerFailed
			}
		}()
		return fn()
	}
	if ca.cfg.Pool == nil {
		return runTask()
	}
	errc := make(chan error, 1)
	if err := ca.cfg.Pool.Submit(func() { errc <- runTask() }); err != nil {
		return err
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		select {
		case err := <-errc:
			return err
		default:
			return ctx.Err()
		}
	}
}

// KRL is an SSH key-revocation list: a distributable registry of revoked
// certificate serials and key IDs that sshd consults to reject revoked certs.
//
// A list adopted from a predecessor control plane (A110) can also carry serial
// ranges, explicitly revoked public keys, and revoked key hashes: a host keeps
// a list only while its replacement still revokes everything it does, so the
// replacement carries them exactly.
type KRL struct {
	mu      sync.Mutex
	serials map[uint64]bool
	keyIDs  map[string]bool
	ranges  []serialRange // sorted, merged, disjoint
	keys    map[string]bool
	sha1    map[string]bool
	sha256  map[string]bool
	// scoped holds certificate revocations adopted for one named CA, by that
	// CA's SSH wire-format public key. A predecessor that revoked a serial
	// under its own CA revoked nothing under any other (C0463).
	scoped map[string]*scopedRevocations
}

type serialRange struct{ lo, hi uint64 }

// scopedRevocations is what a list revokes under one CA.
type scopedRevocations struct {
	ranges []serialRange // sorted, merged, disjoint
	keyIDs map[string]bool
}

// covers reports whether the scope revokes every serial in r.
func (s *scopedRevocations) covers(r serialRange) bool {
	for _, have := range s.ranges {
		if have.lo <= r.lo && have.hi >= r.hi {
			return true
		}
	}
	return false
}

// NewKRL constructs an empty KRL.
func NewKRL() *KRL {
	return &KRL{serials: map[uint64]bool{}, keyIDs: map[string]bool{},
		keys: map[string]bool{}, sha1: map[string]bool{}, sha256: map[string]bool{},
		scoped: map[string]*scopedRevocations{}}
}

// Clone returns an independent copy.
func (k *KRL) Clone() *KRL {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := NewKRL()
	for serial := range k.serials {
		out.serials[serial] = true
	}
	for id := range k.keyIDs {
		out.keyIDs[id] = true
	}
	out.ranges = append([]serialRange(nil), k.ranges...)
	for _, pair := range []struct{ from, to map[string]bool }{{k.keys, out.keys}, {k.sha1, out.sha1}, {k.sha256, out.sha256}} {
		for blob := range pair.from {
			pair.to[blob] = true
		}
	}
	for ca, scope := range k.scoped {
		copied := &scopedRevocations{ranges: append([]serialRange(nil), scope.ranges...), keyIDs: make(map[string]bool, len(scope.keyIDs))}
		for id := range scope.keyIDs {
			copied.keyIDs[id] = true
		}
		out.scoped[ca] = copied
	}
	return out
}

// Merge adds everything other revokes to this list, each certificate
// revocation under the CA it was written for.
func (k *KRL) Merge(other *KRL) {
	from := other.Clone()
	k.mu.Lock()
	defer k.mu.Unlock()
	for serial := range from.serials {
		k.serials[serial] = true
	}
	for id := range from.keyIDs {
		k.keyIDs[id] = true
	}
	k.ranges = mergeSerialRanges(append(k.ranges, from.ranges...))
	for _, pair := range []struct{ from, to map[string]bool }{{from.keys, k.keys}, {from.sha1, k.sha1}, {from.sha256, k.sha256}} {
		for blob := range pair.from {
			pair.to[blob] = true
		}
	}
	for ca, scope := range from.scoped {
		into := k.scope([]byte(ca))
		into.ranges = mergeSerialRanges(append(into.ranges, scope.ranges...))
		for id := range scope.keyIDs {
			into.keyIDs[id] = true
		}
	}
}

// ContainsAll reports whether this list still denies every entry in older.
// A history rewrite may replace the event stream, but it must never make a
// certificate that an already distributed KRL denied usable again.
func (k *KRL) ContainsAll(older *KRL) bool {
	current, previous := k.Clone(), older.Clone()
	for serial := range previous.serials {
		if !current.serials[serial] && !current.inRange(serial) {
			return false
		}
	}
	for id := range previous.keyIDs {
		if !current.keyIDs[id] {
			return false
		}
	}
	for _, oldRange := range previous.ranges {
		covered := false
		for _, newRange := range current.ranges {
			if newRange.lo <= oldRange.lo && newRange.hi >= oldRange.hi {
				covered = true
				break
			}
		}
		if !covered && (oldRange.lo != oldRange.hi || !current.serials[oldRange.lo]) {
			return false
		}
	}
	for _, pair := range []struct{ old, now map[string]bool }{
		{previous.keys, current.keys}, {previous.sha1, current.sha1}, {previous.sha256, current.sha256},
	} {
		for value := range pair.old {
			if !pair.now[value] {
				return false
			}
		}
	}
	// A revocation under one CA is kept by the same revocation under that CA
	// or under any CA.
	for ca, old := range previous.scoped {
		now := current.scoped[ca]
		for _, r := range old.ranges {
			covered := now != nil && now.covers(r)
			for _, any := range current.ranges {
				covered = covered || (any.lo <= r.lo && any.hi >= r.hi)
			}
			if !covered {
				return false
			}
		}
		for id := range old.keyIDs {
			if !current.keyIDs[id] && (now == nil || !now.keyIDs[id]) {
				return false
			}
		}
	}
	return true
}

// RevokeSerialRanges revokes every serial in each inclusive [lo, hi] pair.
// Serial zero names no certificate, so a pair starting at zero or inverted is
// ignored; callers validate before recording.
func (k *KRL) RevokeSerialRanges(pairs [][2]uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, p := range pairs {
		if p[0] != 0 && p[0] <= p[1] {
			k.ranges = append(k.ranges, serialRange{p[0], p[1]})
		}
	}
	k.ranges = mergeSerialRanges(k.ranges)
}

func mergeSerialRanges(ranges []serialRange) []serialRange {
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].lo < ranges[j].lo })
	merged := ranges[:0]
	for _, r := range ranges {
		if n := len(merged); n > 0 && (r.lo <= merged[n-1].hi || (merged[n-1].hi != math.MaxUint64 && r.lo == merged[n-1].hi+1)) {
			if r.hi > merged[n-1].hi {
				merged[n-1].hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// scope returns the revocations under one CA, creating them. Caller holds mu.
func (k *KRL) scope(caKey []byte) *scopedRevocations {
	scope := k.scoped[string(caKey)]
	if scope == nil {
		scope = &scopedRevocations{keyIDs: map[string]bool{}}
		k.scoped[string(caKey)] = scope
	}
	return scope
}

// RevokeSerialRangesForCA revokes every serial in each inclusive [lo, hi] pair
// for certificates the CA with this SSH wire-format public key signed, and
// for no other CA's. An empty key means any CA.
func (k *KRL) RevokeSerialRangesForCA(caKey []byte, pairs [][2]uint64) {
	if len(caKey) == 0 {
		k.RevokeSerialRanges(pairs)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	scope := k.scope(caKey)
	for _, p := range pairs {
		if p[0] != 0 && p[0] <= p[1] {
			scope.ranges = append(scope.ranges, serialRange{p[0], p[1]})
		}
	}
	scope.ranges = mergeSerialRanges(scope.ranges)
}

// RevokeKeyIDForCA revokes the certificates with this key ID that the CA with
// this SSH wire-format public key signed. An empty key means any CA.
func (k *KRL) RevokeKeyIDForCA(caKey []byte, keyID string) {
	if len(caKey) == 0 {
		k.RevokeKeyID(keyID)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.scope(caKey).keyIDs[keyID] = true
}

// RevokeKey revokes a public key outright, by its SSH wire-format blob.
func (k *KRL) RevokeKey(blob []byte) { k.revokeBlob(k.keys, blob) }

// RevokeKeySHA1 revokes the key whose SHA-1 hash this is.
func (k *KRL) RevokeKeySHA1(hash []byte) { k.revokeBlob(k.sha1, hash) }

// RevokeKeySHA256 revokes the key whose SHA-256 hash this is.
func (k *KRL) RevokeKeySHA256(hash []byte) { k.revokeBlob(k.sha256, hash) }

func (k *KRL) revokeBlob(into map[string]bool, blob []byte) {
	if len(blob) == 0 {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	into[string(blob)] = true
}

// Count is the number of distinct revocation entries: serials, key IDs, serial
// ranges, keys, and key hashes. It is not the number of affected certificates.
func (k *KRL) Count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := len(k.serials) + len(k.keyIDs) + len(k.ranges) + len(k.keys) + len(k.sha1) + len(k.sha256)
	for _, scope := range k.scoped {
		n += len(scope.ranges) + len(scope.keyIDs)
	}
	return n
}

// inRange reports whether serial is inside an adopted range. Caller holds mu.
func (k *KRL) inRange(serial uint64) bool {
	i := sort.Search(len(k.ranges), func(i int) bool { return k.ranges[i].hi >= serial })
	return i < len(k.ranges) && k.ranges[i].lo <= serial
}

// RevokeSerial revokes a certificate by serial.
//
// The KRL identifies certificates by SERIAL ALONE, and distributed KRLs
// outlive this process on every host that downloaded one. That only works if
// a serial never denotes two different certificates: the CA seeds its counter
// randomly per instance (randomSerialSeed) precisely so a restart cannot
// reissue a serial an old KRL already revokes, or leave an old certificate
// aliased by a new revocation.
func (k *KRL) RevokeSerial(serial uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.serials[serial] = true
}

// RevokeKeyID revokes all certificates with the given key id.
func (k *KRL) RevokeKeyID(keyID string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keyIDs[keyID] = true
}

// IsRevoked reports whether a certificate (by serial or key id) is revoked.
func (k *KRL) IsRevoked(serial uint64, keyID string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.serials[serial] || k.keyIDs[keyID] || (serial != 0 && k.inRange(serial))
}

// Snapshot is the distributable form of a KRL.
type Snapshot struct {
	Serials []uint64 `json:"serials"`
	KeyIDs  []string `json:"key_ids"`
}

// Distribute returns a snapshot of the KRL for distribution to hosts.
func (k *KRL) Distribute() Snapshot {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := Snapshot{}
	for serial := range k.serials {
		s.Serials = append(s.Serials, serial)
	}
	for id := range k.keyIDs {
		s.KeyIDs = append(s.KeyIDs, id)
	}
	return s
}

// OpenSSH KRL binary-format constants (from OpenSSH PROTOCOL.krl). The artifact
// produced by DistributeKRL is exactly what sshd's RevokedKeys directive and
// `ssh-keygen -Q -f` consume (INTEROP-009): a JSON snapshot cannot be loaded by
// stock OpenSSH, so SSH-cert revocation never reaches hosts without this encoding.
const (
	krlMagic         = "SSHKRL\n\x00" // 8-byte file magic
	krlFormatVersion = 1

	krlSectionCertificates      = 1 // top-level section: revocations by issuing CA
	krlSectionExplicitKey       = 2 // top-level section: revoked public key blobs
	krlSectionFingerprintSHA1   = 3 // top-level section: revoked key SHA-1 hashes
	krlSectionFingerprintSHA256 = 5 // top-level section: revoked key SHA-256 hashes

	krlSectionCertSerialList  = 0x20 // cert sub-section: explicit uint64 serial list
	krlSectionCertSerialRange = 0x21 // cert sub-section: one inclusive serial range
	krlSectionCertKeyID       = 0x23 // cert sub-section: list of revoked key-id strings
)

// DistributeKRL returns the KRL in the OpenSSH binary KRL format (PROTOCOL.krl), the
// artifact sshd's RevokedKeys consumes and `ssh-keygen -Qf <krl>` reads. krlVersion
// is the monotonic KRL version number a host uses to reject an older KRL; pass a
// counter that increases each time the revocation set changes.
//
// This control plane's own revocations are emitted under the "wildcard" CA (an
// empty ca_key string), so they apply to certificates from any issuing CA. What
// an adopted list revoked under one named CA follows in that CA's own section. Serials are written as an explicit serial list and key IDs as
// a key-id list; both sub-sections are omitted when empty.
func (k *KRL) DistributeKRL(krlVersion uint64) []byte {
	// Keep timestamp-free encodings stable for reset signatures and hashes.
	return k.DistributeKRLAt(krlVersion, time.Time{})
}

// DistributeKRLAt writes the generation time of a particular published version.
// A missing time means unspecified. Reading the same version must never change
// the file or its digest, even if another replica handles the download.
func (k *KRL) DistributeKRLAt(krlVersion uint64, generatedAt time.Time) []byte {
	k.mu.Lock()
	serials := make([]uint64, 0, len(k.serials))
	for s := range k.serials {
		// A serial an adopted range already revokes is listed once, in the range.
		if !k.inRange(s) {
			serials = append(serials, s)
		}
	}
	keyIDs := make([]string, 0, len(k.keyIDs))
	for id := range k.keyIDs {
		keyIDs = append(keyIDs, id)
	}
	ranges := append([]serialRange(nil), k.ranges...)
	keys, sha1s, sha256s := sortedBlobs(k.keys), sortedBlobs(k.sha1), sortedBlobs(k.sha256)
	type scopedSection struct {
		caKey  string
		ranges []serialRange
		keyIDs []string
	}
	scopedSections := make([]scopedSection, 0, len(k.scoped))
	for ca, scope := range k.scoped {
		section := scopedSection{caKey: ca, ranges: append([]serialRange(nil), scope.ranges...)}
		for id := range scope.keyIDs {
			section.keyIDs = append(section.keyIDs, id)
		}
		sort.Strings(section.keyIDs)
		if len(section.ranges)+len(section.keyIDs) > 0 {
			scopedSections = append(scopedSections, section)
		}
	}
	sort.Slice(scopedSections, func(i, j int) bool { return scopedSections[i].caKey < scopedSections[j].caKey })
	k.mu.Unlock()
	// Deterministic output (stable across runs) so the artifact is reproducible and
	// testable.
	sort.Slice(serials, func(i, j int) bool { return serials[i] < serials[j] })
	sort.Strings(keyIDs)

	// Build the KRL_SECTION_CERTIFICATES payload: ca_key(empty=wildcard), reserved,
	// then the cert sub-sections.
	var cert bytes.Buffer
	sshWriteString(&cert, nil) // ca_key = "" → applies to any CA (wildcard)
	sshWriteString(&cert, nil) // reserved

	if len(serials) > 0 {
		var serialList bytes.Buffer
		for _, s := range serials {
			sshWriteUint64(&serialList, s)
		}
		cert.WriteByte(krlSectionCertSerialList)
		sshWriteString(&cert, serialList.Bytes())
	}
	writeCertRangesAndKeyIDs(&cert, ranges, keyIDs)

	// Assemble the full KRL: magic, header, then the one certificates section.
	var out bytes.Buffer
	out.WriteString(krlMagic)
	sshWriteUint32(&out, krlFormatVersion)
	sshWriteUint64(&out, krlVersion)
	var generatedDate uint64
	if seconds := generatedAt.Unix(); seconds > 0 {
		generatedDate = uint64(seconds)
	}
	sshWriteUint64(&out, generatedDate)
	sshWriteUint64(&out, 0)                         // flags
	sshWriteString(&out, nil)                       // reserved
	sshWriteString(&out, []byte("trstctl SSH KRL")) // comment

	out.WriteByte(krlSectionCertificates)
	sshWriteString(&out, cert.Bytes())
	// One certificates section for each CA an adopted list named.
	for _, section := range scopedSections {
		var scoped bytes.Buffer
		sshWriteString(&scoped, []byte(section.caKey))
		sshWriteString(&scoped, nil) // reserved
		writeCertRangesAndKeyIDs(&scoped, section.ranges, section.keyIDs)
		out.WriteByte(krlSectionCertificates)
		sshWriteString(&out, scoped.Bytes())
	}
	for _, section := range []struct {
		kind  byte
		blobs [][]byte
	}{{krlSectionExplicitKey, keys}, {krlSectionFingerprintSHA1, sha1s}, {krlSectionFingerprintSHA256, sha256s}} {
		if len(section.blobs) == 0 {
			continue
		}
		var body bytes.Buffer
		for _, blob := range section.blobs {
			sshWriteString(&body, blob)
		}
		out.WriteByte(section.kind)
		sshWriteString(&out, body.Bytes())
	}

	return out.Bytes()
}

// writeCertRangesAndKeyIDs writes serial-range and key-ID sub-sections. Each
// range is its own sub-section: OpenSSH reads exactly one range from each.
func writeCertRangesAndKeyIDs(cert *bytes.Buffer, ranges []serialRange, keyIDs []string) {
	for _, r := range ranges {
		var rangeBody bytes.Buffer
		sshWriteUint64(&rangeBody, r.lo)
		sshWriteUint64(&rangeBody, r.hi)
		cert.WriteByte(krlSectionCertSerialRange)
		sshWriteString(cert, rangeBody.Bytes())
	}
	if len(keyIDs) > 0 {
		var keyIDList bytes.Buffer
		for _, id := range keyIDs {
			sshWriteString(&keyIDList, []byte(id))
		}
		cert.WriteByte(krlSectionCertKeyID)
		sshWriteString(cert, keyIDList.Bytes())
	}
}

func sortedBlobs(set map[string]bool) [][]byte {
	out := make([][]byte, 0, len(set))
	for blob := range set {
		out = append(out, []byte(blob))
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// SSH wire-format primitives (RFC 4251 §5): uint32/uint64 are big-endian; a string
// is a uint32 length followed by that many bytes. These encode the KRL framing and
// are pure serialization (no crypto), so they live here beside the KRL, not behind
// the crypto boundary.
func sshWriteUint32(b *bytes.Buffer, v uint32) {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], v)
	b.Write(p[:])
}

func sshWriteUint64(b *bytes.Buffer, v uint64) {
	var p [8]byte
	binary.BigEndian.PutUint64(p[:], v)
	b.Write(p[:])
}

func sshWriteString(b *bytes.Buffer, s []byte) {
	sshWriteUint32(b, uint32(len(s))) // #nosec G115 -- SSH wire string length, far under the uint32 bound for certificate fields (CWE-190)
	b.Write(s)
}
