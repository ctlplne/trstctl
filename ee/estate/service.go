// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const chunkFacts = 300

// Service does the work of the feature.
type Service struct {
	Store   *store.Store
	Log     *events.Log
	Crypto  tenantseal.Access
	Signer  api.PQCCampaignClosureSigner
	Ceiling []string
	// Mode answers the license at the moment of each act.
	Mode   func() license.Mode
	Logger *slog.Logger
	Now    func() time.Time
	// reading lets one export be read at a time.
	reading sync.Mutex
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) record(ctx context.Context, tenantID, eventType string, payload any) error {
	return record(ctx, s.Store, s.Log, tenantID, eventType, payload)
}

// writable refuses anything new once the license lapsed.
func (s *Service) writable() error {
	if s.Mode != nil && s.Mode() != license.ModeEnabled {
		return refuseAs(http.StatusForbidden, "The Enterprise license is not in force now. You can read, export and end what exists; renew the license to start something new.")
	}
	return nil
}

// Share is one agreement of this installation.
type Share struct {
	ID        string     `json:"id"`
	Center    string     `json:"center"`
	Reader    string     `json:"reader"`
	Data      []string   `json:"data"`
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Active    bool       `json:"active"`
	Card      *Card      `json:"card,omitempty"`
	// KeyFingerprint is what the card of this agreement carried, and
	// CurrentKeyFingerprint the signing key now, when it differs.
	KeyFingerprint        string `json:"key_fingerprint,omitempty"`
	CurrentKeyFingerprint string `json:"current_key_fingerprint,omitempty"`
	AgreedBy              string `json:"agreed_by,omitempty"`
	Fetches               int    `json:"fetches"`
	LastFetch             *Fetch `json:"last_fetch,omitempty"`
	// NeedsConfirmation says that the person who agreed could not agree today.
	// Nothing goes out until somebody who can confirms the agreement or ends it.
	NeedsConfirmation bool   `json:"needs_confirmation"`
	Why               string `json:"why,omitempty"`
}

// Shares lists this installation's agreements, newest first.
func (s *Service) Shares(ctx context.Context, tenantID string) ([]Share, error) {
	out := []Share{}
	var jwks []byte
	if s.Signer != nil {
		var err error
		if jwks, err = s.Signer.PublicJWKS(); err != nil {
			return nil, err
		}
	}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.share_id, s.center, s.reader, s.data, s.expires_at, s.created_at, s.ended_at, s.agreed_by,
				s.key_fingerprint, coalesce((SELECT sum(f.fetches) FROM estate_fetches f WHERE f.tenant_id = $1 AND f.share_id = s.share_id), 0)
			FROM estate_shares s WHERE s.tenant_id = $1 ORDER BY s.created_at DESC, s.share_id LIMIT 200`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sh Share
			if err := rows.Scan(&sh.ID, &sh.Center, &sh.Reader, &sh.Data, &sh.ExpiresAt, &sh.CreatedAt, &sh.EndedAt, &sh.AgreedBy,
				&sh.KeyFingerprint, &sh.Fetches); err != nil {
				return err
			}
			sh.Active = sh.EndedAt == nil && sh.ExpiresAt.After(s.now())
			if sh.Active && jwks != nil {
				sh.Card = &Card{Format: cardFormat, ShareID: sh.ID, Center: sh.Center, Data: sh.Data, ExpiresAt: sh.ExpiresAt,
					Fingerprint: Fingerprint(jwks), PublicJWKS: jwks}
				if current := Fingerprint(jwks); current != sh.KeyFingerprint {
					sh.CurrentKeyFingerprint = current
				}
			}
			out = append(out, sh)
		}
		return rows.Err()
	})
	if err != nil {
		return out, err
	}
	for i := range out {
		last, err := s.Fetches(ctx, tenantID, out[i].ID, 1)
		if err != nil {
			return nil, err
		}
		if len(last) > 0 {
			out[i].LastFetch = &last[0]
		}
	}
	return out, nil
}

// Fetch is one record of what left with an agreement's export: the same data
// taken again by the same reader on one day is counted in it.
type Fetch struct {
	Reader  string         `json:"reader"`
	FirstAt time.Time      `json:"first_at"`
	LastAt  time.Time      `json:"last_at"`
	Count   int            `json:"count"`
	Entries int            `json:"entries"`
	Parts   map[string]int `json:"parts"`
	Digest  string         `json:"digest"`
}

// Fetches lists what was taken with an agreement, newest first.
func (s *Service) Fetches(ctx context.Context, tenantID, shareID string, limit int) ([]Fetch, error) {
	out := []Fetch{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT reader, first_at, last_at, fetches, entries, parts, digest FROM estate_fetches
			WHERE tenant_id = $1 AND share_id = $2 ORDER BY last_at DESC, digest LIMIT $3`, tenantID, shareID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f Fetch
			if err := rows.Scan(&f.Reader, &f.FirstAt, &f.LastAt, &f.Count, &f.Entries, &f.Parts, &f.Digest); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// Rights answers what a person holds now.
type Rights func(ctx context.Context, subject string) (func(authz.Permission) bool, error)

// partRights is what a person must hold to agree to send a part.
func partRights(part string) []authz.Permission {
	switch part {
	case DataInventory:
		return []authz.Permission{authz.EstateManage, authz.RiskRead, authz.DiscoveryRead}
	case DataCertificates:
		return []authz.Permission{authz.CertsRead}
	case DataOwners:
		return []authz.Permission{authz.OwnersRead}
	}
	return []authz.Permission{authz.DiscoveryRead}
}

// Standing marks an agreement whose person no longer holds what it needs.
func (s *Service) Standing(ctx context.Context, sh *Share, rights Rights) error {
	if !sh.Active {
		return nil
	}
	can, err := rights(ctx, sh.AgreedBy)
	if err != nil {
		return err
	}
	for _, part := range sh.Data {
		for _, perm := range partRights(part) {
			if !can(perm) {
				sh.NeedsConfirmation = true
				sh.Why = sh.AgreedBy + " agreed to this and can no longer do so. Nothing goes out until an administrator confirms the agreement or ends it."
				return nil
			}
		}
	}
	return nil
}

// Confirm puts an agreement on the person who confirms it, who must hold what it
// needs.
func (s *Service) Confirm(ctx context.Context, tenantID, id string, holds func(part string) bool) (Share, error) {
	if err := s.writable(); err != nil {
		return Share{}, err
	}
	sh, err := s.share(ctx, tenantID, id)
	if err != nil {
		return sh, err
	}
	if !sh.Active {
		return sh, refuse("This agreement has ended. Make a new one.")
	}
	for _, part := range sh.Data {
		if !holds(part) {
			return sh, refuseAs(http.StatusForbidden, "Your own role does not let you read %s, so you cannot confirm sharing it. End the agreement, or ask somebody who can.", part)
		}
	}
	if err := s.record(ctx, tenantID, EventShareConfirmed, ShareConfirmed{ShareID: id}); err != nil {
		return sh, err
	}
	return s.share(ctx, tenantID, id)
}

func (s *Service) share(ctx context.Context, tenantID, id string) (Share, error) {
	all, err := s.Shares(ctx, tenantID)
	for _, sh := range all {
		if sh.ID == id {
			return sh, nil
		}
	}
	if err == nil {
		err = ErrNotFound
	}
	return Share{}, err
}

// ShareRequest is what an administrator agrees to.
type ShareRequest struct {
	Center    string    `json:"center"`
	Reader    string    `json:"reader"`
	Data      []string  `json:"data"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Allow records an agreement. holds says whether the person who agrees may read a
// part themselves: nobody shares what they cannot see.
func (s *Service) Allow(ctx context.Context, tenantID, id string, req ShareRequest, holds func(part string) bool) (Share, error) {
	if err := s.writable(); err != nil {
		return Share{}, err
	}
	if s.Signer == nil {
		return Share{}, refuse("This installation has no signing key for exports. Start it with its signer and try again.")
	}
	req.Center, req.Reader = strings.TrimSpace(req.Center), strings.TrimSpace(req.Reader)
	if req.Center == "" || len(req.Center) > 100 || req.Reader == "" || len(req.Reader) > 200 {
		return Share{}, refuse("Name the center (at most 100 characters) and the reader that fetches for it.")
	}
	data := []string{DataInventory}
	for _, part := range req.Data {
		if !slices.Contains(allData, part) {
			return Share{}, refuse("Choose data from: %s.", strings.Join(allData, ", "))
		}
		data = append(data, part)
	}
	sort.Strings(data)
	data = slices.Compact(data)
	if slices.Contains(data, DataOwners) && !slices.Contains(data, DataCertificates) {
		return Share{}, refuse("Owners are recorded on certificates. Share certificates too, or leave owners out.")
	}
	for _, part := range data {
		if !holds(part) {
			return Share{}, refuse("Your own role does not let you read %s, so you cannot share it.", part)
		}
	}
	if !req.ExpiresAt.After(s.now()) || req.ExpiresAt.After(s.now().AddDate(5, 0, 0)) {
		return Share{}, refuse("Set the end of the agreement in the future, at most five years ahead.")
	}
	jwks, err := s.Signer.PublicJWKS()
	if err != nil {
		return Share{}, err
	}
	if err := s.record(ctx, tenantID, EventShareAllowed, ShareAllowed{ShareID: id, Center: req.Center, Reader: req.Reader,
		Data: data, ExpiresAt: req.ExpiresAt.UTC(), KeyFingerprint: Fingerprint(jwks)}); err != nil {
		return Share{}, err
	}
	return s.share(ctx, tenantID, id)
}

// End stops an agreement at once. It needs no license.
func (s *Service) End(ctx context.Context, tenantID, id string) (Share, error) {
	sh, err := s.share(ctx, tenantID, id)
	if err != nil || sh.EndedAt != nil {
		return sh, err
	}
	if err := s.record(ctx, tenantID, EventShareEnded, ShareEnded{ShareID: id}); err != nil {
		return Share{}, err
	}
	return s.share(ctx, tenantID, id)
}

// Pages passes the free CBOM of an installation to emit, a page at a time.
type Pages func(ctx context.Context, tenantID string, content api.CBOMContent, emit func([]cbom.CycloneDXAssetJS) error) error

// Caller is who asks for an export.
type Caller struct {
	Subject string
	// Manages says that the caller administers the estate here, and so may save
	// the file to carry it.
	Manages bool
}

// ExportShare makes the signed export of an agreement and records what it takes
// before it is handed over.
func (s *Service) ExportShare(ctx context.Context, tenantID, id string, caller Caller, rights Rights, pages Pages) (Bundle, error) {
	var none Bundle
	sh, err := s.share(ctx, tenantID, id)
	if err != nil {
		return none, err
	}
	if !caller.Manages && sh.Reader != caller.Subject {
		return none, refuseAs(http.StatusForbidden, "This agreement is for another reader. Fetch it with the access key of %s, or as an administrator of the estate.", sh.Reader)
	}
	if !sh.Active {
		return none, refuseAs(http.StatusForbidden, "This agreement has ended. Nothing more goes out.")
	}
	if err := s.Standing(ctx, &sh, rights); err != nil {
		return none, err
	}
	if sh.NeedsConfirmation {
		return none, refuseAs(http.StatusForbidden, "%s", sh.Why)
	}
	if s.Signer == nil {
		return none, refuse("This installation has no signing key for exports. Start it with its signer and try again.")
	}
	packed, err := newPacker(sh.Data)
	if err != nil {
		return none, err
	}
	content := api.CBOMContent{Certificates: slices.Contains(sh.Data, DataCertificates), Owners: slices.Contains(sh.Data, DataOwners)}
	if err := pages(ctx, tenantID, content, packed.add); err != nil {
		return none, err
	}
	bundle, digest, err := packed.seal(s.Signer, bundleHeader{ShareID: sh.ID, Center: sh.Center, Data: sh.Data, TakenAt: s.now()})
	if err != nil {
		return none, err
	}
	if err := s.record(ctx, tenantID, EventShareFetched, ShareFetched{ShareID: sh.ID, Reader: caller.Subject, Digest: digest,
		Entries: packed.entries, Parts: packed.parts}); err != nil {
		return none, err
	}
	return bundle, nil
}

// RegisterRequest registers an installation from its card.
type RegisterRequest struct {
	Name            string `json:"name"`
	BusinessUnit    string `json:"business_unit"`
	Card            Card   `json:"card"`
	URL             string `json:"url,omitempty"`
	Token           bearer `json:"token,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	CAPEM           string `json:"ca_pem,omitempty"`
	// Fingerprint is the one that the person compared with the installation.
	Fingerprint string   `json:"fingerprint"`
	Egress      []string `json:"private_egress_cidrs,omitempty"`
}

func credentialAAD(tenantID, installationID string) []byte {
	return []byte("trstctl/estate/bearer/v1\x00" + tenantID + "\x00" + installationID)
}

// Register adds an installation. mayEgress says whether the person may send the
// control plane to private addresses.
func (s *Service) Register(ctx context.Context, tenantID, id string, req RegisterRequest, mayEgress bool) (Installation, error) {
	none := Installation{}
	if err := s.writable(); err != nil {
		return none, err
	}
	req.Name, req.BusinessUnit, req.URL = strings.TrimSpace(req.Name), strings.TrimSpace(req.BusinessUnit), strings.TrimRight(strings.TrimSpace(req.URL), "/")
	if req.Name == "" || len(req.Name) > 100 || req.BusinessUnit == "" || len(req.BusinessUnit) > 100 {
		return none, refuse("Give the installation a name and a business unit of at most 100 characters each.")
	}
	card := req.Card
	if _, err := uuid.Parse(card.ShareID); card.Format != cardFormat || err != nil || card.Center == "" {
		return none, refuse("This is not an installation card. Copy the whole card that the installation showed when it agreed to share.")
	}
	if _, err := jose.ParseJWKSet(card.PublicJWKS); err != nil {
		return none, refuse("The card carries no usable public key. Copy the whole card again.")
	}
	if fingerprint := Fingerprint(card.PublicJWKS); !strings.EqualFold(strings.TrimSpace(req.Fingerprint), fingerprint) {
		return none, refuse("The card's key fingerprint is %s. Ask the administrator of that installation to read theirs to you, by phone or another way, and give that fingerprint when you register.", fingerprint)
	}
	event := InstallationRegistered{InstallationID: id, Name: req.Name, BusinessUnit: req.BusinessUnit, Method: MethodFile,
		ShareID: card.ShareID, Center: card.Center, PublicJWKS: string(card.PublicJWKS), Data: card.Data}
	var sealed []byte
	if req.URL != "" {
		event.Method, event.URL, event.IntervalMinutes, event.CAPEM, event.Egress = MethodNetwork, req.URL, req.IntervalMinutes, req.CAPEM, req.Egress
		if event.IntervalMinutes == 0 {
			event.IntervalMinutes = 24 * 60
		}
		if event.IntervalMinutes < 5 || event.IntervalMinutes > 7*24*60 {
			return none, refuse("Collect every 5 minutes to 7 days.")
		}
		// Never this machine: the operator's ceiling excludes loopback for every tenant.
		if !strings.HasPrefix(req.URL, "https://") {
			return none, refuse("Use an https address.")
		}
		if len(req.Egress) > 0 && !mayEgress {
			return none, refuse("Reaching a private address needs the permission egress:private. Ask an administrator who has it.")
		}
		if len(req.Egress) > 0 {
			if _, err := netsec.PrivateEgressWithinCeiling(req.Egress, s.Ceiling); err != nil {
				return none, refuse("The private network is outside what the operator of this installation allows: %v.", err)
			}
		}
		if len(req.Token) == 0 {
			return none, refuse("Give the access key that the installation made for this center.")
		}
		if s.Crypto == nil {
			return none, refuse("This installation cannot keep an access key safely. Register it without an address and carry files instead.")
		}
		if err := s.Crypto.WithTenant(ctx, tenantID, func(c tenantseal.Cipher) error {
			var err error
			sealed, err = c.Seal(req.Token, credentialAAD(tenantID, id))
			return err
		}); err != nil {
			return none, err
		}
	} else if len(req.Token) > 0 {
		return none, refuse("An access key is only used with an address. Add the address or leave the key out.")
	}
	all, err := (Register{s.Store}).Installations(ctx, tenantID)
	if err != nil {
		return none, err
	}
	for _, i := range all {
		if i.ShareID == card.ShareID || strings.EqualFold(i.Name, req.Name) {
			return none, refuseAs(http.StatusConflict, "%s is already registered with this name or card. Remove it first to register again.", i.Name)
		}
	}
	if sealed != nil {
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO estate_credentials (tenant_id, installation_id, sealed) VALUES ($1, $2, $3)
				ON CONFLICT (tenant_id, installation_id) DO UPDATE SET sealed = EXCLUDED.sealed`, tenantID, id, sealed)
			return err
		}); err != nil {
			return none, err
		}
	}
	if err := s.record(ctx, tenantID, EventInstallationRegistered, event); err != nil {
		return none, err
	}
	return (Register{s.Store}).Installation(ctx, tenantID, id)
}

// Remove forgets an installation, its access key and what it sent. It needs no license.
func (s *Service) Remove(ctx context.Context, tenantID, id string) (Installation, error) {
	i, err := (Register{s.Store}).Installation(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM estate_credentials WHERE tenant_id = $1 AND installation_id = $2`, tenantID, id)
		return err
	}); err != nil {
		return i, err
	}
	if err := s.record(ctx, tenantID, EventInstallationRemoved, InstallationRef{InstallationID: id}); err != nil {
		return i, err
	}
	now := s.now()
	i.RemovedAt, i.Items = &now, 0
	return i, nil
}

// Imported says what an import changed.
type Imported struct {
	InstallationID string    `json:"installation_id"`
	DataTakenAt    time.Time `json:"data_taken_at"`
	Added          int       `json:"added"`
	Changed        int       `json:"changed"`
	Removed        int       `json:"removed"`
	Unchanged      bool      `json:"unchanged"`
}

// Import reads an export of a registered installation. Only what differs from
// what the center holds is recorded. An import that stops halfway changes
// nothing that anybody reads, and reading the same export again completes it.
func (s *Service) Import(ctx context.Context, tenantID, installationID string, bundle Bundle) (Imported, error) {
	return s.read(ctx, tenantID, installationID, bundle, nil)
}

// read is Import that says how far it is. One export is read at a time, so that
// the memory it takes is bounded.
func (s *Service) read(ctx context.Context, tenantID, installationID string, bundle Bundle, progress func(entries, toRecord, recorded int)) (Imported, error) {
	out := Imported{InstallationID: installationID}
	if err := s.writable(); err != nil {
		return out, err
	}
	i, err := (Register{s.Store}).Installation(ctx, tenantID, installationID)
	if err != nil {
		return out, err
	}
	if progress == nil {
		progress = func(int, int, int) {}
	}
	header, packed, err := verify(i, bundle, s.now())
	if err != nil {
		return out, err
	}
	out.DataTakenAt = header.TakenAt.UTC().Truncate(time.Microsecond)
	newest, err := s.newest(ctx, tenantID, i.ShareID)
	if err != nil {
		return out, err
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	incoming, gaps, err := facts(installationID, header, packed, func(entries int) { progress(entries, 0, 0) })
	if err != nil {
		return out, err
	}
	all := make([]string, 0, len(incoming))
	for key, f := range incoming {
		all = append(all, key+" "+f.Digest)
	}
	sort.Strings(all)
	digest := sha256Lines(all)
	if newest != nil && !out.DataTakenAt.After(*newest) {
		if out.DataTakenAt.Equal(*newest) && digest == i.Digest {
			out.Unchanged = true
			return out, nil
		}
		return out, older(out.DataTakenAt, *newest)
	}
	held := map[string]string{}
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT item_key, digest FROM estate_facts WHERE tenant_id = $1 AND installation_id = $2`, tenantID, installationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key, d string
			if err := rows.Scan(&key, &d); err != nil {
				return err
			}
			held[key] = d
		}
		return rows.Err()
	}); err != nil {
		return out, err
	}
	// Keys, not copies of the facts: the facts are held once.
	var changed, removed []string
	for key, f := range incoming {
		switch d, ok := held[key]; {
		case !ok:
			out.Added++
			changed = append(changed, key)
		case d != f.Digest:
			out.Changed++
			changed = append(changed, key)
		}
	}
	for key := range held {
		if _, ok := incoming[key]; !ok {
			removed = append(removed, key)
		}
	}
	sort.Strings(changed)
	sort.Strings(removed)
	out.Removed = len(removed)
	out.Unchanged = len(changed) == 0 && len(removed) == 0
	ref := ImportStarted{InstallationID: installationID, ImportID: uuid.NewString(), Base: i.Digest}
	if err := s.record(ctx, tenantID, EventImportStarted, ref); err != nil {
		return out, err
	}
	total, recorded := len(changed)+len(removed), 0
	progress(len(incoming), total, 0)
	for len(changed) > 0 || len(removed) > 0 {
		chunk := ImportChunk{InstallationID: installationID, ImportID: ref.ImportID, Facts: []Fact{}, Removed: []string{}}
		// A chunk stays well under what one event may weigh.
		for size := 0; len(changed) > 0 && len(chunk.Facts) < chunkFacts && size < 192<<10; changed = changed[1:] {
			f := incoming[changed[0]]
			raw, err := json.Marshal(f)
			if err != nil {
				return out, err
			}
			size += len(raw)
			chunk.Facts = append(chunk.Facts, f)
		}
		if n := min(len(removed), chunkFacts); len(chunk.Facts) == 0 && n > 0 {
			chunk.Removed, removed = removed[:n], removed[n:]
		}
		if err := s.record(ctx, tenantID, EventImportChunk, chunk); err != nil {
			return out, err
		}
		recorded += len(chunk.Facts) + len(chunk.Removed)
		progress(len(incoming), total, recorded)
	}
	if err := s.record(ctx, tenantID, EventImportCompleted, ImportCompleted{InstallationID: installationID, ImportID: ref.ImportID,
		TakenAt: out.DataTakenAt, Digest: digest, Missing: gaps}); err != nil {
		return out, err
	}
	var current string
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT digest FROM estate_installations WHERE tenant_id = $1 AND installation_id = $2`, tenantID, installationID).Scan(&current)
	}); err != nil {
		return out, err
	}
	if current != digest {
		return out, errors.New("estate: another import of this installation ran at the same time; import the newest export again")
	}
	return out, nil
}

func sha256Lines(lines []string) string { return crypto.SHA256Hex([]byte(strings.Join(lines, "\n"))) }

// bearer is an access key as it arrives: bytes, so that it can be wiped. An access
// key has no character that JSON escapes.
type bearer []byte

// UnmarshalJSON copies the characters between the quotes.
func (b *bearer) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || bytes.IndexByte(raw, '\\') >= 0 {
		return errors.New("the access key is not a key that this product makes")
	}
	*b = append(bearer(nil), raw[1:len(raw)-1]...)
	return nil
}

// newest is the date of the newest data that an agreement ever delivered, also
// before a removal and a new registration, so that an old file cannot bring back
// an old picture.
func (s *Service) newest(ctx context.Context, tenantID, shareID string) (*time.Time, error) {
	var newest *time.Time
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT max(taken_at) FROM estate_installations WHERE tenant_id = $1 AND share_id = $2`,
			tenantID, shareID).Scan(&newest)
	})
	return newest, err
}

func older(incoming, held time.Time) error {
	return refuseAs(http.StatusConflict, "This export is from %s, which is not newer than the data already received (%s). Make a new export.",
		incoming.Format(time.RFC3339), held.UTC().Format(time.RFC3339))
}

// Earlier is a registration that a card would follow.
type Earlier struct {
	Name        string `json:"name"`
	Fingerprint string `json:"key_fingerprint"`
	Removed     bool   `json:"removed"`
}

// CardPreview is what a person checks before they register a card.
type CardPreview struct {
	Center      string    `json:"center"`
	Data        []string  `json:"data"`
	ExpiresAt   time.Time `json:"expires_at"`
	Fingerprint string    `json:"key_fingerprint"`
	// Earlier lists registrations of the same agreement, with their keys.
	Earlier []Earlier `json:"earlier"`
}

// Preview computes the fingerprint of a card's keys and changes nothing.
func (s *Service) Preview(ctx context.Context, tenantID string, card Card) (CardPreview, error) {
	out := CardPreview{Center: card.Center, Data: nonNil(card.Data), ExpiresAt: card.ExpiresAt,
		Fingerprint: Fingerprint(card.PublicJWKS), Earlier: []Earlier{}}
	if _, err := uuid.Parse(card.ShareID); card.Format != cardFormat || err != nil || out.Fingerprint == "" {
		return out, refuse("This is not an installation card. Copy the whole card that the installation showed when it agreed to share.")
	}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name, public_jwks, removed_at IS NOT NULL FROM estate_installations
			WHERE tenant_id = $1 AND (share_id = $2 OR public_jwks = $3) ORDER BY registered_at DESC LIMIT 5`,
			tenantID, card.ShareID, string(card.PublicJWKS))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Earlier
			var jwks string
			if err := rows.Scan(&e.Name, &jwks, &e.Removed); err != nil {
				return err
			}
			e.Fingerprint = Fingerprint([]byte(jwks))
			out.Earlier = append(out.Earlier, e)
		}
		return rows.Err()
	})
	return out, err
}
