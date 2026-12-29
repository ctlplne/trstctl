// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// CycloneDXSupplement is what the CycloneDX export carries beside the CBOM
// inventory (Q3-L2): the certificates the certificate inventory holds for
// the inventory's certificate keys, joined by fingerprint, and the newest
// finding of each ref that host agents and observers reported — private keys
// in keystores and key files, crypto libraries, and observed TLS and SSH
// handshakes — each class at most store.MaxCBOMExportFindingsPerKind.
func (s *cbomService) CycloneDXSupplement(ctx context.Context, tenantID string, assets []cbom.CycloneDXAsset) (cbom.CycloneDXSupplement, error) {
	out := cbom.CycloneDXSupplement{CutAt: map[string]int{}}
	certificates, err := s.exportCertificates(ctx, tenantID, assets)
	if err != nil {
		return cbom.CycloneDXSupplement{}, err
	}
	out.Certificates = certificates

	keys, more, err := s.store.LatestDiscoveryFindingsOfKind(ctx, tenantID, "private_key", store.MaxCBOMExportFindingsPerKind)
	if err != nil {
		return cbom.CycloneDXSupplement{}, err
	}
	if more {
		out.CutAt["host_keys"] = store.MaxCBOMExportFindingsPerKind
	}
	for _, f := range keys {
		out.Keys = append(out.Keys, exportedKey(f))
	}

	libraries, more, err := s.store.LatestDiscoveryFindingsOfKind(ctx, tenantID, "crypto_library", store.MaxCBOMExportFindingsPerKind)
	if err != nil {
		return cbom.CycloneDXSupplement{}, err
	}
	if more {
		out.CutAt["libraries"] = store.MaxCBOMExportFindingsPerKind
	}
	for _, f := range libraries {
		out.Libraries = append(out.Libraries, exportedLibrary(f))
	}

	for _, kind := range []string{"tls_handshake", "ssh_kex", "tls_session"} {
		observed, more, err := s.store.LatestDiscoveryFindingsOfKind(ctx, tenantID, kind, store.MaxCBOMExportFindingsPerKind)
		if err != nil {
			return cbom.CycloneDXSupplement{}, err
		}
		if more {
			out.CutAt[kind] = store.MaxCBOMExportFindingsPerKind
		}
		for _, f := range observed {
			observation := exportObservation(kind, f)
			observation.Facts = findingFacts(f)
			out.Observations = append(out.Observations, observation)
		}
	}
	return out, nil
}

// ExportCertificates is the certificate records of one page of the inventory.
func (s *cbomService) ExportCertificates(ctx context.Context, tenantID string, assets []cbom.CycloneDXAsset) ([]cbom.CycloneDXCertificate, error) {
	return s.exportCertificates(ctx, tenantID, assets)
}

// ExportFindingPages passes every key, library and handshake that agents and
// observers reported to emit, a page at a time and without the export's bound.
func (s *cbomService) ExportFindingPages(ctx context.Context, tenantID string, size int, emit func(cbom.CycloneDXSupplement) error) error {
	var page cbom.CycloneDXSupplement
	held := 0
	flush := func(always bool) error {
		if held == 0 || (!always && held < size) {
			return nil
		}
		err := emit(page)
		page, held = cbom.CycloneDXSupplement{}, 0
		return err
	}
	for _, kind := range []string{"private_key", "crypto_library", "tls_handshake", "ssh_kex", "tls_session"} {
		if err := s.store.EachLatestDiscoveryFindingOfKind(ctx, tenantID, kind, func(f store.DiscoveryFinding) error {
			switch kind {
			case "private_key":
				page.Keys = append(page.Keys, exportedKey(f))
			case "crypto_library":
				page.Libraries = append(page.Libraries, exportedLibrary(f))
			default:
				observation := exportObservation(kind, f)
				observation.Facts = findingFacts(f)
				page.Observations = append(page.Observations, observation)
			}
			held++
			return flush(false)
		}); err != nil {
			return err
		}
	}
	return flush(true)
}

func exportedKey(f store.DiscoveryFinding) cbom.CycloneDXKeyMaterial {
	key := exportKeyMaterial(f)
	key.Facts = findingFacts(f)
	return key
}

func exportedLibrary(f store.DiscoveryFinding) cbom.CycloneDXLibrary {
	meta := findingMetadata(f.Metadata)
	return cbom.CycloneDXLibrary{ID: f.ID, Name: meta["library"], Version: meta["library_version"],
		Location: f.Ref, PQHybrid: meta["pq_hybrid_x25519mlkem768"], Facts: findingFacts(f)}
}

// exportCertificates joins the inventory's certificate keys to the
// certificate inventory by fingerprint: one certificate per fingerprint, its
// public key links to an observed asset when one exists. Retained inventory
// supplies the fallback for certificates that have never been seen at an endpoint.
func (s *cbomService) exportCertificates(ctx context.Context, tenantID string, assets []cbom.CycloneDXAsset) ([]cbom.CycloneDXCertificate, error) {
	sorted := append([]cbom.CycloneDXAsset(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].FromCertificateInventory != sorted[j].FromCertificateInventory {
			return !sorted[i].FromCertificateInventory
		}
		return sorted[i].ID < sorted[j].ID
	})
	byFingerprint := map[string]*cbom.CycloneDXCertificate{}
	var fingerprints []string
	for _, a := range sorted {
		if a.CertificateFingerprint == "" {
			continue
		}
		c, ok := byFingerprint[a.CertificateFingerprint]
		if !ok {
			c = &cbom.CycloneDXCertificate{Fingerprint: a.CertificateFingerprint}
			byFingerprint[a.CertificateFingerprint] = c
			fingerprints = append(fingerprints, a.CertificateFingerprint)
		}
		c.KeyRefs = append(c.KeyRefs, a.ID)
		if !slices.Contains(c.Locations, a.Location) {
			c.Locations = append(c.Locations, a.Location)
		}
	}
	held, err := s.store.CertificatesByFingerprints(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, fmt.Errorf("server: certificates for the CBOM export: %w", err)
	}
	owners, err := s.ownersOf(ctx, tenantID, held)
	if err != nil {
		return nil, err
	}
	places, keyPlaces, err := s.certificatePlacesForExport(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	out := make([]cbom.CycloneDXCertificate, 0, len(held))
	for _, fp := range fingerprints {
		row, ok := held[fp]
		if !ok {
			continue // a key whose certificate the inventory does not hold stays a key
		}
		c := *byFingerprint[fp]
		c.Subject, c.Issuer, c.Serial = row.Subject, row.Issuer, row.Serial
		if row.NotBefore != nil {
			c.NotBefore = *row.NotBefore
		}
		if row.NotAfter != nil {
			c.NotAfter = *row.NotAfter
		}
		c.Facts = certificateFacts(row, owners)
		c.KeyPlaces = keyPlaces[fp]
		for _, place := range places[fp] {
			if !slices.Contains(c.Locations, place) {
				c.Locations = append(c.Locations, place)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// certificatePlacesForExport names the units that hold each certificate and, for one
// whose private key was copied, every destination that the key is at: where it was made
// and where a copy went.
func (s *cbomService) certificatePlacesForExport(ctx context.Context, tenantID string, fingerprints []string) (held, keys map[string][]string, err error) {
	held, keys = map[string][]string{}, map[string][]string{}
	holders, err := s.store.CertificateHolders(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, nil, fmt.Errorf("server: places for the CBOM export: %w", err)
	}
	for _, h := range holders {
		held[h.Fingerprint] = append(held[h.Fingerprint], "destination "+h.Destination+", "+h.Unit)
	}
	copies, err := s.store.CertificateKeyCopies(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, nil, fmt.Errorf("server: key copies for the CBOM export: %w", err)
	}
	for _, c := range copies {
		if len(keys[c.Fingerprint]) == 0 {
			made, err := s.store.OrderedRolloutRunKeyHome(ctx, tenantID, c.RunID)
			if err != nil {
				return nil, nil, fmt.Errorf("server: key home for the CBOM export: %w", err)
			}
			keys[c.Fingerprint] = []string{"destination " + made + " (made here)"}
		}
		if place := "destination " + c.Destination + " (copy)"; !slices.Contains(keys[c.Fingerprint], place) {
			keys[c.Fingerprint] = append(keys[c.Fingerprint], place)
		}
	}
	return held, keys, nil
}

func (s *cbomService) ownersOf(ctx context.Context, tenantID string, held map[string]store.Certificate) (map[string]store.Owner, error) {
	owned := false
	for _, c := range held {
		owned = owned || c.OwnerID != nil
	}
	out := map[string]store.Owner{}
	if !owned {
		return out, nil
	}
	owners, err := s.store.ListOwners(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("server: owners for the CBOM export: %w", err)
	}
	for _, o := range owners {
		out[o.ID] = o
	}
	return out, nil
}

// certificateFacts is what the certificate inventory holds beside the certificate
// itself. A certificate that nothing has observed carries no last-observed time.
func certificateFacts(row store.Certificate, owners map[string]store.Owner) cbom.AssetFacts {
	facts := cbom.AssetFacts{FirstSeen: row.CreatedAt, ObservedBy: row.ObservedBy, Status: row.Status, Evidence: cbom.EvidenceRecorded}
	if row.LastSeenAt != nil {
		facts.LastObserved, facts.Evidence = *row.LastSeenAt, cbom.EvidenceObserved
	}
	if len(row.CertificateDER) > 0 {
		if info, err := certinfo.InspectDER(row.CertificateDER); err == nil {
			facts.PublicKeyHash = info.SPKISHA256
		}
	}
	if row.OwnerID != nil {
		if o, ok := owners[*row.OwnerID]; ok {
			facts.Owner, facts.Application, facts.BusinessUnit, facts.Environment = o.Name, o.ApplicationID, o.BusinessUnit, o.Environment
		}
	}
	return facts
}

func findingFacts(f store.DiscoveryFinding) cbom.AssetFacts {
	return cbom.AssetFacts{LastObserved: f.DiscoveredAt, Evidence: cbom.EvidenceObserved}
}

var trailingKeyBits = regexp.MustCompile(`(\d{3,5})$`)

// exportKeyMaterial maps a private_key finding (a keystore entry or a key
// file) to related crypto material: its container format, algorithm and
// size, never key bytes.
func exportKeyMaterial(f store.DiscoveryFinding) cbom.CycloneDXKeyMaterial {
	meta := findingMetadata(f.Metadata)
	k := cbom.CycloneDXKeyMaterial{ID: f.ID, Location: f.Ref, Format: meta["key_format"], Algorithm: meta["key_algorithm"],
		Fingerprint: f.Fingerprint, Encrypted: meta["encrypted"] == "true", Weak: meta["key_strength"] == "weak"}
	if bits, err := strconv.Atoi(meta["key_size_bits"]); err == nil && bits > 0 {
		k.KeyBits = bits
	} else if m := trailingKeyBits.FindStringSubmatch(k.Algorithm); m != nil {
		k.KeyBits, _ = strconv.Atoi(m[1])
	}
	if reason := meta["key_weak_reason"]; reason != "" {
		k.Reasons = strings.Split(reason, "; ")
	}
	// X2-L2: a keystore of secret keys only is reported once, as the store.
	k.Secret = meta["keystore_secret_keys"] != "" && f.Fingerprint == "" && (k.Algorithm == "" || k.Algorithm == "unknown") &&
		meta["keystore_state"] == "read"
	return k
}

// exportObservation maps an observer finding to a handshake: the network
// observer's TLS and SSH handshakes at a server, and the host session
// observer's TLS sessions of a process.
func exportObservation(kind string, f store.DiscoveryFinding) cbom.CycloneDXObservation {
	meta := findingMetadata(f.Metadata)
	o := cbom.CycloneDXObservation{ID: f.ID, Observer: "network-observer", Location: f.Ref, Protocol: "tls",
		Version: meta["tls_version"], CipherSuite: meta["cipher_suite"], Group: meta["group"], PQHybrid: meta["pq_hybrid"] == "true"}
	switch kind {
	case "ssh_kex":
		o.Protocol, o.Version, o.CipherSuite, o.Group = "ssh", "", meta["ssh_cipher"], meta["kex_algorithm"]
	case "tls_session":
		o.Observer = "tls-session-observer"
	}
	if server := meta["server"]; server != "" {
		o.Location = server
	}
	return o
}

// findingMetadata reads a finding's metadata as strings; a value that is not
// a string is rendered as its JSON text.
func findingMetadata(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return out
	}
	for k, v := range values {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out[k] = s
			continue
		}
		out[k] = string(v)
	}
	return out
}
