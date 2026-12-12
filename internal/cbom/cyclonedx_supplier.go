// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// Store only public, typed observations. A component's position, scoped by
// source and input digest, survives the rewrite from vendor refs to asset IDs.
type supplierIndex struct {
	positions    map[string]int
	dependencies map[string][]importDependency
}

func indexSupplier(flat []importComponent, dependencies []importDependency) supplierIndex {
	idx := supplierIndex{positions: map[string]int{}, dependencies: map[string][]importDependency{}}
	for i, c := range flat {
		if c.BOMRef != "" {
			idx.positions[c.BOMRef] = i + 1
		}
	}
	for _, d := range dependencies {
		if d.Ref != "" {
			idx.dependencies[d.Ref] = append(idx.dependencies[d.Ref], d)
		}
	}
	return idx
}

func supplierHash(hashes []importHash) string {
	for _, h := range hashes {
		content := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(h.Content), ":", ""))
		if strings.EqualFold(strings.TrimSpace(h.Alg), "SHA-256") && sha256Hex.MatchString(content) {
			return content
		}
	}
	return ""
}

func supplierTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func supplierMaterialType(kind string) string {
	switch kind {
	case "private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest", "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data", "password", "credential", "token", "other":
		return kind
	}
	return "unknown"
}

func (idx supplierIndex) observe(c importComponent, position int, f Finding, source, version string) (*store.CBOMSupplierObservation, error) {
	o := &store.CBOMSupplierObservation{Source: source, Position: position}
	link := func(ids *[]int, ref string) {
		if target := idx.positions[ref]; target != 0 {
			*ids = append(*ids, target)
		} else {
			o.Unresolved++
		}
	}
	related := func(ids *[]int, entries []cdxRelatedAsset, kind, legacy string) {
		found := false
		if version == "1.7" {
			for _, entry := range entries {
				if entry.Type == kind {
					link(ids, entry.Ref)
					found = true
				} else {
					o.Unresolved++
				}
			}
		}
		if !found && legacy != "" {
			link(ids, legacy)
		}
	}
	for _, d := range idx.dependencies[c.BOMRef] {
		for _, ref := range d.DependsOn {
			link(&o.DependsOn, ref)
		}
		for _, ref := range d.Provides {
			link(&o.Provides, ref)
		}
	}
	switch f.Kind {
	case AssetImportedKey:
		o.MaterialType = "unknown"
		if m := c.CryptoProperties.RelatedCryptoMaterial; m != nil {
			o.MaterialType = supplierMaterialType(m.Type)
			related(&o.AlgorithmRefs, m.Related, "algorithm", m.AlgorithmRef)
		}
	case AssetImportedCertificate:
		if p := c.CryptoProperties.CertificateProperties; p != nil && f.Certificate != nil {
			x := f.Certificate
			o.Certificate = &store.CBOMSupplierCertificate{
				Subject: x.Subject, Issuer: x.Issuer, Serial: x.Serial, Format: p.CertificateFormat,
				NotBefore: supplierTime(x.NotBefore), NotAfter: supplierTime(x.NotAfter),
				ComponentSHA256: supplierHash(c.Hashes),
			}
			if p.Fingerprint != nil {
				o.Certificate.FingerprintSHA256 = supplierHash([]importHash{*p.Fingerprint})
			}
			related(&o.KeyRefs, p.Related, "publicKey", p.SubjectPublicKeyRef)
		}
	}
	// Bound the event before the first write, including repeated occurrences.
	if len(o.KeyRefs)+len(o.AlgorithmRefs)+len(o.DependsOn)+len(o.Provides) > 4096 {
		return nil, errors.New("cbom: a component has more than 4096 supplier links")
	}
	return o, nil
}

func attachSupplierObservations(flat []importComponent, dependencies []importDependency, starts []int, source string, bom *ImportedBOM) error {
	idx := indexSupplier(flat, dependencies)
	total := 0
	for i, c := range flat {
		start, end := starts[i], starts[i+1]
		if start == end {
			continue
		}
		o, err := idx.observe(c, i+1, bom.Findings[start], source, bom.SpecVersion)
		if err != nil {
			return err
		}
		o.Digest = bom.Review.SHA256
		raw, err := json.Marshal(o)
		if err != nil {
			return err
		}
		if len(raw) > 64<<10 || len(raw) > (MaxImportBytes-total)/(end-start) {
			return errors.New("cbom: supplier observations exceed 64 KiB per finding or 32 MiB per import")
		}
		total += len(raw) * (end - start)
		for n := start; n < end; n++ {
			bom.Findings[n].Supplier = o
		}
	}
	return nil
}

// Only resolve within the exact source document. Choose the first stable
// occurrence for a referenced component and retain all other occurrences.
type supplierRef struct {
	source, digest string
	position       int
}

type supplierLinks map[supplierRef]string

func indexSupplierAssets(assets []CycloneDXAsset) supplierLinks {
	links := supplierLinks{}
	for _, a := range assets {
		o := a.Supplier
		if o == nil || o.Position < 1 || o.Source == "" || o.Digest == "" {
			continue
		}
		ref := supplierRef{o.Source, o.Digest, o.Position}
		if links[ref] == "" {
			links[ref] = a.ID
		}
	}
	return links
}

func (links supplierLinks) project(c *CycloneDXAssetJS, a CycloneDXAsset, version string) importDependency {
	o := a.Supplier
	if o == nil {
		return importDependency{}
	}
	missing := o.Unresolved
	resolve := func(positions []int) []string {
		var ids []string
		seen := map[string]bool{}
		for _, p := range positions {
			id := links[supplierRef{o.Source, o.Digest, p}]
			if id == "" {
				missing++
				continue
			}
			if !seen[id] {
				ids = append(ids, id)
				seen[id] = true
			}
		}
		return ids
	}
	relate := func(ids []string, kind string, legacy *string, native *[]cdxRelatedAsset) {
		if len(ids) == 0 {
			return
		}
		if version == "1.7" {
			for _, id := range ids {
				*native = append(*native, cdxRelatedAsset{Type: kind, Ref: id})
			}
			return
		}
		*legacy = ids[0]
		missing += len(ids) - 1
	}
	switch a.Kind {
	case string(AssetImportedKey):
		m := c.CryptoProperties.RelatedCryptoMaterialProperties
		m.Type = supplierMaterialType(o.MaterialType)
		relate(resolve(o.AlgorithmRefs), "algorithm", &m.AlgorithmRef, &m.Related)
	case string(AssetImportedCertificate):
		p := c.CryptoProperties.CertificateProperties
		relate(resolve(o.KeyRefs), "publicKey", &p.SubjectPublicKeyRef, &p.Related)
		if s := o.Certificate; s != nil {
			p.SubjectName, p.IssuerName, p.CertificateFormat = s.Subject, s.Issuer, s.Format
			p.NotValidBefore, p.NotValidAfter = s.NotBefore, s.NotAfter
			if s.Subject != "" {
				c.Name = s.Subject
			}
			if s.ComponentSHA256 != "" {
				c.Hashes = []cdxHash{{Alg: "SHA-256", Content: s.ComponentSHA256}}
			}
			if version == "1.7" {
				p.SerialNumber = s.Serial
				if s.FingerprintSHA256 != "" {
					p.Fingerprint = &cdxHash{Alg: "SHA-256", Content: s.FingerprintSHA256}
				}
			} else {
				if s.Serial != "" {
					c.Properties = append(c.Properties, cdxProperty{Name: "trstctl:serial", Value: s.Serial})
				}
				if s.FingerprintSHA256 != "" {
					c.Properties = append(c.Properties, cdxProperty{Name: "trstctl:supplier_fingerprint_sha256", Value: s.FingerprintSHA256})
				}
			}
		}
	}
	c.Properties = append(c.Properties, cdxProperty{Name: "trstctl:supplier_source", Value: o.Source}, cdxProperty{Name: "trstctl:supplier_input_sha256", Value: o.Digest})
	d := importDependency{Ref: c.BOMRef, DependsOn: resolve(o.DependsOn), Provides: resolve(o.Provides)}
	if missing > 0 {
		c.Properties = append(c.Properties, cdxProperty{Name: "trstctl:links_not_exported", Value: strconv.Itoa(missing)})
	}
	return d
}
