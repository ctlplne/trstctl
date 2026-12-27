// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const (
	cardFormat   = "trstctl.estate-card/v1"
	bundleFormat = "trstctl.estate-share/v1"

	// The most a bundle may hold, on the wire and unpacked.
	maxBundleBytes   = 64 << 20
	maxUnpackedBytes = 512 << 20
	maxFacts         = 250000
)

// The parts of a CBOM that an installation can agree to send.
const (
	DataInventory    = "inventory"
	DataCertificates = "certificates"
	DataHostKeys     = "host_keys"
	DataSoftware     = "software"
	DataOwners       = "owners"
	DataLocations    = "locations"
)

var allData = []string{DataInventory, DataCertificates, DataHostKeys, DataSoftware, DataOwners, DataLocations}

// Card is what an installation hands the center to be registered with.
type Card struct {
	Format     string          `json:"format"`
	ShareID    string          `json:"share_id"`
	Center     string          `json:"center"`
	Data       []string        `json:"data"`
	ExpiresAt  time.Time       `json:"expires_at"`
	PublicJWKS json.RawMessage `json:"public_jwks"`
}

// Bundle is one signed export: the signed header names the digest of the body.
type Bundle struct {
	Format string `json:"format"`
	Signed string `json:"signed"`
	Body   string `json:"body"`
}

type bundleHeader struct {
	Format     string    `json:"format"`
	ShareID    string    `json:"share_id"`
	Center     string    `json:"center"`
	Data       []string  `json:"data"`
	TakenAt    time.Time `json:"taken_at"`
	BodySHA256 string    `json:"body_sha256"`
}

// Fact is one certificate, key or use of cryptography of one installation.
type Fact struct {
	Key               string     `json:"item_key"`
	Removed           bool       `json:"removed"`
	Identity          string     `json:"identity"`
	Class             string     `json:"class"`
	Name              string     `json:"name"`
	Algorithm         string     `json:"algorithm"`
	KeyBits           int        `json:"key_bits"`
	Issuer            string     `json:"issuer"`
	Subject           string     `json:"subject"`
	NotAfter          *time.Time `json:"not_after"`
	Owner             string     `json:"owner"`
	Application       string     `json:"application"`
	BusinessUnit      string     `json:"business_unit"`
	Status            string     `json:"status"`
	Strength          string     `json:"strength"`
	QuantumVulnerable bool       `json:"quantum_vulnerable"`
	OutOfPolicy       bool       `json:"out_of_policy"`
	UnknownAlgorithm  bool       `json:"unknown_algorithm"`
	MigrationTarget   string     `json:"migration_target"`
	Locations         []string   `json:"locations"`
	ObservedAt        *time.Time `json:"observed_at"`
	Evidence          string     `json:"evidence"`
	Digest            string     `json:"digest"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type             string `json:"type"`
	BOMRef           string `json:"bom-ref"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	CryptoProperties *struct {
		AssetType   string `json:"assetType"`
		Certificate *struct {
			Subject  string `json:"subjectName"`
			Issuer   string `json:"issuerName"`
			NotAfter string `json:"notValidAfter"`
		} `json:"certificateProperties"`
	} `json:"cryptoProperties"`
	Evidence struct {
		Occurrences []struct {
			Location string `json:"location"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Properties []property `json:"properties"`
}

type document struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Properties []property `json:"properties"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

// share reduces the free export to the agreed parts.
func share(doc cbom.CycloneDXBOM, data []string) cbom.CycloneDXBOM {
	agreed := func(part string) bool { return slices.Contains(data, part) }
	kept := doc.Components[:0:0]
	for _, c := range doc.Components {
		kind := ""
		for _, p := range c.Properties {
			if p.Name == "trstctl:asset_kind" {
				kind = p.Value
			}
		}
		switch {
		case kind == "certificate" && !agreed(DataCertificates),
			kind == "host-key" && !agreed(DataHostKeys),
			(kind == "crypto-library" || kind == "observed-handshake") && !agreed(DataSoftware):
			continue
		}
		if !agreed(DataOwners) {
			c.Properties = slices.Clone(c.Properties)
			for i := len(c.Properties) - 1; i >= 0; i-- {
				switch c.Properties[i].Name {
				case "trstctl:owner", "trstctl:application", "trstctl:business_unit", "trstctl:environment":
					c.Properties = slices.Delete(c.Properties, i, i+1)
				}
			}
		}
		if !agreed(DataLocations) {
			c.Evidence.Occurrences = nil
		}
		kept = append(kept, c)
	}
	doc.Components, doc.Dependencies, doc.Compositions = kept, nil, nil
	// The TLS coverage rows name addresses and owners and are not part of an agreement.
	for i := len(doc.Metadata.Properties) - 1; i >= 0; i-- {
		if doc.Metadata.Properties[i].Name == "trstctl:coverage:tls_endpoint" {
			doc.Metadata.Properties = slices.Delete(doc.Metadata.Properties, i, i+1)
		}
	}
	return doc
}

// seal packs a document and signs the header that names it.
func seal(signer interface {
	SignArtifact(string, []byte) (string, error)
}, header bundleHeader, body []byte) (Bundle, error) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(body); err != nil {
		return Bundle{}, err
	}
	if err := zw.Close(); err != nil {
		return Bundle{}, err
	}
	header.Format, header.BodySHA256 = bundleFormat, crypto.SHA256Hex(packed.Bytes())
	raw, err := json.Marshal(header)
	if err != nil {
		return Bundle{}, err
	}
	signed, err := signer.SignArtifact(jose.ArtifactEstateShare, raw)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{Format: bundleFormat, Signed: signed, Body: base64.StdEncoding.EncodeToString(packed.Bytes())}, nil
}

// refusal is a reason to say no that the person can act on.
type refusal struct {
	sentence string
	status   int
}

func (r refusal) Error() string { return r.sentence }

func refuse(format string, args ...any) error {
	return refuseAs(http.StatusBadRequest, format, args...)
}

func refuseAs(status int, format string, args ...any) error {
	return refusal{sentence: fmt.Sprintf(format, args...), status: status}
}

// open checks a bundle against a registered installation and returns its header
// and unpacked document. Nothing in the bundle is read before its signature holds.
func open(i Installation, b Bundle, now time.Time) (bundleHeader, []byte, error) {
	var header bundleHeader
	if b.Format != bundleFormat {
		return header, nil, refuse("This is not an estate export. Choose the file that the installation saved.")
	}
	if len(b.Body) > maxBundleBytes {
		return header, nil, refuse("The export is larger than 64 MiB. Ask the installation to share fewer parts.")
	}
	payload, err := i.Verify(b.Signed, jose.ArtifactEstateShare)
	if err != nil {
		return header, nil, refuse("The signature does not match the key registered for %s. Nothing was read. If that installation has a new key, remove it here and register its new card.", i.Name)
	}
	if err := json.Unmarshal(payload, &header); err != nil || header.Format != bundleFormat {
		return header, nil, refuse("The signed part of the export cannot be read.")
	}
	if header.ShareID != i.ShareID || header.Center != i.Center {
		return header, nil, refuse("This export was made for another agreement or another center, not for the registration of %s.", i.Name)
	}
	if header.TakenAt.After(now.Add(time.Hour)) {
		return header, nil, refuse("The export is dated %s, which is in the future. Correct the clock of that installation and export again.", header.TakenAt.UTC().Format(time.RFC3339))
	}
	packed, err := base64.StdEncoding.DecodeString(b.Body)
	if err != nil || crypto.SHA256Hex(packed) != header.BodySHA256 {
		return header, nil, refuse("The export was changed after it was signed. Nothing was read.")
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return header, nil, refuse("The export cannot be unpacked.")
	}
	body, err := io.ReadAll(io.LimitReader(zr, maxUnpackedBytes+1))
	if err != nil || len(body) > maxUnpackedBytes {
		return header, nil, refuse("The export cannot be unpacked, or is too large.")
	}
	return header, body, nil
}

var weight = map[string]int{"strong": 1, "acceptable": 2, "weak": 3}

// facts reads a shared document into one fact per certificate, key and use, and
// says what the document does not cover.
func facts(installationID string, header bundleHeader, body []byte) (map[string]Fact, []string, error) {
	var doc document
	if err := json.Unmarshal(body, &doc); err != nil || doc.BOMFormat != "CycloneDX" {
		return nil, nil, errors.New("estate: the export does not carry a CycloneDX document")
	}
	if len(doc.Components) > 2*maxFacts {
		return nil, nil, refuse("The export lists more than %d entries, which is more than one center takes from one installation.", 2*maxFacts)
	}
	out := map[string]Fact{}
	for _, c := range doc.Components {
		f := componentFact(installationID, c)
		if old, ok := out[f.Key]; ok {
			f = merge(old, f)
		}
		out[f.Key] = f
	}
	if len(out) > maxFacts {
		return nil, nil, refuse("The export lists more than %d entries, which is more than one center takes from one installation.", maxFacts)
	}
	for key, f := range out {
		if f.Name == "" {
			f.Name = f.Algorithm
		}
		f.Digest = digestOf(f)
		out[key] = f
	}
	return out, missing(header, doc), nil
}

func componentFact(installationID string, c component) Fact {
	props := map[string]string{}
	for _, p := range c.Properties {
		props[p.Name] = p.Value
	}
	get := func(name string) string { return clip(props["trstctl:"+name]) }
	f := Fact{Class: "use", Name: clip(strings.TrimSpace(c.Name + " " + c.Version)), Owner: get("owner"), Application: get("application"),
		BusinessUnit: get("business_unit"), Status: get("status"), Strength: get("strength"), MigrationTarget: get("migration_target"),
		QuantumVulnerable: get("quantum_vulnerable") == "true", OutOfPolicy: get("out_of_policy") == "true",
		UnknownAlgorithm: get("unknown_algorithm") == "true", Evidence: get("evidence"), Locations: []string{},
		ObservedAt: instant(get("last_observed"))}
	f.KeyBits, _ = strconv.Atoi(get("key_bits"))
	for _, o := range c.Evidence.Occurrences {
		f.Locations = append(f.Locations, clip(o.Location))
	}
	asset := ""
	if c.CryptoProperties != nil {
		asset = c.CryptoProperties.AssetType
	}
	fingerprint := strings.ToLower(get("certificate_fingerprint"))
	switch kind := get("asset_kind"); {
	case fingerprint != "" && (kind == "certificate" || kind == string(cbom.AssetCertKey)):
		f.Class, f.Identity = "certificate", "certificate:"+fingerprint
		if kind == "certificate" && c.CryptoProperties != nil && c.CryptoProperties.Certificate != nil {
			cert := c.CryptoProperties.Certificate
			f.Subject, f.Issuer, f.NotAfter, f.Name = clip(cert.Subject), clip(cert.Issuer), instant(cert.NotAfter), clip(cert.Subject)
		} else {
			f.Algorithm, f.Name = clip(c.Name), ""
		}
	case kind == "host-key":
		f.Class, f.Algorithm = "key", get("algorithm")
		if hash := strings.ToLower(get("public_key_fingerprint")); hash != "" {
			f.Identity = "key:" + hash
		}
		f.UnknownAlgorithm = f.UnknownAlgorithm || f.Algorithm == "" || f.Algorithm == "unknown"
	case kind == "crypto-library":
		f.Class = "library"
	case asset == "protocol":
		f.Class, f.Algorithm = "protocol", clip(c.Name)
	default:
		f.Class, f.Algorithm = "algorithm", clip(c.Name)
	}
	f.Key = f.Identity
	if f.Key == "" {
		// A use of cryptography at a place is one installation's own: the same
		// address in two installations is not the same thing.
		f.Key = "ref:" + clip(c.BOMRef)
		f.Identity = "local:" + installationID + ":" + clip(c.BOMRef)
	}
	return f
}

// merge joins two readings of one certificate or key within one installation:
// the worst verdict stands, and every place is kept.
func merge(a, b Fact) Fact {
	pick := func(x, y string) string {
		if x == "" || (y != "" && y < x) {
			return y
		}
		return x
	}
	a.Name, a.Algorithm, a.Issuer, a.Subject = pick(a.Name, b.Name), pick(a.Algorithm, b.Algorithm), pick(a.Issuer, b.Issuer), pick(a.Subject, b.Subject)
	a.Owner, a.Application, a.BusinessUnit = pick(a.Owner, b.Owner), pick(a.Application, b.Application), pick(a.BusinessUnit, b.BusinessUnit)
	a.Status, a.MigrationTarget, a.Evidence = pick(a.Status, b.Status), pick(a.MigrationTarget, b.MigrationTarget), surer(a.Evidence, b.Evidence)
	a.KeyBits = max(a.KeyBits, b.KeyBits)
	if a.NotAfter == nil {
		a.NotAfter = b.NotAfter
	}
	if b.ObservedAt != nil && (a.ObservedAt == nil || b.ObservedAt.After(*a.ObservedAt)) {
		a.ObservedAt = b.ObservedAt
	}
	if weight[b.Strength] > weight[a.Strength] {
		a.Strength = b.Strength
	}
	a.QuantumVulnerable, a.OutOfPolicy = a.QuantumVulnerable || b.QuantumVulnerable, a.OutOfPolicy || b.OutOfPolicy
	a.UnknownAlgorithm = a.UnknownAlgorithm && b.UnknownAlgorithm
	a.Locations = append(a.Locations, b.Locations...)
	sort.Strings(a.Locations)
	a.Locations = slices.Compact(a.Locations)
	return a
}

// surer prefers the stronger evidence.
func surer(a, b string) string {
	rank := map[string]int{cbom.EvidenceObserved: 4, cbom.EvidenceRecorded: 3, cbom.EvidenceImported: 2, cbom.EvidenceInferred: 1}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func digestOf(f Fact) string {
	f.Digest = ""
	sort.Strings(f.Locations)
	// A new sighting on the same day is not a change worth recording again.
	if f.ObservedAt != nil {
		day := f.ObservedAt.UTC().Truncate(24 * time.Hour)
		f.ObservedAt = &day
	}
	raw, _ := json.Marshal(f)
	return crypto.SHA256Hex(raw)
}

func clip(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if len(s) > 512 {
		s = strings.ToValidUTF8(s[:512], "")
	}
	return s
}

func instant(s string) *time.Time {
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	at = at.UTC()
	return &at
}

// missing says why the picture does not cover all of an installation.
func missing(header bundleHeader, doc document) []string {
	out := []string{}
	words := map[string]string{
		DataCertificates: "certificates", DataHostKeys: "keys in keystores and files", DataSoftware: "libraries and observed handshakes",
		DataOwners: "owners and applications", DataLocations: "locations",
	}
	for _, part := range allData {
		if part != DataInventory && !slices.Contains(header.Data, part) {
			out = append(out, "The installation does not share "+words[part]+".")
		}
	}
	for _, p := range doc.Metadata.Properties {
		if p.Name == "trstctl:coverage:cut_at" {
			out = append(out, "Its export stops at a limit ("+clip(p.Value)+"), so there is more than it sent.")
		}
	}
	return out
}
