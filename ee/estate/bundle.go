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
	"regexp"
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

	// The most a bundle may hold: packed on the wire, unpacked, in one component,
	// in entries, and in the text that the center keeps of it while reading. An
	// honest entry unpacks to about 2 KiB and keeps about 400 bytes.
	maxBundleBytes    = 64 << 20
	maxUnpackedBytes  = 768 << 20
	maxComponentBytes = 1 << 20
	maxFacts          = 250000
	maxKeptBytes      = 160 << 20
	maxLocations      = 100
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
	Format    string    `json:"format"`
	ShareID   string    `json:"share_id"`
	Center    string    `json:"center"`
	Data      []string  `json:"data"`
	ExpiresAt time.Time `json:"expires_at"`
	// Fingerprint is for people to compare; the center computes its own.
	Fingerprint string          `json:"fingerprint"`
	PublicJWKS  json.RawMessage `json:"public_jwks"`
}

// Bundle is one signed export: the signed header names the digest of the body.
// KeyFingerprint says which key signed it and only explains a refusal.
type Bundle struct {
	Format         string `json:"format"`
	Signed         string `json:"signed"`
	Body           string `json:"body"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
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

// propertyParts says, for each property that the free export writes on an entry, which agreed
// part lets it out: any one of them. A property that is not named here is never sent, and a
// test fails for one that the export can write and nobody decided about. An empty list is the
// decision to keep it.
var propertyParts = map[string][]string{
	"asset_kind": {DataInventory}, "algorithm": {DataInventory}, "key_bits": {DataInventory},
	"strength": {DataInventory}, "quantum_vulnerable": {DataInventory}, "out_of_policy": {DataInventory},
	"unknown_algorithm": {DataInventory}, "migration_target": {DataInventory}, "encrypted": {DataInventory},
	"status": {DataInventory}, "evidence": {DataInventory}, "first_seen": {DataInventory},
	"last_observed": {DataInventory}, "key_exchange_group": {DataInventory},
	"certificate_fingerprint": {DataCertificates}, "serial": {DataCertificates},
	"public_key_fingerprint": {DataCertificates, DataHostKeys},
	// Which software a host runs, also in the words of a reason.
	"library": {DataSoftware}, "product_version": {DataSoftware}, "reason": {DataSoftware},
	"pq_hybrid": {DataSoftware}, "pq_hybrid_x25519mlkem768": {DataSoftware},
	"owner": {DataOwners}, "application": {DataOwners}, "business_unit": {DataOwners}, "environment": {DataOwners},
	// Names of hosts, agents and files.
	"config_source": {DataLocations}, "observer": {DataLocations}, "observed_by": {DataLocations},
	"supplier_source": {}, "supplier_fingerprint_sha256": {}, "supplier_input_sha256": {},
}

// partOf says which agreed part a component belongs to.
func partOf(c *cbom.CycloneDXAssetJS) string {
	for _, p := range c.Properties {
		if p.Name == "trstctl:asset_kind" {
			switch p.Value {
			case "certificate", string(cbom.AssetImportedCertificate):
				return DataCertificates
			case "host-key":
				return DataHostKeys
			case "crypto-library", string(cbom.AssetImportedLibrary), "observed-handshake":
				return DataSoftware
			}
		}
	}
	return DataInventory
}

// packer writes a shared document component by component, so that an inventory of
// any size is packed without being held unpacked.
type packer struct {
	data     []string
	packed   bytes.Buffer
	zw       *gzip.Writer
	unpacked int
	// certificates are written once, however many pages name them.
	certificates map[string]bool
	parts        map[string]int
	entries      int
}

const documentStart = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"properties":[]},"components":[`

func newPacker(data []string) (*packer, error) {
	p := &packer{data: data, certificates: map[string]bool{}, parts: map[string]int{}}
	p.zw = gzip.NewWriter(&p.packed)
	return p, p.write([]byte(documentStart))
}

func (p *packer) write(raw []byte) error {
	p.unpacked += len(raw)
	if _, err := p.zw.Write(raw); err != nil {
		return err
	}
	if p.packed.Len() > maxBundleBytes*3/4 || p.unpacked > maxUnpackedBytes {
		return refuse("The inventory is larger than one center takes from one installation. Share fewer parts.")
	}
	return nil
}

// add keeps what the agreement allows of one page of the free export.
func (p *packer) add(components []cbom.CycloneDXAssetJS) error {
	agreed := func(part string) bool { return slices.Contains(p.data, part) }
	for i := range components {
		c := &components[i]
		part := partOf(c)
		if part != DataInventory && !agreed(part) {
			continue
		}
		if part == DataCertificates {
			if p.certificates[c.BOMRef] {
				continue
			}
			p.certificates[c.BOMRef] = true
		}
		kept := c.Properties[:0:0]
		for _, p := range c.Properties {
			name, ours := strings.CutPrefix(p.Name, "trstctl:")
			if ours && slices.ContainsFunc(propertyParts[name], agreed) {
				kept = append(kept, p)
			}
		}
		c.Properties = kept
		if !agreed(DataLocations) {
			c.Evidence.Occurrences = nil
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if p.entries > 0 {
			raw = append([]byte{','}, raw...)
		}
		if err := p.write(raw); err != nil {
			return err
		}
		p.parts[part]++
		p.entries++
	}
	return nil
}

// signer is what signs an export.
type signer interface {
	SignArtifact(string, []byte) (string, error)
	PublicJWKS() ([]byte, error)
}

// seal closes the document and signs the header that names it.
func (p *packer) seal(key signer, header bundleHeader) (Bundle, string, error) {
	var none Bundle
	if err := p.write([]byte("]}")); err != nil {
		return none, "", err
	}
	if err := p.zw.Close(); err != nil {
		return none, "", err
	}
	header.Format, header.BodySHA256 = bundleFormat, crypto.SHA256Hex(p.packed.Bytes())
	raw, err := json.Marshal(header)
	if err != nil {
		return none, "", err
	}
	signed, err := key.SignArtifact(jose.ArtifactEstateShare, raw)
	if err != nil {
		return none, "", err
	}
	jwks, err := key.PublicJWKS()
	if err != nil {
		return none, "", err
	}
	return Bundle{Format: bundleFormat, Signed: signed, Body: base64.StdEncoding.EncodeToString(p.packed.Bytes()),
		KeyFingerprint: Fingerprint(jwks)}, header.BodySHA256, nil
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

var fingerprintForm = regexp.MustCompile(`^([0-9A-F]{4}-){3}[0-9A-F]{4}$`)

// verify checks a bundle against a registered installation and returns its header
// and packed body. Nothing in the bundle is read before its signature holds.
func verify(i Installation, b Bundle, now time.Time) (bundleHeader, []byte, error) {
	var header bundleHeader
	if b.Format != bundleFormat {
		return header, nil, refuse("This is not an estate export. Choose the file that the installation saved.")
	}
	if len(b.Body) > maxBundleBytes {
		return header, nil, refuse("The export is larger than 64 MiB. Ask the installation to share fewer parts.")
	}
	payload, err := i.Verify(b.Signed, jose.ArtifactEstateShare)
	if err != nil {
		if fingerprintForm.MatchString(b.KeyFingerprint) && b.KeyFingerprint != i.KeyFingerprint() {
			return header, nil, refuse("The export names the signing key %s, but the key registered for %s is %s. Nothing was read. Compare the new fingerprint with that installation by phone or another way, then remove it here and register its new card.",
				b.KeyFingerprint, i.Name, i.KeyFingerprint())
		}
		return header, nil, refuse("The signature does not match the key registered for %s (%s). Nothing was read.", i.Name, i.KeyFingerprint())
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
	return header, packed, nil
}

var errTooMuch = errors.New("estate: the export is larger than allowed")

// metered gives the decoder no more than it was allowed, so that one value of any
// size cannot be buffered.
type metered struct {
	r             io.Reader
	read, allowed int64
}

func (m *metered) Read(p []byte) (int, error) {
	if m.read >= m.allowed {
		return 0, errTooMuch
	}
	if left := m.allowed - m.read; int64(len(p)) > left {
		p = p[:left]
	}
	n, err := m.r.Read(p)
	m.read += int64(n)
	return n, err
}

var weight = map[string]int{"strong": 1, "acceptable": 2, "weak": 3}

// reading is one export being read.
type reading struct {
	installationID string
	facts          map[string]Fact
	kept           int
	cutAt          []string
	progress       func(entries int)
}

// facts reads a packed shared document, component by component, into one fact per
// certificate, key and use, and says what the document does not cover. It stops as
// soon as a limit is passed.
func facts(installationID string, header bundleHeader, packed []byte, progress func(int)) (map[string]Fact, []string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, nil, refuse("The export cannot be unpacked.")
	}
	source := &metered{r: zr}
	r := &reading{installationID: installationID, facts: map[string]Fact{}, progress: progress}
	if err := r.document(json.NewDecoder(source), source); err != nil {
		var said refusal
		if errors.As(err, &said) {
			return nil, nil, err
		}
		if errors.Is(err, errTooMuch) {
			return nil, nil, refuse("The export unpacks to more than one center reads. Nothing was kept of it.")
		}
		return nil, nil, refuse("The export does not carry a readable CycloneDX document.")
	}
	for key, f := range r.facts {
		if f.Name == "" {
			f.Name = f.Algorithm
		}
		f.Digest = digestOf(f)
		r.facts[key] = f
	}
	return r.facts, missing(header, r.cutAt), nil
}

// next allows the decoder one more value.
func next(d *json.Decoder, source *metered, value any) error {
	source.allowed = min(d.InputOffset()+maxComponentBytes, maxUnpackedBytes)
	return d.Decode(value)
}

func expect(d *json.Decoder, source *metered, want json.Delim) error {
	source.allowed = min(d.InputOffset()+maxComponentBytes, maxUnpackedBytes)
	token, err := d.Token()
	if err == nil && token != want {
		err = errors.New("estate: unexpected shape")
	}
	return err
}

func (r *reading) document(d *json.Decoder, source *metered) error {
	if err := expect(d, source, '{'); err != nil {
		return err
	}
	cyclone, components := false, 0
	for d.More() {
		source.allowed = min(d.InputOffset()+maxComponentBytes, maxUnpackedBytes)
		name, err := d.Token()
		if err != nil {
			return err
		}
		switch name {
		case "bomFormat":
			var format string
			if err := next(d, source, &format); err != nil {
				return err
			}
			cyclone = format == "CycloneDX"
		case "metadata":
			var metadata struct {
				Properties []property `json:"properties"`
			}
			if err := next(d, source, &metadata); err != nil {
				return err
			}
			for _, p := range metadata.Properties {
				if p.Name == "trstctl:coverage:cut_at" {
					r.cutAt = append(r.cutAt, clip(p.Value))
				}
			}
		case "components":
			if err := expect(d, source, '['); err != nil {
				return err
			}
			for d.More() {
				var c component
				if err := next(d, source, &c); err != nil {
					return err
				}
				if components++; components > 4*maxFacts {
					return tooMany()
				}
				if err := r.add(c); err != nil {
					return err
				}
				if r.progress != nil && components%2000 == 0 {
					r.progress(len(r.facts))
				}
			}
			if err := expect(d, source, ']'); err != nil {
				return err
			}
		default:
			var skipped json.RawMessage
			if err := next(d, source, &skipped); err != nil {
				return err
			}
		}
	}
	if err := expect(d, source, '}'); err != nil {
		return err
	}
	if !cyclone {
		return errors.New("estate: not CycloneDX")
	}
	return nil
}

func tooMany() error {
	return refuse("The export lists more than %d entries, which is more than one center takes from one installation.", maxFacts)
}

func textSize(f Fact) int {
	n := len(f.Key) + len(f.Identity) + len(f.Name) + len(f.Algorithm) + len(f.Issuer) + len(f.Subject) + len(f.Owner) +
		len(f.Application) + len(f.BusinessUnit) + len(f.Status) + len(f.MigrationTarget)
	for _, l := range f.Locations {
		n += len(l)
	}
	return n
}

func (r *reading) add(c component) error {
	f := componentFact(r.installationID, c)
	old, seen := r.facts[f.Key]
	if seen {
		r.kept -= textSize(old)
		f = merge(old, f)
	} else if len(r.facts) >= maxFacts {
		return tooMany()
	}
	if r.kept += textSize(f); r.kept > maxKeptBytes {
		return refuse("The entries of this export are too long for one center to hold. Nothing was kept of it.")
	}
	r.facts[f.Key] = f
	return nil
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
	for _, o := range c.Evidence.Occurrences[:min(len(c.Evidence.Occurrences), maxLocations)] {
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
// the worst verdict stands, and every place is kept, up to a bound.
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
	a.Locations = a.Locations[:min(len(a.Locations), maxLocations)]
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

// clip bounds a value and copies it, so that it does not hold the text it was cut from.
func clip(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if len(s) > 512 {
		s = strings.ToValidUTF8(s[:512], "")
	}
	return strings.Clone(s)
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
func missing(header bundleHeader, cutAt []string) []string {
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
	for _, limit := range cutAt {
		out = append(out, "Its export stops at a limit ("+limit+"), so there is more than it sent.")
	}
	return out
}
