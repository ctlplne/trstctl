// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const evidenceFormat = "trstctl.estate-evidence/v1"

// everything is what a viewer sees: the installations and their facts, with
// owner records left out for a viewer who may not read them.
func (s *Service) everything(ctx context.Context, tenantID string, v Viewer) ([]Installation, []sighting, error) {
	seen, err := s.Seen(ctx, tenantID, v)
	if err != nil {
		return nil, nil, err
	}
	facts, err := s.sightings(ctx, tenantID, seen, nil)
	if !v.Owners {
		for i := range facts {
			facts[i].Owner, facts[i].Application = "", ""
		}
	}
	return seen, facts, err
}

// cell keeps a value that begins like a formula from being run by a spreadsheet.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// table is one row per item and installation, as each installation reported it.
func table(facts []sighting) (string, error) {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	if err := w.Write([]string{"identity", "class", "name", "algorithm", "key_bits", "issuer", "subject", "not_after", "owner",
		"application", "business_unit", "status", "strength", "quantum_vulnerable", "out_of_policy", "migration_target",
		"installation", "installation_business_unit", "data_taken_at", "observed_at", "evidence", "locations"}); err != nil {
		return "", err
	}
	for _, f := range facts {
		bits := ""
		if f.KeyBits > 0 {
			bits = strconv.Itoa(f.KeyBits)
		}
		row := []string{f.Identity, f.Class, f.Name, f.Algorithm, bits, f.Issuer, f.Subject, stamp(f.NotAfter), f.Owner,
			f.Application, f.BusinessUnit, f.Status, f.Strength, strconv.FormatBool(f.QuantumVulnerable), strconv.FormatBool(f.OutOfPolicy),
			f.MigrationTarget, f.installation.Name, f.installation.BusinessUnit, stamp(f.installation.TakenAt), stamp(f.ObservedAt),
			f.Evidence, strings.Join(f.Locations, " ")}
		for i := range row {
			row[i] = cell(row[i])
		}
		if err := w.Write(row); err != nil {
			return "", err
		}
	}
	w.Flush()
	return out.String(), w.Error()
}

// Export is the estate as one document.
type Export struct {
	Format    string          `json:"format"`
	CycloneDX json.RawMessage `json:"cyclonedx,omitempty"`
	CSV       string          `json:"csv,omitempty"`
}

// Export writes what the viewer sees as CycloneDX or as a table.
func (s *Service) Export(ctx context.Context, tenantID string, v Viewer, format string) (Export, error) {
	if format == "" {
		format = "cyclonedx"
	}
	if format != "cyclonedx" && format != "csv" {
		return Export{}, refuse("format must be cyclonedx or csv.")
	}
	seen, facts, err := s.everything(ctx, tenantID, v)
	if err != nil {
		return Export{}, err
	}
	if format == "csv" {
		out, err := table(facts)
		return Export{Format: format, CSV: out}, err
	}
	doc, err := s.cycloneDX(seen, facts)
	return Export{Format: format, CycloneDX: doc}, err
}

func (s *Service) cycloneDX(seen []Installation, facts []sighting) (json.RawMessage, error) {
	type occurrence struct {
		Location string `json:"location"`
	}
	type entry struct {
		Type       string     `json:"type"`
		BOMRef     string     `json:"bom-ref"`
		Name       string     `json:"name"`
		Properties []property `json:"properties"`
		Evidence   struct {
			Occurrences []occurrence `json:"occurrences"`
		} `json:"evidence"`
	}
	components := []*entry{}
	for start := 0; start < len(facts); {
		end := start + 1
		for end < len(facts) && facts[end].Identity == facts[start].Identity {
			end++
		}
		group := facts[start:end]
		start = end
		e := &entry{Type: "data", BOMRef: group[0].Identity, Name: group[0].Name, Properties: []property{{"trstctl:class", group[0].Class}}}
		add := func(name, value string) {
			p := property{"trstctl:" + name, value}
			if value != "" && !slices.Contains(e.Properties, p) {
				e.Properties = append(e.Properties, p)
			}
		}
		// Every value that any installation reports is listed, so a disagreement
		// shows as two properties of one name.
		for _, f := range group {
			for _, attribute := range attributes {
				add(attribute, textOf(f.Fact, attribute))
			}
			add("strength", f.Strength)
			add("quantum_vulnerable", strconv.FormatBool(f.QuantumVulnerable))
			add("out_of_policy", strconv.FormatBool(f.OutOfPolicy))
			add("migration_target", f.MigrationTarget)
			add("source", "installation="+f.installation.Name+"; data_taken_at="+stamp(f.installation.TakenAt)+
				"; observed_at="+stamp(f.ObservedAt)+"; evidence="+f.Evidence)
			for _, l := range f.Locations {
				e.Evidence.Occurrences = append(e.Evidence.Occurrences, occurrence{f.installation.Name + ": " + l})
			}
		}
		components = append(components, e)
	}
	properties := []property{}
	for _, line := range s.notCovered(seen) {
		properties = append(properties, property{"trstctl:coverage:not_covered", line})
	}
	return json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + uuid.NewString(), "version": 1,
		"metadata":     map[string]any{"timestamp": s.now().Format(time.RFC3339), "properties": properties},
		"components":   components,
		"compositions": []map[string]any{{"aggregate": "incomplete"}},
	})
}

// Evidence is a signed manifest and the table it names by digest.
type Evidence struct {
	Format string `json:"format"`
	Signed string `json:"signed"`
	Table  string `json:"table"`
}

type evidenceSource struct {
	Name         string   `json:"name"`
	BusinessUnit string   `json:"business_unit"`
	ShareID      string   `json:"share_id"`
	DataTakenAt  string   `json:"data_taken_at"`
	ReceivedAt   string   `json:"received_at"`
	DataSHA256   string   `json:"data_sha256"`
	Entries      int      `json:"entries"`
	Missing      []string `json:"missing"`
}

type evidenceManifest struct {
	Format        string           `json:"format"`
	MadeAt        string           `json:"made_at"`
	MadeBy        string           `json:"made_by"`
	Scope         string           `json:"scope"`
	Installations []evidenceSource `json:"installations"`
	NotCovered    []string         `json:"not_covered"`
	OpenConflicts int              `json:"open_conflicts"`
	Decisions     []Conflict       `json:"decisions"`
	Rows          int              `json:"rows"`
	TableSHA256   string           `json:"table_sha256"`
}

// The most decisions and notes a manifest lists; the signer takes a bounded document.
const maxListed = 1000

// Evidence packages what the viewer sees, signed so that anybody verifies it offline.
func (s *Service) Evidence(ctx context.Context, tenantID string, v Viewer, madeBy string) (Evidence, error) {
	if s.Signer == nil {
		return Evidence{}, refuse("This installation has no signing key for evidence. Start it with its signer and try again.")
	}
	seen, facts, err := s.everything(ctx, tenantID, v)
	if err != nil {
		return Evidence{}, err
	}
	rows, err := table(facts)
	if err != nil {
		return Evidence{}, err
	}
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write([]byte(rows)); err != nil {
		return Evidence{}, err
	}
	if err := zw.Close(); err != nil {
		return Evidence{}, err
	}
	m := evidenceManifest{Format: evidenceFormat, MadeAt: s.now().Format(time.RFC3339), MadeBy: madeBy,
		Scope: "all business units", Installations: []evidenceSource{}, Decisions: []Conflict{}, Rows: len(facts),
		TableSHA256: crypto.SHA256Hex(packed.Bytes()), NotCovered: s.notCovered(seen)}
	if !v.All {
		m.Scope = "only the business units " + strings.Join(v.Units, ", ")
	}
	for _, i := range seen {
		m.Installations = append(m.Installations, evidenceSource{Name: i.Name, BusinessUnit: i.BusinessUnit, ShareID: i.ShareID,
			DataTakenAt: stamp(i.TakenAt), ReceivedAt: stamp(i.ReceivedAt), DataSHA256: i.Digest, Entries: i.Items, Missing: nonNil(i.Missing)})
	}
	conflicts, err := s.conflicts(ctx, tenantID, seen, v, "", 0)
	if err != nil {
		return Evidence{}, err
	}
	for _, c := range conflicts {
		if c.Open {
			m.OpenConflicts++
		} else if len(m.Decisions) < maxListed {
			m.Decisions = append(m.Decisions, c)
		}
	}
	m.NotCovered = m.NotCovered[:min(len(m.NotCovered), maxListed)]
	raw, err := json.Marshal(m)
	if err != nil {
		return Evidence{}, err
	}
	signed, err := s.Signer.SignArtifact(jose.ArtifactEstateEvidence, raw)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{Format: evidenceFormat, Signed: signed, Table: base64.StdEncoding.EncodeToString(packed.Bytes())}, nil
}
