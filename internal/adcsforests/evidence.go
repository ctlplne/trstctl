// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const evidenceFormat = "trstctl.adcs-forests-evidence/v1"

// Evidence is a signed manifest and the table it names by digest.
type Evidence struct {
	Format string `json:"format"`
	Signed string `json:"signed"`
	Table  string `json:"table"`
}

type evidenceGroup struct {
	Name      string     `json:"name"`
	Wave      int        `json:"wave"`
	Approver  string     `json:"approver"`
	State     string     `json:"state"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Issuer    string     `json:"issuer"`
	Moves     []SiteView `json:"sites"`
}

type evidenceAuthority struct {
	Authority   string          `json:"ca_config"`
	RetiredAt   *time.Time      `json:"retired_at,omitempty"`
	RetiredBy   string          `json:"retired_by,omitempty"`
	Criteria    []Criterion     `json:"criteria"`
	Remaining   int             `json:"certificates_not_moved"`
	Accepted    int             `json:"certificates_accepted_as_left"`
	IssuedSince int             `json:"issued_since_retirement"`
	Groups      []evidenceGroup `json:"groups"`
}

type evidenceForest struct {
	Forest      string              `json:"forest"`
	DNSName     string              `json:"dns_name"`
	Reach       Reach               `json:"reach"`
	Trusts      []Trust             `json:"trusts"`
	Authorities []evidenceAuthority `json:"authorities"`
}

type evidenceManifest struct {
	Format      string           `json:"format"`
	MadeAt      string           `json:"made_at"`
	MadeBy      string           `json:"made_by"`
	Program     string           `json:"program"`
	Forests     []evidenceForest `json:"forests"`
	NotCovered  []string         `json:"not_covered"`
	Rows        int              `json:"rows"`
	TableSHA256 string           `json:"table_sha256"`
}

// cell keeps a value that begins like a formula from being run by a spreadsheet.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// Evidence packages a program by forest, signed so that anybody verifies it offline.
func (s *Service) Evidence(ctx context.Context, moves Moves, tenantID, programID, madeBy string) (Evidence, error) {
	if s.Signer == nil {
		return Evidence{}, refuse("This installation has no signing key for evidence. Start it with its signer and try again.")
	}
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return Evidence{}, err
	}
	states, err := s.states(ctx, moves, tenantID, p)
	if err != nil {
		return Evidence{}, err
	}
	retirement, _, err := s.retirementForStates(ctx, moves, tenantID, p, states)
	if err != nil {
		return Evidence{}, err
	}
	m := evidenceManifest{Format: evidenceFormat, MadeAt: s.now().Format(time.RFC3339), MadeBy: madeBy, Program: p.Name,
		Forests: []evidenceForest{}, NotCovered: []string{
			"trstctl did not change any Active Directory object or trust.",
			"Certificates that expired or were revoked before the last read are not listed.",
			"The post-retirement count compares unexpired certificates in the latest complete read with the retirement inventory. Check the CA database for actual issuance times."}}
	var rows bytes.Buffer
	w := csv.NewWriter(&rows)
	if err := w.Write([]string{"forest", "authority", "request_id", "serial", "template", "enrolled_by", "common_name", "not_after", "places", "accepted_reason"}); err != nil {
		return Evidence{}, err
	}
	for i, state := range states {
		a := retirement.Authorities[i]
		j := slices.IndexFunc(m.Forests, func(f evidenceForest) bool { return f.Forest == a.Forest })
		if j < 0 {
			forest, err := s.Forest(ctx, tenantID, state.view.ForestID)
			if err != nil {
				return Evidence{}, err
			}
			trusts, err := s.trusts(ctx, tenantID, forest.ID)
			if err != nil {
				return Evidence{}, err
			}
			m.Forests = append(m.Forests, evidenceForest{Forest: forest.Name, DNSName: forest.DNSName, Reach: a.Reach, Trusts: trusts, Authorities: []evidenceAuthority{}})
			j = len(m.Forests) - 1
			if !a.Reach.Known {
				m.NotCovered = append(m.NotCovered, "The forest "+forest.Name+" is unknown: "+a.Reach.Why+" What is listed for it was read before.")
			}
		}
		if a.maximumOnly {
			m.NotCovered = append(m.NotCovered, a.Forest+" / "+a.Authority+" has only the maximum request ID from retirement. The count can miss earlier pending requests that later completed.")
		}
		accepted := 0
		for _, r := range a.Remaining {
			if r.Accepted != "" {
				accepted++
			}
		}
		g := state.view
		m.Forests[j].Authorities = append(m.Forests[j].Authorities, evidenceAuthority{Authority: a.Authority, RetiredAt: a.RetiredAt,
			RetiredBy: a.RetiredBy, Criteria: nonNil(a.Criteria), Remaining: len(a.Remaining), Accepted: accepted, IssuedSince: a.IssuedSince,
			Groups: []evidenceGroup{{Name: g.Name, Wave: g.Wave, Approver: g.Approver, State: g.State, DecidedBy: g.DecidedBy,
				DecidedAt: g.DecidedAt, Reason: g.Reason, Issuer: g.IssuerSource + " " + g.IssuerID, Moves: g.Moved}}})
		for _, c := range state.certificates {
			places := []string{}
			for _, site := range c.placed() {
				places = append(places, site.Name+" at "+site.Place)
			}
			reason := ""
			for _, r := range a.Remaining {
				if r.Serial == c.Serial {
					reason = r.Accepted
				}
			}
			row := []string{a.Forest, c.CAConfig, itoa(c.RequestID), c.Serial, c.Template, c.Requester, c.CommonName,
				c.NotAfter.UTC().Format(time.RFC3339), strings.Join(places, "; "), reason}
			for k := range row {
				row[k] = cell(row[k])
			}
			if err := w.Write(row); err != nil {
				return Evidence{}, err
			}
			m.Rows++
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return Evidence{}, err
	}
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(rows.Bytes()); err != nil {
		return Evidence{}, err
	}
	if err := zw.Close(); err != nil {
		return Evidence{}, err
	}
	m.TableSHA256 = crypto.SHA256Hex(packed.Bytes())
	raw, err := json.Marshal(m)
	if err != nil {
		return Evidence{}, err
	}
	signed, err := s.Signer.SignArtifact(jose.ArtifactADCSForestsEvidence, raw)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{Format: evidenceFormat, Signed: signed, Table: base64.StdEncoding.EncodeToString(packed.Bytes())}, nil
}
