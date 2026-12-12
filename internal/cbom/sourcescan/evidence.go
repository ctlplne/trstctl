// SPDX-License-Identifier: BUSL-1.1

package sourcescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
)

// The trace reader accepts the original scan-source format only. Other
// CycloneDX producers have distinct evidence semantics and use cbom import.
type reportOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Symbol   string `json:"symbol,omitempty"`
	Context  string `json:"additionalContext,omitempty"`
}
type reportComponent struct {
	Type             string         `json:"type"`
	BOMRef           string         `json:"bom-ref"`
	Name             string         `json:"name"`
	CryptoProperties map[string]any `json:"cryptoProperties"`
	Evidence         struct {
		Occurrences []reportOccurrence `json:"occurrences"`
	} `json:"evidence"`
}

type sourceReport struct {
	Format     string            `json:"bomFormat"`
	Components []reportComponent `json:"components"`
	Metadata   struct {
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
	Serial  string `json:"serialNumber"`
	Spec    string `json:"specVersion"`
	Version int    `json:"version"`
}

// Match the producer's byte representation to reject repeated, unknown,
// aliased or missing fields, including those inside JSON string properties.
// All file digests include the original trailing newline, if present.
func scanEncoding(b []byte, dst any) bool {
	if json.Unmarshal(b, dst) != nil {
		return false
	}
	want, err := json.Marshal(dst)
	return err == nil && bytes.Equal(bytes.TrimSpace(b), want)
}

func ReadSourceEvidence(raw []byte) (cbom.SourceEvidence, error) {
	var doc sourceReport
	var scope Scope
	var out cbom.SourceEvidence
	if len(raw) > cbom.MaxImportBytes || !scanEncoding(raw, &doc) || doc.Format != "CycloneDX" || doc.Spec != "1.6" || doc.Version != 1 || !strings.HasPrefix(doc.Serial, "urn:uuid:") || len(doc.Components) == 0 || len(doc.Metadata.Properties) != 1 {
		return out, errors.New("use the unmodified CycloneDX 1.6 file written by cbom scan-source")
	}
	prop := doc.Metadata.Properties[0]
	if prop.Name != "trstctl:source:scope:v1" || !scanEncoding([]byte(prop.Value), &scope) || scope.Skipped == nil || scope.Files <= 0 {
		return out, errors.New("missing source file coverage or omissions")
	}
	out.SourceReport = "sha256:" + crypto.SHA256Hex(raw)
	out.Examined = scope.Files
	for _, s := range scope.Skipped {
		out.Skipped = append(out.Skipped, cbom.SourceOmission{File: s.File, Reason: s.Reason})
	}
	refs := map[string]bool{}
	for _, c := range doc.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties["assetType"] != "algorithm" || c.Name == "" || c.BOMRef == "" || refs[c.BOMRef] || len(c.Evidence.Occurrences) == 0 || len(c.Evidence.Occurrences) > cbom.MaxImportOccurrences {
			return cbom.SourceEvidence{}, errors.New("invalid or repeated source component")
		}
		refs[c.BOMRef] = true
		for _, e := range c.Evidence.Occurrences {
			if len(out.Calls)+len(out.Skipped) >= cbom.MaxTraceEntries {
				return cbom.SourceEvidence{}, errors.New("scan a smaller service directory for this review")
			}
			var x SourceOrigin
			if !scanEncoding([]byte(e.Context), &x) || x.Basis != "source_call" {
				return cbom.SourceEvidence{}, errors.New("expected a source call with its original context")
			}
			out.Calls = append(out.Calls, cbom.SourceCall{File: e.Location, Line: e.Line, Symbol: e.Symbol, Algorithm: c.Name, Digest: x.Digest, Library: x.Library, Language: x.Language, Generated: x.Generated})
		}
	}
	return out, nil
}
