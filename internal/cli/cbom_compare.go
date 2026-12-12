// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

func compareApplicationUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli cbom compare-application --catalog change.json --audit-jwks pinned.json [--export identity.json ...]")
	_, _ = fmt.Fprintln(w, "Compare an independent service list with signed certificate exports on this machine. Supply one --export per certificate identity.")
	_, _ = fmt.Fprintln(w, "Check the JSON state for verified replacement or confirmed rollback. Exit 3 means the change remains open or coverage is unknown.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli cbom compare-application --catalog change.json --audit-jwks pinned.json --export checkout.json --export payments.json")
}

type applicationReceipt struct {
	IdentityID  string    `json:"identity_id"`
	GeneratedAt time.Time `json:"generated_at"`
	BOMSHA256   string    `json:"bom_sha256"`
}

type offlineComparison struct {
	cbom.CatalogComparison
	CatalogSHA256 string               `json:"catalog_sha256"`
	Receipts      []applicationReceipt `json:"receipts"`
}

func runCompareApplication(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom compare-application", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catalog := fs.String("catalog", "", "the independent expected service list")
	jwks := fs.String("audit-jwks", "", "previously pinned public audit keys")
	var exports []string
	fs.Func("export", "signed identity export, repeat for each identity", func(value string) error {
		if value == "" {
			return errors.New("supply an export file name")
		}
		exports = append(exports, value)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *catalog == "" || *jwks == "" || fs.NArg() != 0 {
		compareApplicationUsage(stderr)
		return 2
	}
	result, err := compareSignedExports(*catalog, *jwks, exports)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		_, _ = fmt.Fprintf(stderr, "error writing comparison: %v\n", err)
		return 1
	}
	if result.State != "verified" && result.State != "rolled_back" {
		return 3
	}
	return 0
}

func compareSignedExports(catalogPath, keyPath string, paths []string) (offlineComparison, error) {
	var out offlineComparison
	raw, err := readCBOMVerifyFile(catalogPath)
	if err != nil {
		return out, fmt.Errorf("read catalog: %w", err)
	}
	var catalog cbom.ApplicationCatalog
	if err := decodeCatalog(raw, &catalog); err != nil {
		return out, fmt.Errorf("invalid catalog: %w", err)
	}
	out.CatalogSHA256 = "sha256:" + crypto.SHA256Hex(raw)
	pin, err := readCBOMVerifyFile(keyPath)
	if err != nil {
		return out, fmt.Errorf("read audit keys: %w", err)
	}
	keys, err := jose.ParseJWKSet(pin)
	if err != nil {
		return out, fmt.Errorf("parse audit keys: %w", err)
	}
	out.Receipts = []applicationReceipt{}
	readings := make([]cbom.ApplicationReading, 0, len(paths))
	for _, path := range paths {
		doc, err := verifyCBOMCycloneDXExport(path, keys)
		if err != nil {
			return out, fmt.Errorf("verify %q: %w", path, err)
		}
		if _, err := keys.VerifyJSF(doc); err != nil {
			return out, fmt.Errorf("verify embedded signature of %q: %w", path, err)
		}
		r, err := readApplicationEvidence(doc)
		if err != nil {
			return out, fmt.Errorf("read %q: %w", path, err)
		}
		out.Receipts = append(out.Receipts, applicationReceipt{IdentityID: r.IdentityID, GeneratedAt: r.GeneratedAt, BOMSHA256: "sha256:" + crypto.SHA256Hex(doc)})
		readings = append(readings, r)
	}
	out.CatalogComparison, err = cbom.CompareApplication(time.Now().UTC(), catalog, readings)
	return out, err
}

// Canonicalization refuses repeated fields and additional documents.
// Go also accepts case-insensitive aliases for struct fields. Restrict the
// spelling of catalog keys before decoding to avoid a second "COMPLETE".
func decodeCatalog(raw []byte, dst *cbom.ApplicationCatalog) error {
	if _, err := jose.Canonicalize(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return err
	}
	if !catalogKeyNames(tree) {
		return errors.New("use lowercase catalog field names")
	}
	return nil
}

func catalogKeyNames(node any) bool {
	switch value := node.(type) {
	case []any:
		for _, item := range value {
			if !catalogKeyNames(item) {
				return false
			}
		}
	case map[string]any:
		for key, item := range value {
			for _, ch := range key {
				if ch != '_' && (ch < 'a' || ch > 'z') {
					return false
				}
			}
			if !catalogKeyNames(item) {
				return false
			}
		}
	}
	return true
}

func readApplicationEvidence(doc []byte) (cbom.ApplicationReading, error) {
	var bill cbom.CycloneDXBOM
	var reading cbom.ApplicationReading
	if err := json.Unmarshal(doc, &bill); err != nil {
		return reading, err
	}
	if bill.BOMFormat != "CycloneDX" || bill.SpecVersion != cbom.CycloneDXSpecVersion {
		return reading, errors.New("expected a CycloneDX 1.6 application export")
	}
	var ids, evidence []string
	for _, p := range bill.Metadata.Properties {
		switch p.Name {
		case cbom.ApplicationIdentityProperty:
			ids = append(ids, p.Value)
		case cbom.ApplicationEvidenceProperty:
			evidence = append(evidence, p.Value)
		}
	}
	if len(ids) != 1 || len(evidence) != 1 || ids[0] == "" {
		return reading, errors.New("expected one application identity and one evidence record")
	}
	if err := json.Unmarshal([]byte(evidence[0]), &reading); err != nil {
		return reading, err
	}
	if reading.IdentityID != ids[0] {
		return reading, errors.New("identity and application evidence disagree")
	}
	return reading, nil
}
