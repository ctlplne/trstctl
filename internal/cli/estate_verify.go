// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// estate verify-evidence re-checks a saved evidence package of several
// installations on this machine. It needs no license and no server: the person
// who receives a package is often not the one who made it.

// The most a table may unpack to.
const estateTableLimit = 512 << 20

type estateEvidenceManifest struct {
	Format        string `json:"format"`
	MadeAt        string `json:"made_at"`
	MadeBy        string `json:"made_by"`
	Scope         string `json:"scope"`
	Installations []struct {
		Name         string   `json:"name"`
		BusinessUnit string   `json:"business_unit"`
		DataTakenAt  string   `json:"data_taken_at"`
		Entries      int      `json:"entries"`
		Missing      []string `json:"missing"`
	} `json:"installations"`
	NotCovered    []string `json:"not_covered"`
	OpenConflicts int      `json:"open_conflicts"`
	Rows          int      `json:"rows"`
	TableSHA256   string   `json:"table_sha256"`
}

func estateVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli estate verify-evidence --package <file> --audit-jwks <file> [--table-out <file>]")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'estate evidence' offline: the signature over its manifest with the audit")
	_, _ = fmt.Fprintln(w, "evidence keys that you pinned separately ('audit verification-keys' of the center), and that the table is")
	_, _ = fmt.Fprintln(w, "the one the manifest names. It says what the package covers and what it does not. --table-out writes the")
	_, _ = fmt.Fprintln(w, "verified table. Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli estate verify-evidence --package evidence.json --audit-jwks center.jwks.json --table-out estate.csv")
}

func runEstateVerifyEvidence(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("estate verify-evidence", flag.ContinueOnError)
	fs.SetOutput(stderr)
	packageFile := fs.String("package", "", "a file saved from 'estate evidence'")
	jwksFile := fs.String("audit-jwks", "", "the center's audit evidence public JWK set, pinned separately")
	tableOut := fs.String("table-out", "", "write the verified table (CSV) to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *packageFile == "" || *jwksFile == "" || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --package and --audit-jwks are required, and nothing else but --table-out")
		return 2
	}
	manifest, table, err := verifyEstateEvidence(*packageFile, *jwksFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "verified: estate evidence made %s by %s, covering %s, %d rows, signed by the pinned audit evidence key\n",
		manifest.MadeAt, manifest.MadeBy, manifest.Scope, manifest.Rows)
	for _, i := range manifest.Installations {
		at := i.DataTakenAt
		if at == "" {
			at = "no data"
		}
		_, _ = fmt.Fprintf(stdout, "  %s (%s): %d entries, data from %s\n", i.Name, i.BusinessUnit, i.Entries, at)
	}
	_, _ = fmt.Fprintf(stdout, "  open disagreements: %d\n  not covered:\n", manifest.OpenConflicts)
	for _, line := range manifest.NotCovered {
		_, _ = fmt.Fprintf(stdout, "    %s\n", line)
	}
	if *tableOut != "" {
		if err := os.WriteFile(*tableOut, table, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: write the table: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "  verified table written to %s\n", *tableOut)
	}
	return 0
}

func verifyEstateEvidence(packagePath, jwksPath string) (estateEvidenceManifest, []byte, error) {
	var manifest estateEvidenceManifest
	jwks, err := readCBOMVerifyFile(jwksPath)
	if err != nil {
		return manifest, nil, fmt.Errorf("read audit JWK set: %w", err)
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return manifest, nil, fmt.Errorf("parse audit JWK set: %w", err)
	}
	raw, err := readCBOMVerifyFile(packagePath)
	if err != nil {
		return manifest, nil, fmt.Errorf("read package: %w", err)
	}
	var saved struct {
		Format string `json:"format"`
		Signed string `json:"signed"`
		Table  string `json:"table"`
	}
	if err := decodeSaved(raw, &saved, "format", "signed", "table"); err != nil {
		return manifest, nil, fmt.Errorf("read package: %w", err)
	}
	if saved.Signed == "" || saved.Table == "" {
		return manifest, nil, errors.New("this is not an evidence package; save the whole 'estate evidence' answer")
	}
	payload, err := keys.VerifyArtifact(saved.Signed, jose.ArtifactEstateEvidence)
	if err != nil {
		return manifest, nil, fmt.Errorf("the signature does not verify with the pinned keys: %w", err)
	}
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return manifest, nil, fmt.Errorf("read the signed manifest: %w", err)
	}
	packed, err := base64.StdEncoding.DecodeString(saved.Table)
	if err != nil || crypto.SHA256Hex(packed) != manifest.TableSHA256 {
		return manifest, nil, errors.New("the table is not the one the signature covers: the package was changed")
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return manifest, nil, fmt.Errorf("unpack the table: %w", err)
	}
	table, err := io.ReadAll(io.LimitReader(zr, estateTableLimit+1))
	if err != nil || len(table) > estateTableLimit {
		return manifest, nil, errors.New("the table cannot be unpacked, or is too large")
	}
	rows, err := csv.NewReader(bytes.NewReader(table)).ReadAll()
	if err != nil || len(rows)-1 != manifest.Rows {
		return manifest, nil, errors.New("the table does not hold the rows that the manifest counts")
	}
	if saved.Format != manifest.Format {
		return manifest, nil, changedCopy("format")
	}
	return manifest, table, nil
}
