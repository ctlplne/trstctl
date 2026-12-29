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

// adcs-forests verify-evidence re-checks the saved evidence of a migration across
// forests on this machine. It needs no license and no server: the person who
// receives it is often not the one who made it.

const adcsForestsTableLimit = 512 << 20

type adcsForestsEvidence struct {
	Format  string `json:"format"`
	MadeAt  string `json:"made_at"`
	MadeBy  string `json:"made_by"`
	Program string `json:"program"`
	Forests []struct {
		Forest string `json:"forest"`
		Reach  struct {
			Known bool   `json:"known"`
			Why   string `json:"why"`
		} `json:"reach"`
		Authorities []struct {
			CAConfig  string `json:"ca_config"`
			RetiredAt string `json:"retired_at"`
			Remaining int    `json:"certificates_not_moved"`
			Groups    []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			} `json:"groups"`
		} `json:"authorities"`
	} `json:"forests"`
	NotCovered  []string `json:"not_covered"`
	Rows        int      `json:"rows"`
	TableSHA256 string   `json:"table_sha256"`
}

func adcsForestsVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli adcs-forests verify-evidence --package <file> --audit-jwks <file> [--table-out <file>]")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'adcs-forests programs evidence' offline: the signature over its manifest with the")
	_, _ = fmt.Fprintln(w, "audit evidence keys that you pinned separately ('audit verification-keys'), and that the table is the one the")
	_, _ = fmt.Fprintln(w, "manifest names. It says what each forest was and what the evidence does not cover. --table-out writes the")
	_, _ = fmt.Fprintln(w, "verified table. Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli adcs-forests verify-evidence --package evidence.json --audit-jwks audit.jwks.json --table-out certificates.csv")
}

func runADCSForestsVerifyEvidence(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adcs-forests verify-evidence", flag.ContinueOnError)
	fs.SetOutput(stderr)
	packageFile := fs.String("package", "", "a file saved from 'adcs-forests programs evidence'")
	jwksFile := fs.String("audit-jwks", "", "the installation's audit evidence public JWK set, pinned separately")
	tableOut := fs.String("table-out", "", "write the verified table (CSV) to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *packageFile == "" || *jwksFile == "" || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --package and --audit-jwks are required, and nothing else but --table-out")
		return 2
	}
	manifest, table, err := verifyADCSForestsEvidence(*packageFile, *jwksFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "verified: forest migration %q, evidence made %s by %s, %d certificates, signed by the pinned audit evidence key\n",
		manifest.Program, manifest.MadeAt, manifest.MadeBy, manifest.Rows)
	for _, f := range manifest.Forests {
		known := "known"
		if !f.Reach.Known {
			known = "unknown when made: " + f.Reach.Why
		}
		_, _ = fmt.Fprintf(stdout, "  %s (%s)\n", f.Forest, known)
		for _, a := range f.Authorities {
			state := "not retired"
			if a.RetiredAt != "" {
				state = "retired " + a.RetiredAt
			}
			groups := ""
			for _, g := range a.Groups {
				groups += " " + g.Name + ": " + g.State + ";"
			}
			_, _ = fmt.Fprintf(stdout, "    %s: %s, %d certificates not moved;%s\n", a.CAConfig, state, a.Remaining, groups)
		}
	}
	_, _ = fmt.Fprintln(stdout, "  not covered:")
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

func verifyADCSForestsEvidence(packagePath, jwksPath string) (adcsForestsEvidence, []byte, error) {
	var manifest adcsForestsEvidence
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
		return manifest, nil, errors.New("this is not an evidence package; save the whole 'adcs-forests programs evidence' answer")
	}
	payload, err := keys.VerifyArtifact(saved.Signed, jose.ArtifactADCSForestsEvidence)
	if err != nil {
		return manifest, nil, fmt.Errorf("the signature does not verify with the pinned keys: %w", err)
	}
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return manifest, nil, fmt.Errorf("read the signed manifest: %w", err)
	}
	if saved.Format != "" && saved.Format != manifest.Format {
		return manifest, nil, changedCopy("format")
	}
	packed, err := base64.StdEncoding.DecodeString(saved.Table)
	if err != nil || crypto.SHA256Hex(packed) != manifest.TableSHA256 {
		return manifest, nil, errors.New("the table is not the one the signature covers: the package was changed")
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return manifest, nil, fmt.Errorf("unpack the table: %w", err)
	}
	table, err := io.ReadAll(io.LimitReader(zr, adcsForestsTableLimit+1))
	if err != nil || len(table) > adcsForestsTableLimit {
		return manifest, nil, errors.New("the table cannot be unpacked, or is too large")
	}
	rows, err := csv.NewReader(bytes.NewReader(table)).ReadAll()
	if err != nil || len(rows)-1 != manifest.Rows {
		return manifest, nil, errors.New("the table does not hold the rows that the manifest counts")
	}
	return manifest, table, nil
}
