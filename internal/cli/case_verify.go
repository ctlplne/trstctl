// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// access cases verify-export re-checks a saved case export offline. Whoever
// receives one checks it without a server and without a license.
const caseDocumentLimit = 256 << 20

type caseExportManifest struct {
	Format         string   `json:"format"`
	CaseID         string   `json:"case_id"`
	State          string   `json:"state"`
	Revision       int64    `json:"revision"`
	MadeAt         string   `json:"made_at"`
	MadeBy         string   `json:"made_by"`
	Recipient      string   `json:"recipient"`
	DocumentSHA256 string   `json:"document_sha256"`
	LeftOut        []string `json:"left_out"`
}

func caseVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli access cases verify-export --package <file> --audit-jwks <file> [--document-out <file>]")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'access cases export' offline: the signature over its manifest with the audit")
	_, _ = fmt.Fprintln(w, "evidence public keys you pinned, and that the document is the one the manifest names. It needs no license.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli access cases verify-export --package case.json --audit-jwks audit.jwks.json --document-out case-document.json")
}

func runCaseVerifyExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access cases verify-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	packageFile := fs.String("package", "", "a file saved from 'access cases export'")
	jwksFile := fs.String("audit-jwks", "", "the audit evidence public JWK set of the installation, pinned separately")
	documentOut := fs.String("document-out", "", "write the verified document (JSON) to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *packageFile == "" || *jwksFile == "" || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --package and --audit-jwks are required, and nothing else but --document-out")
		return 2
	}
	manifest, document, err := verifyCaseExport(*packageFile, *jwksFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "verified: case %s (%s, revision %d), exported %s by %s for %s, signed by the pinned audit evidence key\n",
		manifest.CaseID, manifest.State, manifest.Revision, manifest.MadeAt, manifest.MadeBy, manifest.Recipient)
	var named struct {
		Recordings []struct {
			SessionID      string `json:"session_id"`
			ManifestSHA256 string `json:"manifest_sha256"`
		} `json:"recordings"`
	}
	if err := json.Unmarshal(document, &named); err == nil {
		for _, r := range named.Recordings {
			_, _ = fmt.Fprintf(stdout, "  recording of session %s: manifest sha256:%s\n", r.SessionID, r.ManifestSHA256)
		}
	}
	_, _ = fmt.Fprintln(stdout, "  left out:")
	for _, line := range manifest.LeftOut {
		_, _ = fmt.Fprintf(stdout, "    %s\n", line)
	}
	if *documentOut != "" {
		if err := os.WriteFile(*documentOut, document, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: write the document: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "  verified document written to %s\n", *documentOut)
	}
	return 0
}

func verifyCaseExport(packagePath, jwksPath string) (caseExportManifest, []byte, error) {
	var manifest caseExportManifest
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
		Format   string   `json:"format"`
		Signed   string   `json:"signed"`
		Document string   `json:"document"`
		LeftOut  []string `json:"left_out"`
	}
	if err := decodeSaved(raw, &saved, "format", "signed", "document", "left_out"); err != nil {
		return manifest, nil, fmt.Errorf("read package: %w", err)
	}
	if saved.Signed == "" || saved.Document == "" {
		return manifest, nil, errors.New("this is not a case export; save the whole 'access cases export' answer")
	}
	payload, err := keys.VerifyArtifact(saved.Signed, jose.ArtifactPAMCaseExport)
	if err != nil {
		return manifest, nil, fmt.Errorf("the signature does not verify with the pinned keys: %w", err)
	}
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return manifest, nil, fmt.Errorf("read the signed manifest: %w", err)
	}
	packed, err := base64.StdEncoding.DecodeString(saved.Document)
	if err != nil || crypto.SHA256Hex(packed) != manifest.DocumentSHA256 {
		return manifest, nil, errors.New("the document is not the one the signature covers: the export was changed")
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return manifest, nil, fmt.Errorf("unpack the document: %w", err)
	}
	document, err := io.ReadAll(io.LimitReader(zr, caseDocumentLimit+1))
	if err != nil || len(document) > caseDocumentLimit || !json.Valid(document) {
		return manifest, nil, errors.New("the document cannot be unpacked, or is too large")
	}
	if saved.Format != manifest.Format {
		return manifest, nil, changedCopy("format")
	}
	var written struct {
		LeftOut []string `json:"left_out"`
	}
	if err := json.Unmarshal(document, &written); err != nil || !slices.Equal(written.LeftOut, saved.LeftOut) {
		return manifest, nil, changedCopy("left_out")
	}
	return manifest, document, nil
}
