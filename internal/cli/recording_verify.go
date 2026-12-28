// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"flag"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/recordingproof"
)

// access sessions verify-recording re-checks a saved recording export offline.

func recordingVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli access sessions verify-recording --export <file> --audit-jwks <file>")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'access sessions recording-export' offline: the signature over its manifest with")
	_, _ = fmt.Fprintln(w, "the audit evidence keys that you pinned separately ('audit verification-keys'), and that the frames are")
	_, _ = fmt.Fprintln(w, "the ones the manifest names. It prints the manifest's digest, under which a case export names the")
	_, _ = fmt.Fprintln(w, "recording. Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli access sessions verify-recording --export session.json --audit-jwks audit.jwks.json")
}

func runRecordingVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access sessions verify-recording", flag.ContinueOnError)
	fs.SetOutput(stderr)
	exportFile := fs.String("export", "", "a file saved from 'access sessions recording-export'")
	jwksFile := fs.String("audit-jwks", "", "the audit evidence public JWK set, pinned separately")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *exportFile == "" || *jwksFile == "" || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --export and --audit-jwks are required")
		return 2
	}
	verified, err := verifyRecordingExport(*exportFile, *jwksFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	m := verified.Manifest
	_, _ = fmt.Fprintf(stdout, "verified: recording of session %s, %d pieces, sealed %s, signed by the pinned audit evidence key\n",
		m.SessionID, len(m.Chunks), m.SealedAt.UTC().Format("2006-01-02T15:04:05Z"))
	_, _ = fmt.Fprintf(stdout, "  manifest sha256:%s\n", verified.SHA256)
	if !m.FinalReceived {
		_, _ = fmt.Fprintln(stdout, "  the last piece never arrived: what happened at the end of the session may be missing")
	}
	return 0
}

func verifyRecordingExport(exportPath, jwksPath string) (recordingproof.Verified, error) {
	jwks, err := readCBOMVerifyFile(jwksPath)
	if err != nil {
		return recordingproof.Verified{}, fmt.Errorf("read audit JWK set: %w", err)
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return recordingproof.Verified{}, fmt.Errorf("parse audit JWK set: %w", err)
	}
	raw, err := readCBOMVerifyFile(exportPath)
	if err != nil {
		return recordingproof.Verified{}, fmt.Errorf("read export: %w", err)
	}
	return recordingproof.Verify(raw, keys)
}
