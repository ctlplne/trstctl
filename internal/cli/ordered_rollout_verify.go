// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// ordered-rollouts verify-record checks a saved run record on this machine
// against the audit signing keys that the operator pinned. Nothing is sent.

func orderedRolloutVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli ordered-rollouts verify-record --record <file> --audit-jwks <file>")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'ordered-rollouts run-record' offline: the signature over the record with the")
	_, _ = fmt.Fprintln(w, "audit signing keys that you saved and pinned separately. Nothing is sent anywhere.")
}

func runOrderedRolloutRecordVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ordered-rollouts verify-record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	recordFile := fs.String("record", "", "a file saved from 'ordered-rollouts run-record'")
	keysFile := fs.String("audit-jwks", "", "the audit signing keys that you pinned separately")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *recordFile == "" || *keysFile == "" {
		_, _ = fmt.Fprintln(stderr, "error: --record and --audit-jwks are required")
		return 2
	}
	raw, err := os.ReadFile(*recordFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: read record: %v\n", err)
		return 1
	}
	rawKeys, err := os.ReadFile(*keysFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: read audit keys: %v\n", err)
		return 1
	}
	keys, err := jose.ParseJWKSet(rawKeys)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: read audit keys: %v\n", err)
		return 1
	}
	var file struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || file.Signature == "" {
		_, _ = fmt.Fprintln(stderr, "error: this file is not a run record with its signature")
		return 1
	}
	payload, err := keys.VerifyArtifact(file.Signature, jose.ArtifactOrderedRolloutRecord)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: the signature does not verify with these keys: %v\n", err)
		return 1
	}
	var record struct {
		TenantID string `json:"tenant_id"`
		Run      struct {
			ID             string `json:"id"`
			Step           string `json:"step"`
			Status         string `json:"status"`
			OldFingerprint string `json:"old_fingerprint"`
			NewFingerprint string `json:"new_fingerprint"`
		} `json:"run"`
	}
	if err := json.Unmarshal(payload, &record); err != nil || record.Run.ID == "" {
		_, _ = fmt.Fprintln(stderr, "error: the signed content is not a run record")
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "verified: run %s of tenant %s, step %s\n", record.Run.ID, record.TenantID, record.Run.Step)
	_, _ = fmt.Fprintf(stdout, "  old certificate %s\n  new certificate %s\n", record.Run.OldFingerprint, record.Run.NewFingerprint)
	_, _ = fmt.Fprintln(stdout, "  Only the signed content counts; print it from the signature, not from the unsigned copy beside it.")
	return 0
}
