// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// access campaigns verify-result re-checks a saved result of a recurring access
// review on this machine. It needs no license and no server: the auditor who
// receives a result is not the one who made it.

type accessCampaignResult struct {
	Format   string `json:"format"`
	MadeAt   string `json:"made_at"`
	Campaign struct {
		Definition struct {
			Name string `json:"name"`
		} `json:"definition"`
	} `json:"campaign"`
	Round struct {
		Number    int    `json:"number"`
		StartedAt string `json:"started_at"`
		ClosedAt  string `json:"closed_at"`
		Counts    struct {
			Rows      int `json:"rows"`
			Waiting   int `json:"waiting"`
			Kept      int `json:"kept"`
			Withdrawn int `json:"withdrawn"`
			Excepted  int `json:"excepted"`
		} `json:"counts"`
	} `json:"round"`
	Exceptions []struct {
		Name        string `json:"display_name"`
		Accountable string `json:"accountable"`
		EndsAt      string `json:"ends_at"`
		Reason      string `json:"reason"`
	} `json:"exceptions"`
	StayedOpen []string `json:"stayed_open"`
	NotDecided []string `json:"not_decided"`
}

func accessCampaignVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli access campaigns verify-result --result <file> --audit-jwks <file>")
	_, _ = fmt.Fprintln(w, "\nVerifies a file saved from 'access campaigns result' offline: the signature over the result with the")
	_, _ = fmt.Fprintln(w, "audit evidence keys that you pinned separately ('audit verification-keys'), and that the readable result")
	_, _ = fmt.Fprintln(w, "in the file is the signed one. It says what stayed open and what nobody decided. Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli access campaigns verify-result --result q1.json --audit-jwks audit.jwks.json")
}

func runAccessCampaignVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access campaigns verify-result", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resultFile := fs.String("result", "", "a file saved from 'access campaigns result'")
	jwksFile := fs.String("audit-jwks", "", "the audit evidence public JWK set, pinned separately")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *resultFile == "" || *jwksFile == "" || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --result and --audit-jwks are required")
		return 2
	}
	out, err := verifyAccessCampaignResult(*resultFile, *jwksFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	c := out.Round.Counts
	_, _ = fmt.Fprintf(stdout, "verified: access review %q, round %d, started %s, closed %s, made %s, signed by the pinned audit evidence key\n",
		out.Campaign.Definition.Name, out.Round.Number, out.Round.StartedAt, out.Round.ClosedAt, out.MadeAt)
	_, _ = fmt.Fprintf(stdout, "  rows %d: kept %d, withdrawn %d, exceptions %d, not decided %d\n", c.Rows, c.Kept, c.Withdrawn, c.Excepted, c.Waiting)
	for _, x := range out.Exceptions {
		_, _ = fmt.Fprintf(stdout, "  exception: %s until %s, %s answers for it: %s\n", x.Name, x.EndsAt, x.Accountable, x.Reason)
	}
	_, _ = fmt.Fprintf(stdout, "  withdrawals that stayed open: %d\n", len(out.StayedOpen))
	for _, ref := range out.StayedOpen {
		_, _ = fmt.Fprintf(stdout, "    %s\n", ref)
	}
	return 0
}

func verifyAccessCampaignResult(resultPath, jwksPath string) (accessCampaignResult, error) {
	var out accessCampaignResult
	jwks, err := readCBOMVerifyFile(jwksPath)
	if err != nil {
		return out, fmt.Errorf("read audit JWK set: %w", err)
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return out, fmt.Errorf("parse audit JWK set: %w", err)
	}
	raw, err := readCBOMVerifyFile(resultPath)
	if err != nil {
		return out, fmt.Errorf("read result: %w", err)
	}
	var saved struct {
		Artifact  string          `json:"artifact"`
		Result    json.RawMessage `json:"result"`
		Signature string          `json:"signature"`
	}
	if err := decodeSaved(raw, &saved, "artifact", "result", "signature"); err != nil {
		return out, fmt.Errorf("read result: %w", err)
	}
	if saved.Artifact != "" && saved.Artifact != jose.ArtifactAccessCampaignResult {
		return out, changedCopy("artifact")
	}
	if saved.Signature == "" || len(saved.Result) == 0 {
		return out, errors.New("this is not a review result; save the whole 'access campaigns result' answer")
	}
	payload, err := keys.VerifyArtifact(saved.Signature, jose.ArtifactAccessCampaignResult)
	if err != nil {
		return out, fmt.Errorf("the signature does not verify with the pinned keys: %w", err)
	}
	var shown, signed bytes.Buffer
	if json.Compact(&shown, saved.Result) != nil || json.Compact(&signed, payload) != nil || !bytes.Equal(shown.Bytes(), signed.Bytes()) {
		return out, errors.New("the readable result is not the one the signature covers: the file was changed")
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return out, fmt.Errorf("read the signed result: %w", err)
	}
	return out, nil
}
