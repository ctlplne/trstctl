// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"trstctl.com/trstctl/internal/agentid/receiver"
	"trstctl.com/trstctl/internal/inputtext"
)

// "agent-delegation verify" is the check of a service that receives a delegated
// call. It reads files that the other agent-delegation commands write and asks
// no server.

// Exit codes of the check: a script acts only on 0.
const (
	verifyAllowed = 0
	verifyFailed  = 1
	verifyUsage   = 2
	verifyRefused = 3
)

func agentDelegationVerifyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli agent-delegation verify --tenant <tenant> --credential credential.json --chain chain.json --issuing-ca ca.json --roots roots.json --status status.json [--scope s] [--tool t] [--audience a] [--caller agent]")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli agent-delegation verify --tenant $TRSTCTL_TENANT --credential credential.json --chain chain.json --issuing-ca ca.json --roots roots.json --status status.json --scope invoices.read")
	_, _ = fmt.Fprintln(w, "\nChecks a delegated call offline: the chain, its limits, audience, end and withdrawal. Exit 0 only when the call may be honored, 3 when refused.")
	_, _ = fmt.Fprintln(w, "The files are what 'credential get', 'chain get', 'issuing-ca get', 'roots list' and 'credential status' print. --credential also takes PEM or DER.")
}

func runAgentDelegationVerify(args []string, tenant string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-delegation verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var in receiver.Input
	fs.StringVar(&tenant, "tenant", tenant, "the organization whose credential this is")
	credential := fs.String("credential", "", "the presented credential")
	chain := fs.String("chain", "", "its delegation chain")
	issuingCA := fs.String("issuing-ca", "", "the pinned agent issuing CA")
	roots := fs.String("roots", "", "the pinned root anchors")
	status := fs.String("status", "", "the credential's status, just read")
	maxAge := fs.Duration("max-status-age", time.Minute, "how old the status may be")
	fs.StringVar(&in.Scope, "scope", "", "the scope the call needs")
	fs.StringVar(&in.Tool, "tool", "", "the tool the call uses")
	fs.StringVar(&in.Audience, "audience", "", "the name this service is known by")
	fs.StringVar(&in.Caller, "caller", "", "the agent ID that the connection proved")
	if err := fs.Parse(args); err != nil {
		return verifyUsage
	}
	if tenant == "" || *credential == "" || *chain == "" || *issuingCA == "" || *roots == "" || *status == "" || fs.NArg() != 0 {
		agentDelegationVerifyUsage(stderr)
		return verifyUsage
	}
	in.TenantID, in.Now = tenant, time.Now()
	if err := readCallFiles(&in, *credential, *chain, *issuingCA, *roots, *status, *maxAge); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return verifyFailed
	}
	answer := receiver.Check(in)
	out, err := json.MarshalIndent(answer, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return verifyFailed
	}
	_, _ = fmt.Fprintln(stdout, string(out))
	if !answer.Allowed {
		return verifyRefused
	}
	return verifyAllowed
}

func readCallFiles(in *receiver.Input, credential, chain, issuingCA, roots, status string, maxAge time.Duration) error {
	read := func(path string) ([]byte, error) {
		f, err := os.Open(path) // #nosec G304 -- operator-named input file (CWE-22)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		raw, err := io.ReadAll(io.LimitReader(f, delegationFileLimit+1))
		if err == nil && len(raw) > delegationFileLimit {
			err = fmt.Errorf("%s is larger than %d bytes", path, delegationFileLimit)
		}
		return raw, err
	}
	decode := func(path string, into any) error {
		raw, err := read(path)
		if err != nil {
			return err
		}
		if err := errors.Join(inputtext.SavedFile(raw), json.Unmarshal(raw, into)); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	}
	raw, err := read(credential)
	if err != nil {
		return err
	}
	var got struct {
		DER []byte `json:"credential_der"`
	}
	switch block, _ := pem.Decode(raw); {
	case block != nil:
		in.Credential = block.Bytes
	case json.Unmarshal(raw, &got) == nil:
		if err := inputtext.SavedFile(raw); err != nil {
			return fmt.Errorf("%s: %w", credential, err)
		}
		in.Credential = got.DER
	default:
		in.Credential = raw
	}
	var records struct {
		Records [][]byte `json:"records"`
	}
	var ca struct {
		DER []byte `json:"certificate_der"`
	}
	var anchors struct {
		Anchors []struct {
			DER []byte `json:"public_der"`
		} `json:"anchors"`
	}
	var current struct {
		Status    string    `json:"status"`
		SHA256    string    `json:"credential_sha256"`
		CheckedAt time.Time `json:"checked_at"`
	}
	if err := errors.Join(decode(chain, &records), decode(issuingCA, &ca), decode(roots, &anchors), decode(status, &current)); err != nil {
		return err
	}
	in.Chain, in.IssuingCA = records.Records, ca.DER
	for _, a := range anchors.Anchors {
		in.Roots = append(in.Roots, a.DER)
	}
	// A status that was read long ago says nothing about a withdrawal since.
	if age := in.Now.Sub(current.CheckedAt); age <= maxAge && age > -maxAge {
		in.Status, in.StatusSHA256 = current.Status, current.SHA256
	}
	return nil
}
