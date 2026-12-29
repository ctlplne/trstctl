// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/ca/vaultpki"
)

func runVaultRecovery(args []string, stdout, stderr io.Writer) error {
	var snapshot vaultpki.AuditSnapshot
	fs := flag.NewFlagSet("trstctl vault-recovery", flag.ContinueOnError)
	fs.SetOutput(stderr)
	log := fs.String("audit-log", "", "private, closed JSONL snapshot from the original audit device")
	fs.StringVar(&snapshot.Directory, "directory", "", "absolute directory for the new private receipt")
	fs.StringVar(&snapshot.Reference, "reference", "", "X-Correlation-Id from Approvals")
	fs.StringVar(&snapshot.Mount, "mount", "", "original PKI mount")
	fs.StringVar(&snapshot.Role, "role", "", "original signing role")
	fs.StringVar(&snapshot.AccessorHMAC, "accessor-hmac", "", "signing_accessor_hmac from the original audit device")
	fs.StringVar(&snapshot.Serial, "serial", "", "original serial as lowercase colon-separated bytes")
	fs.BoolVar(&snapshot.Refusal, "refusal", false, "stage a refusal to check before a separately authorized signing attempt, instead of a serial")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || *log == "" {
		return errors.New("run trstctl vault-recovery --help for the required snapshot and signing details")
	}
	if err := snapshot.Prepare(*log); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "Saved one private receipt. Make it available read-only to the configured issuer, then check recovery evidence in Approvals. Vault verification is still required.")
	return err
}
