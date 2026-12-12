// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
)

const clientReceiptMember = "client-receipts.json"
const maxClientReceiptBytes = 4 << 20

// A collector can concatenate original JSON objects from both reviews.
// Hash each object's exact bytes so the array order and delimiters can
// change without rewriting any individual receipt.
func readClientReceipts(data []byte) (map[string]cbom.ClientReport, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.New("expected an array of original client receipts")
	}
	rows := map[string]cbom.ClientReport{}
	for d.More() {
		if len(rows) >= 2*cbom.MaxClientChecks {
			return nil, errors.New("too many client receipts for two reviews")
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return nil, err
		}
		digest := "sha256:" + crypto.SHA256Hex(raw)
		if _, ok := rows[digest]; ok {
			return nil, errors.New("supply each original client receipt once")
		}
		row, err := cbom.DecodeClientReceipt(raw)
		if err != nil {
			return nil, fmt.Errorf("client receipt %d: %w", len(rows)+1, err)
		}
		row.EvidenceDigest = digest
		rows[digest] = row
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim(']') || len(rows) == 0 || d.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("expected one complete, nonempty array of client results")
	}
	return rows, nil
}

func (p *applicationPair) checkClientReceipts(paths applicationFiles, after *checkedApplication) error {
	if paths.clientFile != "" {
		data, err := readCBOMVerifyFile(paths.clientFile)
		if err != nil {
			return err
		}
		p.clientReceipts = data
	}
	if p.clientReceipts == nil {
		if paths.requireClients {
			return errors.New("supply original client receipts for the selected application")
		}
		return nil
	}
	if len(p.clientReceipts) > maxClientReceiptBytes || len(p.files.byDigest)+len(p.records.byDigest) >= maxTraceFiles || uint64(len(p.clientReceipts)) > cbomVerifyFileLimit-p.files.size-p.records.size {
		return errors.New("client receipts must fit within 4 MiB and the combined 1024 file and 64 MiB limit")
	}
	rows, err := readClientReceipts(p.clientReceipts)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, snapshot := range []*checkedApplication{after, after.Before} {
		if snapshot == nil {
			continue
		}
		for _, s := range snapshot.proof.Selected.Catalog.Services {
			if paths.requireClients && len(s.Certificates) == 0 {
				return fmt.Errorf("service %q has no certificate to check", s.Service)
			}
			for _, c := range s.Certificates {
				if paths.requireClients && (len(c.Clients) == 0 || len(c.ClientReports) != len(c.Clients)*len(c.Targets)) {
					return fmt.Errorf("provide client versions and results for every target of %q in review %q", c.IdentityID, snapshot.ReviewID)
				}
				for _, want := range c.ClientReports {
					row, ok := rows[want.EvidenceDigest]
					// Normalize time zones before comparing the entire row.
					row.ObservedAt = row.ObservedAt.UTC()
					want.ObservedAt = want.ObservedAt.UTC()
					if !ok || row != want {
						return fmt.Errorf("missing or conflicting receipt %s for client %q on target %q", want.EvidenceDigest, want.Client, want.TargetID)
					}
					used[want.EvidenceDigest] = true
					snapshot.VerifiedClientReceipts++
				}
			}
		}
	}
	if len(used) != len(rows) {
		return errors.New("an original client receipt matches neither selected report")
	}
	return nil
}
