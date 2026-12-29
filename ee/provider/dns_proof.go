// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/tenantnames"
)

// EventDNSNameProofChecked records that a name became proven or stopped being proven.
const EventDNSNameProofChecked = "provider.dns_name_proof_checked"

// proofCheckEvery is how often the TXT record of every permitted name is looked up again.
const proofCheckEvery = 24 * time.Hour

// proofRecord is the TXT record that shows who controls a domain: whoever can publish it in
// the domain's zone, with a value that is this customer's and no other's.
func proofRecord(tenantID, name string) (record, value string) {
	sum := crypto.SHA256Hex([]byte("trstctl/domain-proof/v1\x00" + tenantID + "\x00" + name))
	return "_trstctl-domain." + name, "trstctl-domain=" + sum
}

// proven looks the record up. A failure to reach the DNS is an error and proves nothing
// either way.
func (d *DNSNames) proven(ctx context.Context, tenantID, name string) (bool, error) {
	lookup := d.LookupTXT
	if lookup == nil {
		lookup = netsec.ExactResolver{}.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	record, value := proofRecord(tenantID, name)
	values, err := lookup(ctx, record)
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("provider: look up %s: %w", record, err)
	}
	return slices.Contains(values, value), nil
}

// unproven says which record to publish.
func unproven(tenantID, name string) error {
	record, value := proofRecord(tenantID, name)
	return fmt.Errorf("%w: publish a TXT record %s with the value %s, then try again", tenantnames.ErrUnproven, record, value)
}

// check looks one recorded name up again and records a change.
func (d *DNSNames) check(ctx context.Context, tenantID string, n DNSName, key string, audit AuditEvent) error {
	proven, err := d.proven(ctx, tenantID, n.Name)
	if err != nil {
		return err
	}
	if proven == n.Proven && n.ProofSince != nil {
		return nil
	}
	return d.appendChange(ctx, EventDNSNameProofChecked, tenantID, DNSNameChange{Name: n.Name, Proven: proven}, key, audit)
}

// DNSProofChecker looks every permitted name up once a day.
type DNSProofChecker struct {
	Names *DNSNames
	Store Store
	Log   *slog.Logger
}

// Name identifies the worker.
func (w *DNSProofChecker) Name() string { return "provider.dns_name_proof" }

// Run checks until ctx ends.
func (w *DNSProofChecker) Run(ctx context.Context) error {
	ticker := time.NewTicker(proofCheckEvery)
	defer ticker.Stop()
	for {
		if err := w.Sweep(ctx); err != nil && ctx.Err() == nil && w.Log != nil {
			w.Log.Warn("a customer's domain could not be checked; it is tried again", slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Sweep checks the held names of every customer. One that cannot be checked keeps its state.
func (w *DNSProofChecker) Sweep(ctx context.Context) error {
	customers, err := w.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failed []error
	for _, customer := range customers {
		if customer.Status != TenantActive && customer.Status != TenantSuspended {
			continue
		}
		names, err := w.Names.list(ctx, customer.ID)
		if err != nil {
			return err
		}
		for _, n := range names {
			if n.State != dnsNameHeld {
				continue
			}
			key := "daily\x00" + time.Now().UTC().Format(time.RFC3339Nano)
			audit := AuditEvent{OperatorID: "daily-check"}
			if err := w.Names.check(ctx, customer.ID, n, key, audit); err != nil {
				failed = append(failed, err)
			}
		}
	}
	return errors.Join(failed...)
}
