// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/store"
)

// What the Workload API hands out is on record, can be revoked, and reaches the
// host agents that hold it.

// controlPlaneHost names the control plane's own socket on the record.
const controlPlaneHost = "control-plane"

func workloadHost(nodeID string) string {
	if nodeID == "" {
		return controlPlaneHost
	}
	return agentNameFromNode(nodeID)
}

func (s *Server) refuseHeldIdentity(ctx context.Context, tenantID, spiffeID string) error {
	hold, found, err := s.store.GetWorkloadRow(ctx, tenantID, store.WorkloadRowHold, spiffeID, "")
	if err == nil && found && hold.Held {
		return spiffe.ErrHeld
	}
	return err
}

func (s *Server) admitWorkloadIdentity(ctx context.Context, tenantID, spiffeID, nodeID string) error {
	if err := s.refuseHeldIdentity(ctx, tenantID, spiffeID); err != nil {
		return err
	}
	row, _, err := s.store.GetWorkloadRow(ctx, tenantID, store.WorkloadRowIdentity, spiffeID, workloadHost(nodeID))
	if err != nil {
		return err
	}
	if len(row.Live(time.Now())) >= store.MaxWorkloadSerials {
		return fmt.Errorf("server: %s already has %d unexpired certificates on this host; wait for them to expire or find what keeps asking",
			spiffeID, store.MaxWorkloadSerials)
	}
	return nil
}

func (s *Server) recordWorkloadIdentity(ctx context.Context, tenantID string, entry spiffe.RegistrationEntry, nodeID string, certDER []byte) error {
	info, err := certinfo.Inspect(certDER)
	if err != nil {
		return err
	}
	if err := s.orch.RecordWorkloadIdentityIssued(ctx, tenantID, projections.WorkloadIdentityIssued{
		Kind: "x509", CAID: spiffeCAID(tenantID), SPIFFEID: entry.SPIFFEID, Host: workloadHost(nodeID),
		EntryDigest: workloadEntryDigest(entry, time.Time{}), Serial: info.SerialNumber, NotAfter: info.NotAfter.UTC(),
	}); err != nil {
		return err
	}
	// The list the certificate names exists before the certificate is handed out.
	if s.spiffeRevoc != nil {
		if err := s.spiffeRevoc.ensureCRL(ctx, tenantID); err != nil {
			return fmt.Errorf("server: publish the Workload API revocation list: %w", err)
		}
	}
	// A revocation that arrived while this was signed has put it on the list; it is
	// not handed out.
	return s.refuseHeldIdentity(ctx, tenantID, entry.SPIFFEID)
}

// workloadEntryDigest changes when anything a host agent must act on changes:
// the entry itself, or a revocation or release of its identity.
func workloadEntryDigest(entry spiffe.RegistrationEntry, decided time.Time) string {
	selectors := slices.Clone(entry.Selectors)
	slices.Sort(selectors)
	var revision int64
	if !decided.IsZero() {
		revision = decided.UTC().UnixNano()
	}
	raw, _ := json.Marshal([]any{entry.SPIFFEID, selectors, int64(entry.X509TTL), revision})
	return crypto.SHA256Hex(raw)
}

// workloadEntries is what the host agent at nodeID may serve now.
func (s *Server) workloadEntries(ctx context.Context, tenantID, nodeID string) (*transport.WorkloadEntries, error) {
	if s.protocols == nil || s.protocols.spiffe == nil || s.protocols.spiffe.tenantID != tenantID {
		return &transport.WorkloadEntries{Digest: crypto.SHA256Hex(nil)}, nil
	}
	out := &transport.WorkloadEntries{}
	var digests []string
	for _, entry := range s.protocols.spiffe.entries {
		if entry.ParentID != nodeID {
			continue
		}
		hold, found, err := s.store.GetWorkloadRow(ctx, tenantID, store.WorkloadRowHold, entry.SPIFFEID, "")
		if err != nil {
			return nil, err
		}
		if found && hold.Held {
			continue
		}
		digest := workloadEntryDigest(entry, hold.UpdatedAt)
		out.Entries = append(out.Entries, transport.WorkloadEntry{SPIFFEID: entry.SPIFFEID, Digest: digest})
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	out.Digest = crypto.SHA256Hex([]byte(strings.Join(digests, "\n")))
	return out, nil
}

// syncWorkloadEntries answers a host agent's report of the entries it has
// taken: it records a change of that report and sends the current set when the
// agent's differs.
func (s *Server) syncWorkloadEntries(ctx context.Context, info mtls.PeerCertInfo, applied string) (*transport.WorkloadEntries, error) {
	current, err := s.workloadEntries(ctx, info.TenantID, mtls.AgentSPIFFEID(info.TenantID, info.CommonName))
	if err != nil {
		return nil, err
	}
	if current.Digest != applied {
		return current, nil
	}
	row, _, err := s.store.GetWorkloadRow(ctx, info.TenantID, store.WorkloadRowHost, "", info.CommonName)
	if err != nil || row.EntryDigest == applied {
		return nil, err
	}
	return nil, s.orch.RecordWorkloadHostSynced(ctx, info.TenantID, projections.WorkloadHostSynced{Host: info.CommonName, Digest: applied})
}

// ---- what a person sees and decides (api.WorkloadIdentityService) ----

// WorkloadIdentities lists the Workload API identities on record.
func (s *Server) WorkloadIdentities(ctx context.Context, tenantID string) ([]api.WorkloadIdentity, error) {
	rows, err := s.store.ListWorkloadIdentities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return s.workloadIdentitiesFrom(ctx, tenantID, rows, "")
}

// workloadIdentitiesFrom is what rows say, about only one identity when only names it.
func (s *Server) workloadIdentitiesFrom(ctx context.Context, tenantID string, rows []store.WorkloadIdentity, only string) ([]api.WorkloadIdentity, error) {
	holds, hosts := map[string]store.WorkloadIdentity{}, map[string]store.WorkloadIdentity{}
	for _, row := range rows {
		switch row.Kind {
		case store.WorkloadRowHold:
			holds[row.SPIFFEID] = row
		case store.WorkloadRowHost:
			hosts[row.Host] = row
		}
	}
	now := time.Now()
	out := []api.WorkloadIdentity{}
	seen := map[string]bool{}
	add := func(spiffeID, host string, row store.WorkloadIdentity) error {
		if seen[spiffeID+"\x00"+host] {
			return nil
		}
		seen[spiffeID+"\x00"+host] = true
		item := api.WorkloadIdentity{SPIFFEID: spiffeID, Host: host, Certificates: []api.WorkloadCertificate{}}
		for _, serial := range row.Serials {
			revoked, found, err := s.store.LookupIssuedCert(ctx, tenantID, spiffeCAID(tenantID), serial.Serial)
			if err != nil {
				return err
			}
			if serial.NotAfter.After(now) {
				item.Certificates = append(item.Certificates, api.WorkloadCertificate{
					Serial: serial.Serial, NotAfter: serial.NotAfter.UTC(), Revoked: found && revoked.Revoked()})
			}
		}
		if len(row.Serials) > 0 {
			at := row.UpdatedAt.UTC()
			item.LastIssuedAt = &at
		}
		if hold, ok := holds[spiffeID]; ok && hold.Held {
			item.Held, item.HeldBy, item.Reason = true, hold.UpdatedBy, hold.Reason
			at := hold.UpdatedAt.UTC()
			item.HeldAt = &at
		}
		if s.protocols != nil && s.protocols.spiffe != nil {
			for _, entry := range s.protocols.spiffe.entries {
				if entry.SPIFFEID == spiffeID && workloadHost(entry.ParentID) == host {
					item.EntryPresent, item.Selectors = true, append([]string(nil), entry.Selectors...)
					item.LifetimeSeconds = int64(entry.X509TTL / time.Second)
				}
			}
		}
		if host != controlPlaneHost {
			current, err := s.workloadEntries(ctx, tenantID, mtls.AgentSPIFFEID(tenantID, host))
			if err != nil {
				return err
			}
			if synced, ok := hosts[host]; ok {
				at := synced.UpdatedAt.UTC()
				item.HostTookChangeAt = &at
				item.HostUpToDate = synced.EntryDigest == current.Digest
			}
		}
		out = append(out, item)
		return nil
	}
	for _, row := range rows {
		if row.Kind == store.WorkloadRowIdentity {
			if err := add(row.SPIFFEID, row.Host, row); err != nil {
				return nil, err
			}
		}
	}
	// An entry that nothing has asked for yet is an identity too.
	if s.protocols != nil && s.protocols.spiffe != nil && s.protocols.spiffe.tenantID == tenantID {
		for _, entry := range s.protocols.spiffe.entries {
			if entry.ParentID == "" || only != "" && entry.SPIFFEID != only {
				continue
			}
			if err := add(entry.SPIFFEID, workloadHost(entry.ParentID), store.WorkloadIdentity{}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// PlanWorkloadRevocation says what a revocation of an identity, or of one
// certificate of it, would do.
func (s *Server) PlanWorkloadRevocation(ctx context.Context, tenantID, spiffeID, serial string) (api.WorkloadRevocationPlan, error) {
	rows, err := s.store.WorkloadRowsOfIdentity(ctx, tenantID, spiffeID)
	if err != nil {
		return api.WorkloadRevocationPlan{}, err
	}
	items, err := s.workloadIdentitiesFrom(ctx, tenantID, rows, spiffeID)
	if err != nil {
		return api.WorkloadRevocationPlan{}, err
	}
	plan := api.WorkloadRevocationPlan{SPIFFEID: spiffeID, Certificates: []api.WorkloadCertificate{}, Hosts: []string{}}
	known := false
	for _, item := range items {
		if item.SPIFFEID != spiffeID {
			continue
		}
		known = true
		plan.Hosts = append(plan.Hosts, item.Host)
		plan.Held = item.Held
		for _, certificate := range item.Certificates {
			if serial == "" || certificate.Serial == serial {
				plan.Certificates = append(plan.Certificates, certificate)
				if certificate.NotAfter.After(plan.LastExpiry) {
					plan.LastExpiry = certificate.NotAfter
				}
			}
		}
	}
	if !known || (serial != "" && len(plan.Certificates) == 0) {
		return plan, api.ErrWorkloadIdentityNotFound
	}
	plan.Consequences = workloadRevocationConsequences(plan)
	return plan, nil
}

func workloadRevocationConsequences(plan api.WorkloadRevocationPlan) []string {
	out := []string{
		"The serial numbers go on the revocation list of the Workload API CA. Receivers that check the list refuse these certificates as soon as they fetch it.",
		"Host agents stop serving the identity, close the streams that carry it and forget the key, at their next heartbeat. " +
			"An agent from an earlier release does not: upgrade or stop it, and check in the list that each host took the change.",
		"No new certificate or token is issued for this identity until a person releases it.",
	}
	if !plan.LastExpiry.IsZero() {
		out = append(out, "Receivers that check only the trust domain accept a copy of the certificate until "+plan.LastExpiry.UTC().Format(time.RFC3339)+
			". To end that sooner for later leaks, set a shorter lifetime; to end it now, move the trust domain to a new CA and hand receivers the new trust bundle.")
	}
	return append(out, "A JWT identity that was already handed out stays valid until it expires, at most a few minutes.")
}

// RevokeWorkloadIdentity revokes and holds an identity and publishes the list.
func (s *Server) RevokeWorkloadIdentity(ctx context.Context, tenantID, by, spiffeID, serial, reason string) (api.WorkloadRevocationPlan, error) {
	plan, err := s.PlanWorkloadRevocation(ctx, tenantID, spiffeID, serial)
	if err != nil {
		return plan, err
	}
	if s.spiffeRevoc == nil {
		return plan, errors.New("server: the Workload API CA publishes no revocation list")
	}
	// One certificate is named by its number. The whole identity names none: what is
	// live is read in the transaction that holds it.
	serials := []string{}
	if serial != "" {
		serials = append(serials, serial)
	}
	if err := s.orch.RecordWorkloadIdentityRevoked(ctx, tenantID, projections.WorkloadIdentityRevoked{
		CAID: spiffeCAID(tenantID), SPIFFEID: spiffeID, Serials: serials,
		ReasonCode: crypto.CRLReasonCode(crypto.RevocationReason(reason)), Reason: reason, RevokedBy: by,
	}); err != nil {
		return plan, err
	}
	// What was handed out while the revocation was read is revoked as well, and is named.
	plan, err = s.PlanWorkloadRevocation(ctx, tenantID, spiffeID, serial)
	if err != nil {
		return plan, err
	}
	return plan, s.spiffeRevoc.publishDueCRL(ctx, tenantID)
}

// ReleaseWorkloadIdentity lets a held identity get certificates again.
func (s *Server) ReleaseWorkloadIdentity(ctx context.Context, tenantID, by, spiffeID, reason string) error {
	hold, found, err := s.store.GetWorkloadRow(ctx, tenantID, store.WorkloadRowHold, spiffeID, "")
	if err != nil {
		return err
	}
	if !found || !hold.Held {
		return api.ErrWorkloadIdentityNotFound
	}
	return s.orch.RecordWorkloadIdentityReleased(ctx, tenantID, projections.WorkloadIdentityReleased{
		SPIFFEID: spiffeID, Reason: reason, ReleasedBy: by})
}
