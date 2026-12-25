// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/sshkrlreceipt"
)

// sshKRLReceiptStaleAfter is how long a host's receipt stays current without
// a newer heartbeat. A watcher's own check is stale after two of its polls and
// this margin.
const sshKRLReceiptStaleAfter = 10 * time.Minute

// SSHKRLFleet compares the served KRL with the newest signed receipt of each
// enrolled host agent that runs the KRL watcher (A109). Each receipt's
// installed digest was read back from that host's RevokedKeys file; the served
// digest is computed here from the bytes /ssh/krl serves.
func (s *Server) SSHKRLFleet(ctx context.Context, tenantID string) (api.SSHKRLFleet, error) {
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHKRLFleet{}, err
	}
	if err := sp.syncRevocations(ctx, false); err != nil {
		return api.SSHKRLFleet{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	served := sp.KRLBytes()
	version, err := sshkrl.Version(served)
	if err != nil {
		return api.SSHKRLFleet{}, sshWorkflowUnavailable("read the served KRL", err)
	}
	out := api.SSHKRLFleet{
		TenantID: tenantID, Hosts: []api.SSHKRLHost{},
		Served:            api.SSHKRLServed{KRLVersion: version, SHA256: crypto.SHA256Hex(served), RevokedCount: sp.RevokedCount()},
		StaleAfterSeconds: int64(sshKRLReceiptStaleAfter / time.Second),
	}
	if s.store == nil {
		return out, nil
	}
	rows, err := s.store.ListAgentSSHKRLReceipts(ctx, tenantID, 0)
	if err != nil {
		return api.SSHKRLFleet{}, sshWorkflowUnavailable("read agent KRL receipts", err)
	}
	now := time.Now().UTC()
	for _, row := range rows {
		var receipt sshkrlreceipt.Receipt
		if err := json.Unmarshal(row.Receipt, &receipt); err != nil {
			return api.SSHKRLFleet{}, sshWorkflowUnavailable("an agent KRL receipt is unreadable", err)
		}
		host := api.SSHKRLHost{
			AgentID: row.AgentID, Agent: row.AgentName, Outcome: receipt.Outcome,
			InstalledVersion: receipt.InstalledVersion, InstalledSHA256: receipt.InstalledSHA256,
			FetchedVersion: receipt.FetchedVersion, FetchedSHA256: receipt.FetchedSHA256,
			CheckedAt: time.Unix(receipt.CheckedAtUnix, 0).UTC(), PollEverySeconds: receipt.PollEverySeconds,
			ReportedAt: row.ReportedAt.UTC(), SignerFingerprint: row.SignerFingerprint,
		}
		if receipt.InstalledAtUnix > 0 {
			installed := time.Unix(receipt.InstalledAtUnix, 0).UTC()
			host.InstalledAt = &installed
		}
		if receipt.Outcome == sshkrlreceipt.OutcomeRefusedDropsRevocations {
			host.Dropped = &api.SSHKRLDropped{Serials: receipt.DroppedSerials, KeyIDs: receipt.DroppedKeyIDs,
				Keys: receipt.DroppedKeys, KeyHashes: receipt.DroppedKeyHashes}
		}
		host.State = sshKRLHostState(host, out.Served.SHA256, now)
		out.Hosts = append(out.Hosts, host)
		out.Summary.Hosts++
		switch host.State {
		case api.SSHKRLHostCurrent:
			out.Summary.Current++
		case api.SSHKRLHostBehind:
			out.Summary.Behind++
		case api.SSHKRLHostRefusing:
			out.Summary.Refusing++
		case api.SSHKRLHostFailing:
			out.Summary.Failing++
		case api.SSHKRLHostStale:
			out.Summary.Stale++
		}
	}
	return out, nil
}

// sshKRLHostState places one receipt against the served list. A host that
// stopped reporting or checking is stale whatever it last said; otherwise a
// refusal or failure is named before the digest comparison, because the host
// keeps an older list in both cases.
func sshKRLHostState(host api.SSHKRLHost, servedSHA256 string, now time.Time) string {
	checkWindow := 2*time.Duration(host.PollEverySeconds)*time.Second + sshKRLReceiptStaleAfter
	switch {
	case now.Sub(host.ReportedAt) > sshKRLReceiptStaleAfter || now.Sub(host.CheckedAt) > checkWindow:
		return api.SSHKRLHostStale
	case host.Outcome == sshkrlreceipt.OutcomeRefusedNotNewer || host.Outcome == sshkrlreceipt.OutcomeRefusedDropsRevocations:
		return api.SSHKRLHostRefusing
	case host.Outcome == sshkrlreceipt.OutcomeFetchFailed || host.Outcome == sshkrlreceipt.OutcomeApplyFailed:
		return api.SSHKRLHostFailing
	case host.InstalledSHA256 == servedSHA256:
		return api.SSHKRLHostCurrent
	default:
		return api.SSHKRLHostBehind
	}
}

// SSHRevocationAdoption reports, for the operations ledger (A245-L1), the KRL
// version that first listed each named ssh.cert.revoked event and the version
// each enrolled host agent's newest signed receipt says its sshd enforces. A
// receipt's installed version is read back from the host's RevokedKeys file.
func (s *Server) SSHRevocationAdoption(ctx context.Context, tenantID string, eventIDs []string) (api.SSHRevocationAdoption, error) {
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHRevocationAdoption{}, err
	}
	if err := sp.syncRevocations(ctx, false); err != nil {
		return api.SSHRevocationAdoption{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	out := api.SSHRevocationAdoption{ListedIn: sp.revocationsListedIn(eventIDs), HostInstalledVersions: []uint64{}}
	if s.store == nil {
		return out, nil
	}
	rows, err := s.store.ListAgentSSHKRLReceipts(ctx, tenantID, 0)
	if err != nil {
		return api.SSHRevocationAdoption{}, sshWorkflowUnavailable("read agent KRL receipts", err)
	}
	for _, row := range rows {
		var receipt sshkrlreceipt.Receipt
		if err := json.Unmarshal(row.Receipt, &receipt); err != nil {
			return api.SSHRevocationAdoption{}, sshWorkflowUnavailable("an agent KRL receipt is unreadable", err)
		}
		if receipt.KRLTenantID != tenantID {
			continue
		}
		out.HostInstalledVersions = append(out.HostInstalledVersions, receipt.InstalledVersion)
	}
	return out, nil
}

// sshReachListLimit bounds the host names a revocation's answer carries.
const sshReachListLimit = 50

// sshKRLFetchCommand fetches the revocation list on a host; the apply step is
// in the SSH page and its documentation.
const sshKRLFetchCommand = `curl -fsS --cacert "$TRSTCTL_CA_FILE" "$TRSTCTL_URL/ssh/krl" -o trstctl.krl`

// SSHRevocationReach says which hosts hold the revocation list that carries a
// revocation just made. A host that reports no list, or an older one, still
// accepts the certificate until its list arrives. When the report cannot be
// read the answer says no agent keeps the list, the safe reading.
func (s *Server) SSHRevocationReach(ctx context.Context, tenantID string) *api.SSHRevocationReach {
	reach := &api.SSHRevocationReach{HostsWithoutList: []string{}, NoAgentKeepsList: true, FetchCommand: sshKRLFetchCommand}
	fleet, err := s.SSHKRLFleet(ctx, tenantID)
	if err != nil {
		return reach
	}
	reach.ListVersion = fleet.Served.KRLVersion
	reach.NoAgentKeepsList = len(fleet.Hosts) == 0
	for _, host := range fleet.Hosts {
		switch {
		case host.State == api.SSHKRLHostCurrent:
			reach.HostsWithList++
		case len(reach.HostsWithoutList) < sshReachListLimit:
			name := host.Agent
			if name == "" {
				name = host.AgentID
			}
			reach.HostsWithoutList = append(reach.HostsWithoutList, name)
		}
	}
	return reach
}
