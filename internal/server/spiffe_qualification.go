// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"os"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// spiffeQualificationSource exposes only credential-free facts from the exact
// served process. API construction happens before protocol assembly, so it reads
// the final mount at request time. The only filesystem read is an lstat of the
// configured Unix socket; it never dials the Workload API.
type spiffeQualificationSource struct {
	server        *Server
	configured    bool
	configuredFor string
	trustDomain   string
	socketPath    string
	hybridSVIDs   bool
}

func newSPIFFEQualificationSource(s *Server, protocols config.Protocols, tenantFallback string) spiffeQualificationSource {
	socketPath := SPIFFESocketPath(protocols.SPIFFE)
	trustDomain := strings.TrimSpace(protocols.SPIFFE.TrustDomain)
	return spiffeQualificationSource{
		server: s, configured: protocols.SPIFFE.Enabled && trustDomain != "",
		configuredFor: firstNonEmpty(protocols.SPIFFE.TenantID, tenantFallback),
		trustDomain:   trustDomain, socketPath: socketPath,
		hybridSVIDs: protocols.SPIFFE.HybridSVIDs,
	}
}

func (s *Server) appendSPIFFEQualificationOption(d Deps, options *[]api.Option) {
	source := newSPIFFEQualificationSource(s, d.Protocols, d.ProtocolTenant)
	*options = append(*options, api.WithSPIFFEQualificationPosture(source.read))
}

func (source spiffeQualificationSource) read(ctx context.Context, tenantID string) api.SPIFFERuntimePosture {
	// Configuration belongs to the bound tenant even before a listener starts.
	if tenantID == "" || source.configuredFor != tenantID {
		return api.SPIFFERuntimePosture{}
	}
	posture := api.SPIFFERuntimePosture{
		Configured: source.configured, TenantBound: source.configured,
		TrustDomain: source.trustDomain, SocketURI: "unix://" + source.socketPath,
		LocalSocketDeprecated: true,
		HybridSVIDs:           source.hybridSVIDs,
	}
	if source.server == nil {
		return posture
	}
	served := source.server.protocols
	if served == nil || served.spiffe == nil || served.spiffe.tenantID != tenantID {
		return posture
	}
	sp := served.spiffe
	posture.Served = sp.server != nil && sp.wl != nil
	posture.Activated = served.activation == nil || served.activation.Active()
	posture.TrustDomain = sp.trustDomain
	posture.SocketURI = "unix://" + sp.socket
	posture.RegistrationEntryCount = sp.registrationEntryCount
	posture.LocalWorkloadsServed = sp.localWorkloadsServed
	if sp.localWorkloadsServed {
		posture.SupportedOperations = []string{"FetchX509SVID", "FetchX509Bundles", "FetchJWTSVID", "FetchJWTBundles", "ValidateJWTSVID"}
	} else {
		// A85: this socket answers validators, not workloads.
		posture.SupportedOperations = []string{"FetchX509Bundles", "FetchJWTBundles", "ValidateJWTSVID"}
	}
	posture.HostEntries = source.server.spiffeHostEntries(ctx, tenantID, sp)
	posture.IssuingPathReady = source.server.caSigner != nil && len(source.server.caCertDER) > 0 && sp.server != nil && sp.wl != nil
	posture.BulkheadReady = sp.bulkheadReady
	if info, err := os.Lstat(sp.socket); err == nil && sp.running.Load() && info.Mode()&os.ModeSocket != 0 {
		posture.SocketReady = true
		posture.SocketMode = info.Mode().String()
		posture.SocketOwnerOnly = info.Mode().Perm()&0o077 == 0
	}
	return posture
}

// spiffeHostEntries lists the entries that host agents deliver. An agent
// serves when it reported the Workload API as served and was seen lately, so
// a stopped agent does not count. The read is a bounded lookup of the few
// agents the entries name.
func (s *Server) spiffeHostEntries(ctx context.Context, tenantID string, sp *spiffeProtocol) []api.SPIFFEHostEntry {
	serving := map[string]bool{}
	if s.store != nil {
		stale := s.agentStaleBefore()
		for _, entry := range sp.hostEntries {
			if _, done := serving[entry.Agent]; done {
				continue
			}
			serving[entry.Agent] = false
			found, err := s.store.SearchAgentsPage(ctx, tenantID, entry.Agent, nil, "", 50)
			if err != nil {
				continue
			}
			for _, agent := range found {
				if agent.Name == entry.Agent && agent.Status != "offboarded" && agent.WorkloadAPIServed &&
					agent.LastSeenAt != nil && agent.LastSeenAt.After(stale) {
					serving[entry.Agent] = true
				}
			}
		}
	}
	out := make([]api.SPIFFEHostEntry, 0, len(sp.hostEntries))
	for _, entry := range sp.hostEntries {
		item := api.SPIFFEHostEntry{SPIFFEID: entry.SPIFFEID, Agent: entry.Agent, AgentServing: serving[entry.Agent]}
		if last, ok := sp.issued.lastFor(entry.SPIFFEID); ok {
			item.Last = &api.SPIFFEHostCertificate{
				Serial: last.Serial, NotAfter: last.NotAfter.UTC().Format(time.RFC3339), Agent: last.Agent,
				IssuedAt: last.IssuedAt.UTC().Format(time.RFC3339),
			}
		}
		out = append(out, item)
	}
	return out
}
