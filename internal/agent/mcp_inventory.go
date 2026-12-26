// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"trstctl.com/trstctl/internal/agent/discovery"
)

// ReportMCPInventory reports the MCP servers configured under roots (P7) when
// they differ from this agent's last report, whose digest it keeps at
// statePath: a rescan with no changes sends nothing, so it writes no event.
// Each report is the host's whole inventory, so a server missing from it is
// gone (P7-L2); when the last configuration is removed after an earlier
// report, the agent sends an empty report once. It reports whether it sent a
// report. Credential values never leave the host: findings carry where a
// static credential is, never what it is. With a checker (P14-L2), each
// static GitHub, GitLab or Slack token is checked from this host at its own
// provider, and only the verdict is reported.
func (a *Agent) ReportMCPInventory(ctx context.Context, ch ChannelClient, roots []string, statePath string, checker ...discovery.CredentialChecker) (*InventoryResponse, bool, error) {
	source := discovery.NewMCPClientConfigSource(roots...)
	if len(checker) > 0 && checker[0] != nil {
		source.WithCredentialChecker(checker[0])
	}
	found, err := source.Discover(ctx)
	if err != nil {
		return nil, false, err
	}
	digest := discovery.MCPInventoryDigest(found)
	reportedBefore := false
	if statePath != "" {
		prev, err := os.ReadFile(statePath) // #nosec G304 -- the agent's own state file (CWE-22)
		if err == nil && strings.TrimSpace(string(prev)) == digest {
			return nil, false, nil
		}
		reportedBefore = err == nil && strings.TrimSpace(string(prev)) != ""
	}
	var resp *InventoryResponse
	if len(found) > 0 || reportedBefore {
		records := discovery.MCPInventoryFindings(found)
		findings := make([]InventoryFinding, 0, len(records))
		for _, r := range records {
			findings = append(findings, InventoryFinding{Kind: discovery.FindingKindMCPServer, Ref: r.Ref, Provenance: r.Provenance,
				Fingerprint: r.Fingerprint, RiskScore: r.RiskScore, Metadata: r.Metadata})
		}
		if resp, err = a.ReportInventory(ctx, ch, discovery.SourceMCPClientConfig, findings); err != nil {
			// A report that is sent again later is recorded as sent once it was taken.
			var later interface{ WhenSent(func()) }
			if statePath != "" && errors.As(err, &later) {
				later.WhenSent(func() { _ = writeMCPInventoryState(statePath, digest) })
			}
			return nil, false, err
		}
	}
	if statePath != "" {
		if err := writeMCPInventoryState(statePath, digest); err != nil {
			return resp, resp != nil, err
		}
	}
	return resp, resp != nil, nil
}

// writeMCPInventoryState replaces the digest file atomically, readable only by
// the agent.
func writeMCPInventoryState(path, digest string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mcp-inventory-*")
	if err != nil {
		return fmt.Errorf("agent: MCP inventory state: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(digest + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agent: MCP inventory state: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agent: MCP inventory state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("agent: MCP inventory state: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("agent: MCP inventory state: %w", err)
	}
	return nil
}
