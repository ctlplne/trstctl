// SPDX-License-Identifier: BUSL-1.1

// Package stacksettings records which optional features a Compose stack runs
// with, so that a restore can tell the person which of them the new stack lacks.
// A stack takes these from files of its own that no backup holds. The record
// holds no secret: job kinds, addresses and a duration.
package stacksettings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"trstctl.com/trstctl/internal/config"
)

const (
	// FileName is the record of the running stack, beside its CA certificate.
	FileName = "stack-settings.json"
	// RestoredFileName is the record that a restore brought from the backup. The
	// control plane compares it with its own settings at the first start and removes it.
	RestoredFileName = "stack-settings.restored.json"
)

// Snapshot is what a stack has switched on beyond the defaults of its Compose file.
type Snapshot struct {
	AgentJobKinds            []string `json:"agent_job_kinds,omitempty"`
	AgentChannelPublicAddr   string   `json:"agent_channel_public_address,omitempty"`
	CAPublicationBaseURL     string   `json:"ca_publication_base_url,omitempty"`
	CAHierarchyRevocationURL string   `json:"ca_hierarchy_revocation_base_url,omitempty"`
	CRLDistributionPoints    []string `json:"crl_distribution_points,omitempty"`
	OCSPServers              []string `json:"ocsp_servers,omitempty"`
	NotBeforeSkew            string   `json:"not_before_skew,omitempty"`
}

// Capture reads the snapshot from the settings the process runs with.
func Capture(cfg *config.Config) Snapshot {
	s := Snapshot{
		CAPublicationBaseURL:     cfg.CA.PublicationBaseURL,
		CAHierarchyRevocationURL: cfg.CA.HierarchyRevocationBaseURL,
		CRLDistributionPoints:    slices.Clone(cfg.CA.CRLDistributionPoints),
		OCSPServers:              slices.Clone(cfg.CA.OCSPServers),
		NotBeforeSkew:            cfg.Lifecycle.NotBeforeSkew,
	}
	if cfg.AgentChannel.Enabled {
		s.AgentJobKinds = slices.Clone(cfg.AgentChannel.ClaimableJobKinds)
		s.AgentChannelPublicAddr = cfg.AgentChannel.PublicAddress
	}
	slices.Sort(s.AgentJobKinds)
	return s
}

// Missing lists, in plain sentences, what the old stack had switched on and this one has not
// or has differently.
func (old Snapshot) Missing(now Snapshot) []string {
	var out []string
	if lost := difference(old.AgentJobKinds, now.AgentJobKinds); len(lost) != 0 {
		out = append(out, "agents may not run these jobs any more: "+strings.Join(lost, ", ")+" (TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS)")
	}
	out = appendChanged(out, "the address agents are told", "TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS", old.AgentChannelPublicAddr, now.AgentChannelPublicAddr)
	out = appendChanged(out, "the revocation address of the built-in CA's certificates", "TRSTCTL_CA_PUBLICATION_BASE_URL", old.CAPublicationBaseURL, now.CAPublicationBaseURL)
	out = appendChanged(out, "the revocation address of the certificates of your own CAs", "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL", old.CAHierarchyRevocationURL, now.CAHierarchyRevocationURL)
	if lost := difference(old.CRLDistributionPoints, now.CRLDistributionPoints); len(lost) != 0 {
		out = append(out, "certificates no longer name these revocation list addresses: "+strings.Join(lost, ", ")+" (ca.crl_distribution_points in the settings file)")
	}
	if lost := difference(old.OCSPServers, now.OCSPServers); len(lost) != 0 {
		out = append(out, "certificates no longer name these status answer addresses: "+strings.Join(lost, ", ")+" (ca.ocsp_servers in the settings file)")
	}
	return appendChanged(out, "the start of a certificate before its signing", "TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW", old.NotBeforeSkew, now.NotBeforeSkew)
}

// Summary says in plain sentences what the snapshot has switched on.
func (s Snapshot) Summary() []string {
	var out []string
	if len(s.AgentJobKinds) != 0 {
		out = append(out, "agents may run these jobs: "+strings.Join(s.AgentJobKinds, ", ")+" (TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS)")
	}
	for _, item := range []struct{ what, setting, value string }{
		{"the address agents are told", "TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS", s.AgentChannelPublicAddr},
		{"the revocation address of the built-in CA's certificates", "TRSTCTL_CA_PUBLICATION_BASE_URL", s.CAPublicationBaseURL},
		{"the revocation address of the certificates of your own CAs", "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL", s.CAHierarchyRevocationURL},
		{"the start of a certificate before its signing", "TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW", s.NotBeforeSkew},
	} {
		if item.value != "" {
			out = append(out, fmt.Sprintf("%s is %s (%s)", item.what, item.value, item.setting))
		}
	}
	return out
}

func appendChanged(out []string, what, setting, old, now string) []string {
	if old == "" || old == now {
		return out
	}
	if now == "" {
		return append(out, fmt.Sprintf("%s was %s and is not set (%s)", what, old, setting))
	}
	return append(out, fmt.Sprintf("%s was %s and is %s (%s)", what, old, now, setting))
}

// difference returns what old holds and now does not.
func difference(old, now []string) []string {
	var out []string
	for _, item := range old {
		if !slices.Contains(now, item) {
			out = append(out, item)
		}
	}
	return out
}

// Write saves the snapshot to path, readable by its owner only.
func Write(path string, s Snapshot) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the folder of the public CA certificate
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Read returns the snapshot at path; ok is false when there is none.
func Read(path string) (s Snapshot, ok bool, err error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- a file beside the stack's own CA certificate
	if errors.Is(err, fs.ErrNotExist) {
		return Snapshot{}, false, nil
	}
	if err != nil {
		return Snapshot{}, false, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return Snapshot{}, false, fmt.Errorf("read %s: %w", path, err)
	}
	return s, true, nil
}

// Dir is the folder that holds the records: the one of the CA certificate. It is empty
// for a process that keeps no CA certificate file.
func Dir(cfg *config.Config) string {
	if cfg.CA.CertFile == "" {
		return ""
	}
	return filepath.Dir(cfg.CA.CertFile)
}

// Record compares the records that a restore left with the settings of this start, says
// what is missing through warn, and saves the snapshot of this start. It never stops a start.
func Record(cfg *config.Config, warn func(msg string), fail func(msg string, err error)) {
	dir := Dir(cfg)
	if dir == "" {
		return
	}
	now := Capture(cfg)
	restored := filepath.Join(dir, RestoredFileName)
	if old, ok, err := Read(restored); err != nil {
		fail("read the settings of the restored backup", err)
	} else if ok {
		for _, line := range old.Missing(now) {
			warn("The restored installation had switched on a setting that this one lacks: " + line +
				". Start the stack with the same compose files as before the restore.")
		}
		if err := os.Remove(restored); err != nil {
			fail("remove the settings of the restored backup", err)
		}
	}
	// An installation whose CA folder only somebody else may write is no stack that this
	// record is for.
	if err := Write(filepath.Join(dir, FileName), now); err != nil && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, syscall.EROFS) {
		fail("record the settings of this stack", err)
	}
}
