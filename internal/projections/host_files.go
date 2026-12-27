// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventAgentManagedFilesObserved records the whole set of installed files that an
// agent now finds different from what it left there. It is recorded only when the
// set changes; an empty set closes what was open.
const EventAgentManagedFilesObserved = "agent.managed_files.observed"

// EventAgentManagedFileReleased records that an operator handed one delivered
// file over to something else.
const EventAgentManagedFileReleased = "agent.managed_file.released"

// MaxHostFileChangesPerReport bounds one report.
const MaxHostFileChangesPerReport = 512

// AgentManagedFilesObserved is the payload of agent.managed_files.observed.
type AgentManagedFilesObserved struct {
	ID    string            `json:"id"`
	Agent string            `json:"agent"`
	Files []ManagedFileSeen `json:"files"`
}

// ManagedFileSeen is one differing file.
type ManagedFileSeen struct {
	Path        string    `json:"path"`
	TargetID    string    `json:"target_id"`
	Connector   string    `json:"connector"`
	Fingerprint string    `json:"fingerprint"`
	PrivateKey  bool      `json:"private_key"`
	Differences []string  `json:"differences"`
	Mode        uint32    `json:"mode"`
	WantMode    uint32    `json:"want_mode"`
	CanRestore  bool      `json:"can_restore"`
	DeliveredAt time.Time `json:"delivered_at"`
}

// AgentManagedFileReleased is the payload of agent.managed_file.released.
type AgentManagedFileReleased struct {
	ID string `json:"id"`
}

// HostFileChangeID is stable for one delivery of one file on one agent.
func HostFileChangeID(tenantID, agentID, path string, deliveredAt time.Time) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("host-file-change\x00"+tenantID+"\x00"+agentID+"\x00"+path+"\x00"+
		strconv.FormatInt(deliveredAt.UTC().UnixMicro(), 10))).String()
}

var managedFileDifferences = []string{transport.ManagedFileMissing, transport.ManagedFileContent, transport.ManagedFileMode,
	transport.ManagedFileOwner, transport.ManagedFileType, transport.ManagedFileUnreadable}

// ValidateAgentManagedFiles bounds what an agent says about its files.
func ValidateAgentManagedFiles(p AgentManagedFilesObserved) error {
	if !canonicalUUID(p.ID) || p.Agent == "" || len(p.Files) > MaxHostFileChangesPerReport {
		return errors.New("a managed-file report needs its agent and at most 512 files")
	}
	for _, f := range p.Files {
		if f.Path == "" || len(f.Path) > 1024 || strings.ContainsAny(f.Path, "\x00\r\n") || !canonicalUUID(f.TargetID) ||
			len(f.Connector) > 64 || len(f.Fingerprint) > 128 || f.DeliveredAt.IsZero() || len(f.Differences) == 0 || len(f.Differences) > len(managedFileDifferences) {
			return errors.New("a managed-file report names an invalid file")
		}
		for _, d := range f.Differences {
			if !slices.Contains(managedFileDifferences, d) {
				return errors.New("a managed-file report names an unknown difference")
			}
		}
	}
	return nil
}

func (p *Projector) applyHostFilesTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventAgentManagedFileReleased:
		var released AgentManagedFileReleased
		if err := decode(e, &released); err != nil {
			return true, err
		}
		return true, p.store.ReleaseHostFileChangeTx(ctx, tx, e.TenantID, released.ID, e.Time)
	case EventAgentManagedFilesObserved:
		var seen AgentManagedFilesObserved
		if err := decode(e, &seen); err != nil {
			return true, err
		}
		if err := ValidateAgentManagedFiles(seen); err != nil {
			return true, err
		}
		still := make([]string, 0, len(seen.Files))
		for _, f := range seen.Files {
			id := HostFileChangeID(e.TenantID, seen.ID, f.Path, f.DeliveredAt)
			still = append(still, id)
			if err := p.store.UpsertHostFileChangeTx(ctx, tx, e.TenantID, store.HostFileChange{
				ID: id, AgentID: seen.ID, AgentName: seen.Agent, TargetID: f.TargetID, Connector: f.Connector, Path: f.Path,
				Fingerprint: f.Fingerprint, PrivateKey: f.PrivateKey, Differences: f.Differences, Mode: int(f.Mode),
				WantMode: int(f.WantMode), CanRestore: f.CanRestore, DeliveredAt: f.DeliveredAt, DetectedAt: e.Time,
			}, e.Sequence); err != nil {
				return true, err
			}
		}
		return true, p.store.ResolveHostFileChangesTx(ctx, tx, e.TenantID, seen.ID, still, e.Time, e.Sequence)
	}
	return false, nil
}

func addHostFilePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	opaque := events.PrivacyFieldOpaqueExact
	exact := events.PrivacyFieldIdentityExact
	policies[privacyEventPolicyKey{EventAgentManagedFilesObserved, 1}] = privacyRules(
		privacyRule("/id", opaque), privacyRule("/agent", exact), privacyRule("/files/*/path", exact),
		privacyRule("/files/*/target_id", opaque), privacyRule("/files/*/connector", opaque),
		privacyRule("/files/*/fingerprint", opaque), privacyRule("/files/*/private_key", opaque),
		privacyRule("/files/*/differences", opaque), privacyRule("/files/*/mode", opaque),
		privacyRule("/files/*/want_mode", opaque), privacyRule("/files/*/can_restore", opaque),
		privacyRule("/files/*/delivered_at", opaque),
	)
	policies[privacyEventPolicyKey{EventAgentManagedFileReleased, 1}] = privacyRules(privacyRule("/id", opaque))
}

func addHostFilePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventAgentManagedFilesObserved, 1}] = privacyPayloadShape[AgentManagedFilesObserved]()
	shapes[privacyEventPolicyKey{EventAgentManagedFileReleased, 1}] = privacyPayloadShape[AgentManagedFileReleased]()
}

// HostFileDifference says in words what is different about an installed file.
func HostFileDifference(differences []string, mode, wantMode int) string {
	var parts []string
	for _, d := range differences {
		switch d {
		case transport.ManagedFileMissing:
			parts = append(parts, "it is gone (deleted or moved)")
		case transport.ManagedFileContent:
			parts = append(parts, "its content was replaced")
		case transport.ManagedFileMode:
			parts = append(parts, "its permissions are "+fileModeText(mode)+" and the agent left "+fileModeText(wantMode))
		case transport.ManagedFileOwner:
			parts = append(parts, "its owner or group changed")
		case transport.ManagedFileType:
			parts = append(parts, "something that is not a regular file is in its place")
		default:
			parts = append(parts, "the agent cannot read it")
		}
	}
	return strings.Join(parts, "; ")
}

func fileModeText(mode int) string {
	text := strconv.FormatInt(int64(mode), 8)
	return "0" + strings.Repeat("0", max(0, 3-len(text))) + text
}

// HostFileConsequence says what happens if nobody puts the file back.
func HostFileConsequence(differences []string, privateKey bool) string {
	if slices.ContainsFunc(differences, func(d string) bool {
		return d != transport.ManagedFileMode && d != transport.ManagedFileOwner
	}) {
		text := "A running service still presents the old certificate from memory. Its next reload or restart will fail or use the changed file."
		// A key that is not where it was may have been moved, not deleted.
		if privateKey && slices.Contains(differences, transport.ManagedFileMissing) {
			text += " If somebody moved the key file, whoever could read it may have copied it: issue a new key and revoke this certificate."
		}
		return text
	}
	if privateKey {
		return "Other accounts on the host may now be able to read or change the private key. If they could have copied it, issue a new key and revoke this certificate."
	}
	return "Other accounts on the host may now be able to change the file, or the service may no longer be able to read it at its next reload."
}
