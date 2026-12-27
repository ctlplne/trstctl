// SPDX-License-Identifier: BUSL-1.1

package api

// The trust files of a compromised CA on the hosts. A file that a run of trstctl wrote is
// removed by a host job on a person's command, after nothing on that host still needs it. A
// file that somebody else filled is listed with its path and the command that removes it.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

const (
	anchorCanRemove = "can_remove"
	anchorBlocked   = "blocked"
	anchorRemoving  = "removing"
	anchorRemoved   = "removed"
	anchorFailed    = "failed"
	anchorByHand    = "by_hand"
)

// fleetAnchorFile is one trust file that holds the compromised CA on one host.
type fleetAnchorFile struct {
	AgentID  string     `json:"agent_id"`
	HostName string     `json:"host_name"`
	Path     string     `json:"path"`
	State    string     `json:"state"`
	Detail   string     `json:"detail,omitempty"`
	Command  string     `json:"command,omitempty"`
	At       *time.Time `json:"at,omitempty"`

	removal migration.AnchorRemoval
}

type anchorPlace struct{ agentID, path string }

// writtenAnchors are the trust files that runs installed and have not taken away again.
func writtenAnchors(runs []migration.Run, fingerprints []string) map[anchorPlace]*fleetAnchorFile {
	out := map[anchorPlace]*fleetAnchorFile{}
	for _, run := range runs {
		for _, wave := range run.Waves {
			for _, m := range wave.Members {
				b := m.Binding
				place := anchorPlace{b.RequiredAgentID, b.TrustAnchorPath}
				if !slices.Contains(fingerprints, b.TrustAnchorFingerprint) || !b.HasTrustStage() {
					continue
				}
				switch {
				case m.RollbackTrustVerdict == migration.VerdictVerified:
					delete(out, place)
				case m.TrustVerdict == migration.VerdictVerified && !m.TrustUnchanged:
					out[place] = &fleetAnchorFile{AgentID: place.agentID, Path: place.path, State: anchorCanRemove,
						removal: migration.AnchorRemoval{AgentID: place.agentID, Path: place.path,
							Fingerprint: b.TrustAnchorFingerprint, AnchorPEM: b.TrustAnchorPEM}}
				}
			}
		}
		for _, removal := range run.AnchorRemovals {
			file := out[anchorPlace{removal.AgentID, removal.Path}]
			if file == nil || removal.Fingerprint != file.removal.Fingerprint {
				continue
			}
			file.At = removal.At
			switch removal.Verdict {
			case migration.VerdictVerified:
				file.State, file.Detail = anchorRemoved, "The host removed the file and read it back as gone."
			case migration.VerdictFailed:
				file.State, file.Detail = anchorFailed, firstNonEmpty(removal.Cause, "The host could not remove it. Read the agent's log, then try again.")
			default:
				file.State = anchorRemoving
			}
		}
	}
	return out
}

// removeByHand is the command for a trust file that trstctl did not write. The
// path comes from a host's report and the command runs as root.
func removeByHand(path string) string {
	remove := "sudo rm "
	if strings.HasPrefix(path, "-") {
		remove += "-- "
	}
	remove += fileaccess.ShellWord(path)
	switch {
	case strings.ContainsFunc(path, unicode.IsControl):
		return "The name of this file has control characters. Look at its folder on the host and remove it by hand."
	case strings.HasPrefix(path, "/usr/local/share/ca-certificates/"):
		return remove + " && sudo update-ca-certificates --fresh"
	case strings.HasPrefix(path, "/etc/pki/ca-trust/source/anchors/"):
		return remove + " && sudo update-ca-trust extract"
	case path == "/etc/ssl/certs/ca-certificates.crt" || strings.HasPrefix(path, "/etc/pki/ca-trust/extracted/"):
		return "This file is built from others. Remove the source file of this CA, then run sudo update-ca-certificates --fresh or sudo update-ca-trust extract."
	default:
		return remove
	}
}

// fleetAnchors lists every trust file of the compromised CA with what can be done with it.
func (a *API) fleetAnchors(ctx context.Context, tenantID string, ca compromisedCA) ([]fleetAnchorFile, error) {
	fingerprints, err := ca.fingerprints()
	if err != nil {
		return nil, err
	}
	runs, err := a.store.MigrationRunsNamingAnchor(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	files := writtenAnchors(runs, fingerprints)
	found, err := a.store.TrustStoresHolding(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	hosts := map[string]string{}
	for _, file := range found {
		hosts[file.AgentID] = file.HostName
		path := strings.TrimPrefix(file.Ref, "os/")
		if i := strings.LastIndex(path, "#"); i > 0 {
			path = path[:i]
		}
		place := anchorPlace{file.AgentID, path}
		if _, ours := files[place]; !ours {
			files[place] = &fleetAnchorFile{AgentID: file.AgentID, HostName: file.HostName, Path: path, State: anchorByHand,
				Detail:  "trstctl did not write this file. Remove it on the host after nothing there needs it.",
				Command: removeByHand(path)}
		}
	}
	estate, err := a.compromiseEstate(ctx, tenantID, ca)
	if err != nil {
		return nil, err
	}
	needs := map[string][]string{}
	for _, site := range estate.Sites {
		needs[site.AgentID] = append(needs[site.AgentID], site.Name)
	}
	out := make([]fleetAnchorFile, 0, len(files))
	for place, file := range files {
		if file.HostName == "" {
			if file.HostName = hosts[place.agentID]; file.HostName == "" {
				agent, err := a.store.GetAgent(ctx, tenantID, place.agentID)
				if err != nil && !store.IsNotFound(err) {
					return nil, err
				}
				file.HostName = agent.Name
			}
		}
		if file.State == anchorCanRemove || file.State == anchorFailed {
			named, err := a.store.TargetsNamingFile(ctx, tenantID, place.agentID, place.path)
			if err != nil {
				return nil, err
			}
			switch sites := needs[place.agentID]; {
			case len(sites) > 0:
				file.State, file.Detail = anchorBlocked, "Still needed: these services on this host serve a certificate of this CA: "+strings.Join(sites, ", ")+"."
			case len(named) > 0:
				file.State, file.Detail = anchorBlocked, "Still needed: these destinations name this file: "+strings.Join(named, ", ")+"."
			}
		}
		out = append(out, *file)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostName != out[j].HostName {
			return out[i].HostName < out[j].HostName
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// removableAnchors are the removals a person's command queues now.
func (a *API) removableAnchors(ctx context.Context, tenantID string, run migration.Run) ([]migration.AnchorRemoval, error) {
	if run.Incident == nil {
		return nil, errStatus(http.StatusConflict, "this run does not answer the compromise of an own CA")
	}
	ca, own, err := a.compromisedAuthority(ctx, tenantID, run.Incident.CompromisedIssuerID)
	if err != nil {
		return nil, err
	}
	if !own {
		return nil, errStatus(http.StatusConflict, "the compromised CA is not one of your own")
	}
	files, err := a.fleetAnchors(ctx, tenantID, ca)
	if err != nil {
		return nil, err
	}
	var removals []migration.AnchorRemoval
	var blocked []string
	for _, file := range files {
		switch file.State {
		case anchorCanRemove, anchorFailed:
			removals = append(removals, file.removal)
		case anchorBlocked:
			blocked = append(blocked, file.HostName+": "+file.Detail)
		}
	}
	if len(removals) == 0 {
		return nil, errStatusFrom(http.StatusConflict, errors.New(strings.TrimSpace(fmt.Sprintf(
			"trstctl has no trust file of this CA that it can remove now. %s", strings.Join(blocked, " ")))))
	}
	return removals, nil
}
