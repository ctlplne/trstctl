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

	"trstctl.com/trstctl/internal/agent/transport"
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
				file.State, file.Detail = anchorFailed, firstNonEmpty(removal.Cause, "The host could not remove it. Read "+transport.AgentLog+", then try again.")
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
		path := trustFilePath(file.Ref)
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
			"trstctl has no trust file of this CA that it can remove now. For a file it did not write, run the command "+
				"shown beside it on that host (anchors in the run, step 6 in the console). %s", strings.Join(blocked, " ")))))
	}
	return removals, nil
}

// fleetHostTrust says whether a host trusts the root of the new CA. A host that trusts only
// the compromised CA refuses every service that moves, whatever the service itself holds.
type fleetHostTrust struct {
	AgentID      string `json:"agent_id"`
	HostName     string `json:"host_name"`
	HoldsNewRoot bool   `json:"holds_new_root"`
	// Path is the file that holds the old CA, and Command adds the new root for it. Both are
	// given for a host that does not trust the new root.
	Path    string `json:"path,omitempty"`
	Command string `json:"command,omitempty"`
}

// newRootFile is the name under which a person saves the new root to run a command.
const newRootFile = "new-root.pem"

// hostTrust reads, for every host whose inventory shows a certificate of the compromised CA
// or the new root, whether it trusts the new root or gets it from the run before it moves.
func (a *API) hostTrust(ctx context.Context, tenantID string, ca compromisedCA, run migration.Run) ([]fleetHostTrust, string, error) {
	var root migration.MemberBinding
	given := map[string]bool{}
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			root = member.Binding
			if member.Binding.HasTrustStage() {
				given[member.Binding.RequiredAgentID] = true
			}
		}
	}
	rootFingerprint := cleanMigrationFingerprint(root.TrustAnchorFingerprint)
	old, err := ca.fingerprints()
	if err != nil {
		return nil, "", err
	}
	found, err := a.store.TrustStoresHolding(ctx, tenantID, append(old, rootFingerprint))
	if err != nil {
		return nil, "", err
	}
	hosts := map[string]*fleetHostTrust{}
	for _, file := range found {
		host := hosts[file.AgentID]
		if host == nil {
			host = &fleetHostTrust{AgentID: file.AgentID, HostName: file.HostName, HoldsNewRoot: given[file.AgentID]}
			hosts[file.AgentID] = host
		}
		if file.Fingerprint == rootFingerprint {
			host.HoldsNewRoot = true
		} else if host.Path == "" {
			host.Path = trustFilePath(file.Ref)
		}
	}
	out := make([]fleetHostTrust, 0, len(hosts))
	for _, host := range hosts {
		if host.HoldsNewRoot {
			host.Path = ""
		} else {
			host.Command = addByHand(host.Path)
		}
		out = append(out, *host)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostName < out[j].HostName })
	return out, string(root.TrustAnchorPEM), nil
}

// trustFilePath is the file of a trust inventory entry, which names a certificate in it.
func trustFilePath(ref string) string {
	path := strings.TrimPrefix(ref, "os/")
	if i := strings.LastIndex(path, "#"); i > 0 {
		path = path[:i]
	}
	return path
}

// addByHand is the command that makes a host trust the new root, saved as newRootFile.
// The path comes from a host's report, like the one of removeByHand.
func addByHand(path string) string {
	switch {
	case strings.ContainsFunc(path, unicode.IsControl):
		return "The name of the file with the old root has control characters. Look at its folder on the host and add the new root there by hand."
	case strings.HasPrefix(path, "/usr/local/share/ca-certificates/"), strings.HasPrefix(path, "/etc/ssl/certs/"):
		return "sudo cp " + newRootFile + " /usr/local/share/ca-certificates/new-root.crt && sudo update-ca-certificates"
	case strings.HasPrefix(path, "/etc/pki/ca-trust/"):
		return "sudo cp " + newRootFile + " /etc/pki/ca-trust/source/anchors/new-root.pem && sudo update-ca-trust extract"
	case strings.Contains(path, `\`):
		return "certutil -addstore -f Root " + newRootFile
	case strings.HasPrefix(path, "-"):
		return "cat " + newRootFile + " | sudo tee -a -- " + fileaccess.ShellWord(path) + " >/dev/null"
	default:
		return "cat " + newRootFile + " | sudo tee -a " + fileaccess.ShellWord(path) + " >/dev/null"
	}
}

// requireTrustedHosts keeps a run from starting into a known outage, unless a person says why.
func requireTrustedHosts(hosts []fleetHostTrust, reason string) error {
	var missing []string
	for _, host := range hosts {
		if !host.HoldsNewRoot {
			missing = append(missing, host.HostName)
		}
	}
	if len(missing) == 0 || strings.TrimSpace(reason) != "" {
		return nil
	}
	return errStatus(http.StatusConflict, "these hosts do not trust the new CA's root yet and would refuse every service that moves: "+
		strings.Join(missing, ", ")+". Add the root on each before the first group, then look again. To start anyway, give accept_untrusted_hosts_reason")
}
