// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/sshtrustrollout"
)

// A host gives a copy of a new private key to another agent only when its own
// administrator wrote so into the host profile. The control plane cannot add to
// this: it is a file on the host, and it does not count when another account
// than an administrator may change it.

// KeyCopyGrant allows copies of the keys of certificates with these names.
type KeyCopyGrant struct {
	// CertificateNames are the names (DNS names, IP addresses, mail addresses,
	// URIs) that the certificate may carry. A certificate with a name that is
	// not listed is not covered.
	CertificateNames []string          `json:"certificate_names"`
	Receivers        []KeyCopyReceiver `json:"receivers"`
}

// KeyCopyReceiver is one agent that may receive a copy.
type KeyCopyReceiver struct {
	Agent string `json:"agent"`
	// Pin is the receiver key of that agent, as "trstctl-agent key-copy pin"
	// prints it on its host. Only that key gets a copy. It is required: the
	// control plane runs the CA behind an agent's name, so without a pin its
	// word would decide who receives the key.
	Pin string `json:"pin"`
}

const (
	maxKeyCopyGrants = 128
	maxProfileBytes  = 1 << 20
)

func validateKeyCopyGrants(grants []KeyCopyGrant) error {
	if len(grants) > maxKeyCopyGrants {
		return errors.New("relay: key_copies has too many entries")
	}
	for _, grant := range grants {
		if len(grant.CertificateNames) == 0 || len(grant.Receivers) == 0 {
			return errors.New("relay: every key_copies entry needs certificate_names and receivers")
		}
		for _, name := range grant.CertificateNames {
			if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
				return errors.New("relay: key_copies certificate_names holds an empty name or one with spaces around it")
			}
		}
		for _, receiver := range grant.Receivers {
			if mtls.ValidateAgentCommonName(receiver.Agent) != nil {
				return fmt.Errorf("relay: key_copies receiver %q is not an agent name", receiver.Agent)
			}
			if !crypto.ValidKeyCopyReceiverPin(receiver.Pin) {
				return fmt.Errorf("relay: key_copies receiver %q needs a \"pin\": \"sha256:\" followed by 64 hex digits, as \"trstctl-agent key-copy pin\" prints it on that agent's host", receiver.Agent)
			}
		}
	}
	return nil
}

// LoadKeyCopyGrants reads what the profile at path allows now. A profile that
// an ordinary account may change, or that a connector of this agent may write,
// allows nothing.
func LoadKeyCopyGrants(path string) ([]KeyCopyGrant, error) {
	if path == "" {
		return nil, nil
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("relay: host profile path: %w", err)
	}
	file, err := os.Open(absolute) // #nosec G304 -- the operator's own host profile (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("relay: read host profile: %w", err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxProfileBytes+1))
	if err != nil || len(raw) > maxProfileBytes {
		return nil, errors.New("relay: the host profile cannot be read, or is larger than 1 MiB")
	}
	var profile HostProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return nil, fmt.Errorf("relay: decode host profile: %w", err)
	}
	if len(profile.KeyCopies) == 0 {
		return nil, nil
	}
	if err := validateKeyCopyGrants(profile.KeyCopies); err != nil {
		return nil, err
	}
	if err := requireAdministratorOnlyFile(absolute); err != nil {
		return nil, fmt.Errorf("relay: key_copies in %s does not count: %w", absolute, err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, fmt.Errorf("relay: host profile path: %w", err)
	}
	for _, root := range profile.AllowedRoots {
		if r, err := filepath.EvalSymlinks(root); err == nil && (resolved == r || strings.HasPrefix(resolved, strings.TrimSuffix(r, string(os.PathSeparator))+string(os.PathSeparator))) {
			return nil, fmt.Errorf("relay: key_copies in %s does not count: the profile lies in %s, which the agent's connectors may write; move it out of allowed_roots", absolute, root)
		}
	}
	return profile.KeyCopies, nil
}

// KeyCopyWanted is one copy that is asked for.
type KeyCopyWanted struct {
	TenantID string
	// Names are every name of the certificate.
	Names []string
	// Agent is the receiver's name. When only its identifier is known, AgentID
	// is set instead.
	Agent   string
	AgentID string
	// Named is the receiver's name as the control plane gives it, for the
	// sentence that says what to add.
	Named string
	// Pin is the receiver key that offered to receive; empty when no offer
	// exists yet.
	Pin string
}

// CheckKeyCopy reports whether grants allow one copy. The error says what to
// add to the profile. It returns the receiver's name.
func CheckKeyCopy(grants []KeyCopyGrant, want KeyCopyWanted) (string, error) {
	if len(want.Names) == 0 {
		return "", errors.New("the certificate names nothing that a permission could cover")
	}
	agent, pins := want.Agent, []string(nil)
	for _, grant := range grants {
		if !coversNames(grant.CertificateNames, want.Names) {
			continue
		}
		for _, receiver := range grant.Receivers {
			if want.Agent != "" && receiver.Agent != want.Agent ||
				want.Agent == "" && sshtrustrollout.EnrolledAgentID(want.TenantID, receiver.Agent) != want.AgentID {
				continue
			}
			agent, pins = receiver.Agent, append(pins, receiver.Pin)
		}
	}
	if len(pins) == 0 {
		// The offered key is not written into the entry: the control plane
		// carried it, and a pin is worth what it was compared with.
		return "", fmt.Errorf("this host's administrator has not allowed a copy of this private key to %s. Add to the host profile, under \"key_copies\": %s. "+
			"The pin is what \"trstctl-agent key-copy pin\" prints on that agent's host", nameOrPlaceholder(want), KeyCopyEntry(want.Names, nameOrPlaceholder(want), ""))
	}
	if want.Pin != "" && !slices.Contains(pins, want.Pin) {
		return "", fmt.Errorf("the agent %s offers a receiver key other than the one this host pins (offered %s). If the agent was set up again on purpose, run \"trstctl-agent key-copy pin\" on its host and change the pin here", agent, want.Pin)
	}
	return agent, nil
}

func nameOrPlaceholder(want KeyCopyWanted) string {
	if want.Agent != "" {
		return want.Agent
	}
	if mtls.ValidateAgentCommonName(want.Named) == nil && sshtrustrollout.EnrolledAgentID(want.TenantID, want.Named) == want.AgentID {
		return want.Named
	}
	return "NAME-OF-THE-RECEIVING-AGENT"
}

func coversNames(allowed, names []string) bool {
	for _, name := range names {
		if !slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, name) }) {
			return false
		}
	}
	return true
}

// KeyCopyEntry is the profile entry that allows one receiver. Without a pin it
// shows where the pin goes.
func KeyCopyEntry(names []string, agent, pin string) string {
	if pin == "" {
		pin = "sha256:PIN-FROM-THAT-HOST"
	}
	raw, err := json.Marshal(KeyCopyGrant{CertificateNames: names, Receivers: []KeyCopyReceiver{{Agent: agent, Pin: pin}}})
	if err != nil {
		return ""
	}
	return string(raw)
}
