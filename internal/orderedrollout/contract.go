// SPDX-License-Identifier: BUSL-1.1

// Package orderedrollout brings a renewed certificate to several destinations in
// an order that a person approved: first beside the old one where both can stand,
// then into service, then the old one away. The engine knows the order and no
// vendor; a destination knows its device and no order.
package orderedrollout

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

// Phase is what a destination is asked to do.
type Phase string

const (
	// PhaseCheck looks whether the later phases can succeed. It changes nothing.
	PhaseCheck Phase = "check"
	// PhaseAdd puts the new certificate beside the old one, active on every unit.
	PhaseAdd Phase = "add"
	// PhaseSwitch puts the new certificate into service.
	PhaseSwitch Phase = "switch"
	// PhaseObserve looks for traffic that used the new certificate.
	PhaseObserve Phase = "observe"
	// PhaseRemove takes the old certificate away.
	PhaseRemove Phase = "remove"
	// PhaseUndo brings a destination back to the old certificate alone.
	PhaseUndo Phase = "undo"
)

// UnitState says how far one unit is in the phase that was asked for.
type UnitState string

const (
	// UnitDone was read back from the unit: the phase is true for it now.
	UnitDone UnitState = "done"
	// UnitWorking was asked and is not finished, such as a commit that runs.
	UnitWorking UnitState = "working"
	// UnitWaiting cannot be asked now and will be asked again: offline, or locked by somebody.
	UnitWaiting UnitState = "waiting"
	// UnitFailed did not succeed; asking again may.
	UnitFailed UnitState = "failed"
	// UnitRefused needs a person first; asking again changes nothing.
	UnitRefused UnitState = "refused"
)

// Unit is the smallest part of a destination that has a state of its own: one
// firewall, one member of a pair, one server.
type Unit struct {
	ID      string    `json:"id"` // stays the same for the life of the device, such as its serial number
	Name    string    `json:"name"`
	Kind    string    `json:"kind"` // "firewall", "server" or "load balancer"
	Version string    `json:"version,omitempty"`
	State   UnitState `json:"state"`
	// Active are the fingerprints that the unit holds at this place in its active
	// configuration, or serves.
	Active []string `json:"active,omitempty"`
	// Why and Next are sentences for a person: what is so, and what to do about it.
	Why  string `json:"why,omitempty"`
	Next string `json:"next,omitempty"`
	// Proof names what a person can look up on the device: a job, a configuration
	// version, a log entry. Never a secret.
	Proof map[string]string `json:"proof,omitempty"`
	At    time.Time         `json:"at"`
}

// Certificate is one certificate with its chain, leaf first and then in issuing order.
type Certificate struct {
	Fingerprint string    `json:"fingerprint"`
	ChainPEM    []byte    `json:"chain_pem"`
	NotAfter    time.Time `json:"not_after"`
}

// Probe is a connection that an agent made on the clients' side.
type Probe struct {
	From string `json:"from"`
	// FromAddress is the address and port that the connection came from, as the
	// host of From sees them. A device that inspects finds the connection by it.
	FromAddress string    `json:"from_address,omitempty"`
	To          string    `json:"to"`
	ServerName  string    `json:"server_name"`
	Fingerprint string    `json:"fingerprint"`
	At          time.Time `json:"at"`
}

// Request asks a destination for one phase of one run.
type Request struct {
	RolloutID string `json:"rollout_id"`
	RunID     string `json:"run_id"`
	Phase     Phase  `json:"phase"`
	// Target is the saved destination as the approval saw it.
	TargetID       string          `json:"target_id"`
	TargetRevision string          `json:"target_revision"`
	Config         json.RawMessage `json:"config"`
	// Units are the ones that the run may touch: those of its check without the
	// ones that a person left out. An empty list names none. AllUnits is set for
	// the check that asks a destination for the first time, when they are not yet
	// known.
	Units    []string `json:"units"`
	AllUnits bool     `json:"all_units,omitempty"`
	// Only limits the call to some of Units, such as a firewall that was offline.
	Only []string     `json:"only,omitempty"`
	New  *Certificate `json:"new,omitempty"`
	Old  *Certificate `json:"old,omitempty"`
	// Key is the private key of New as PKCS #8 PEM, for PhaseAdd and PhaseSwitch of a
	// destination that gets a copy. The caller wipes it; it is never encoded.
	Key    []byte  `json:"-"`
	Probes []Probe `json:"probes,omitempty"`
	// WindowOpen allows a unit that can hold one certificate only to be changed now.
	WindowOpen bool `json:"window_open,omitempty"`
}

// Names says whether the request lets a destination work on this unit. Every
// destination asks before it does anything.
func (r Request) Names(unit string) bool { return r.AllUnits || slices.Contains(r.Units, unit) }

// Answer is what the destination says after looking at each unit.
type Answer struct {
	Units []Unit `json:"units"`
	// Again is how long to wait before asking for units that work or wait.
	Again time.Duration `json:"again,omitempty"`
}

// Destination does the phases on one kind of device. Every phase may be asked
// again at any time, also by another process: it looks first at what is there and
// does only what is missing.
type Destination interface {
	// Phases lists what this destination can do. One that can hold two certificates
	// at once has PhaseAdd and PhaseRemove; one that serves has PhaseSwitch.
	Phases() []Phase
	Run(ctx context.Context, sandbox connector.Sandbox, request Request) (Answer, error)
}
