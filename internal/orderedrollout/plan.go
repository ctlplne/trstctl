// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Mode says how a destination takes part.
type Mode string

const (
	// ModeBeside holds the new certificate next to the old one before anything
	// serves it, and drops the old one after the overlap. A firewall that inspects.
	ModeBeside Mode = "beside"
	// ModeServe puts the new certificate into service. A server or load balancer.
	ModeServe Mode = "serve"
)

// Destination limits of one rollout.
const (
	MaxStages       = 8
	MaxDestinations = 24
	MaxUnits        = 200
	// MaxOverlap keeps a rollout from leaving two certificates active for good.
	MaxOverlap = 30 * 24 * time.Hour
	// DefaultOverlap is the time both certificates stay side by side.
	DefaultOverlap = 24 * time.Hour
)

// Target is one saved destination as the approval saw it.
type Target struct {
	TargetID       string          `json:"target_id"`
	TargetName     string          `json:"target_name"`
	TargetRevision string          `json:"target_revision"`
	Connector      string          `json:"connector"`
	Config         json.RawMessage `json:"config,omitempty"`
	CredentialRefs []string        `json:"credential_refs,omitempty"`
	VerifyAddress  string          `json:"verify_address,omitempty"`
	VerifyName     string          `json:"verify_server_name,omitempty"`
	// AgentID and AgentRole name who executes at this destination.
	AgentID   string `json:"agent_id"`
	AgentRole string `json:"agent_role"`
	// OwnerID names who answers for this destination and hears when it holds a run up.
	OwnerID string `json:"owner_id,omitempty"`
	// Copy says that this destination holds a copy of the private key, made for
	// it by the key home.
	Copy bool `json:"copy,omitempty"`
	// WindowAllowed lets a unit that holds one certificate only be changed in a
	// moment in which firewall and server differ.
	WindowAllowed bool `json:"window_allowed,omitempty"`
}

// Stage is destinations that are done together. In a serve stage they follow one
// after another unless Together is set.
type Stage struct {
	Mode         Mode     `json:"mode"`
	Together     bool     `json:"together,omitempty"`
	Destinations []Target `json:"destinations"`
}

// Observe says where the fresh connection is made from and to.
type Observe struct {
	AgentID    string `json:"agent_id"`
	AgentRole  string `json:"agent_role"`
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
}

// Plan is what a person approved.
type Plan struct {
	ID         string  `json:"id"`
	Revision   int     `json:"revision"`
	Name       string  `json:"name"`
	IdentityID string  `json:"identity_id"`
	Stages     []Stage `json:"stages"`
	// KeyHome is the target ID whose agent makes the key.
	KeyHome string `json:"key_home"`
	// Overlap is how long both certificates stay side by side; CompromiseOverlap
	// when the old key is compromised.
	Overlap           time.Duration `json:"overlap"`
	CompromiseOverlap time.Duration `json:"compromise_overlap"`
	RevokeOld         bool          `json:"revoke_old,omitempty"`
	Observe           *Observe      `json:"observe,omitempty"`
}

// Destination returns the target with the given ID and its stage's mode.
func (p Plan) Destination(id string) (Target, Mode, bool) {
	for _, stage := range p.Stages {
		for _, d := range stage.Destinations {
			if d.TargetID == id {
				return d, stage.Mode, true
			}
		}
	}
	return Target{}, "", false
}

// Destinations lists every destination in stage order.
func (p Plan) Destinations() []Target {
	var out []Target
	for _, stage := range p.Stages {
		out = append(out, stage.Destinations...)
	}
	return out
}

func (p Plan) stages(mode Mode) []Stage {
	var out []Stage
	for _, s := range p.Stages {
		if s.Mode == mode {
			out = append(out, s)
		}
	}
	return out
}

// Copies lists the destinations that receive a copy of the private key.
func (p Plan) Copies() []Target {
	var out []Target
	for _, d := range p.Destinations() {
		if d.Copy {
			out = append(out, d)
		}
	}
	return out
}

// Validate checks the shape of a plan. Whether the destinations exist and their
// agents can be reached is checked where they are looked up.
func (p Plan) Validate() error {
	if p.Name == "" || len(p.Name) > 128 {
		return errors.New("give the rollout a name of at most 128 characters")
	}
	if p.IdentityID == "" {
		return errors.New("choose the certificate that this rollout renews")
	}
	if len(p.Stages) == 0 || len(p.Stages) > MaxStages {
		return fmt.Errorf("a rollout has 1 to %d stages", MaxStages)
	}
	seen := []string{}
	serve := false
	for _, s := range p.Stages {
		if s.Mode != ModeBeside && s.Mode != ModeServe {
			return errors.New(`the mode of a stage is "beside" or "serve"`)
		}
		if s.Mode == ModeServe {
			serve = true
		}
		if len(s.Destinations) == 0 {
			return errors.New("each stage needs at least one destination")
		}
		for _, d := range s.Destinations {
			if d.TargetID == "" || slices.Contains(seen, d.TargetID) {
				return errors.New("name each destination once")
			}
			seen = append(seen, d.TargetID)
			if d.TargetID == p.KeyHome {
				if s.Mode != ModeServe {
					return errors.New("the key is made where the certificate is served: choose a destination of a serve stage as key home")
				}
				if d.Copy {
					return errors.New("the key home makes the key itself and needs no copy")
				}
				continue
			}
			if !d.Copy {
				return fmt.Errorf("destination %s uses the certificate of another one, so it needs a copy of the private key: allow the copy or leave it out", d.TargetName)
			}
		}
	}
	if !serve {
		return errors.New("a rollout needs a destination that serves the certificate")
	}
	if len(seen) > MaxDestinations {
		return fmt.Errorf("a rollout has at most %d destinations", MaxDestinations)
	}
	if !slices.Contains(seen, p.KeyHome) {
		return errors.New("choose which destination makes the key")
	}
	if p.Overlap < 0 || p.Overlap > MaxOverlap || p.CompromiseOverlap < 0 || p.CompromiseOverlap > p.Overlap {
		return errors.New("the overlap is at most 30 days, and the overlap for a compromise is no longer than the usual one")
	}
	return nil
}
