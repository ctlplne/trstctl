// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// certificateHolder is one place that holds a certificate.
type certificateHolder struct {
	DestinationID string `json:"destination_id"`
	Destination   string `json:"destination,omitempty"`
	UnitID        string `json:"unit_id"`
	Unit          string `json:"unit,omitempty"`
	Kind          string `json:"kind,omitempty"`
	// State is "active", or "beside" where the place holds another certificate too.
	State  string    `json:"state"`
	Since  time.Time `json:"since"`
	SeenAt time.Time `json:"seen_at"`
}

// certificateKeyCopy is a destination that a copy of the private key was sent to.
type certificateKeyCopy struct {
	RunID         string    `json:"run_id"`
	DestinationID string    `json:"destination_id"`
	Destination   string    `json:"destination,omitempty"`
	AgentID       string    `json:"agent_id"`
	MadeAt        time.Time `json:"made_at"`
}

type certificateRolloutRun struct {
	RunID     string     `json:"run_id"`
	RolloutID string     `json:"rollout_id"`
	Rollout   string     `json:"rollout,omitempty"`
	As        string     `json:"as"`
	Step      string     `json:"step"`
	Status    string     `json:"status"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// addKeyCopies says in the custody sentence of each certificate that its private key was
// copied, and to how many places. No certificate whose key was copied reads as if the key
// stayed where it was made.
func (a *API) addKeyCopies(ctx context.Context, tenantID string, certs []store.Certificate, items []certificateResponse) error {
	fingerprints := make([]string, len(certs))
	for i, c := range certs {
		fingerprints[i] = c.Fingerprint
	}
	copies, err := a.store.CertificateKeyCopies(ctx, tenantID, fingerprints)
	if err != nil {
		return err
	}
	places := map[string]map[string]bool{}
	for _, c := range copies {
		if places[c.Fingerprint] == nil {
			places[c.Fingerprint] = map[string]bool{}
		}
		places[c.Fingerprint][c.DestinationID] = true
	}
	for i, c := range certs {
		if n := len(places[c.Fingerprint]); n > 0 {
			items[i].CustodySummary = strings.TrimSpace(items[i].CustodySummary + " " + keyCopySentence(n))
		}
	}
	return nil
}

func keyCopySentence(destinations int) string {
	other := "another destination"
	if destinations > 1 {
		other = fmt.Sprintf("%d other destinations", destinations)
	}
	return fmt.Sprintf("An ordered rollout sent a copy of this private key, sealed for the receiver, to %s, so the key has been at %d places. A copy stays on a device until it is removed there.",
		other, destinations+1)
}

// addCertificateHolders adds to a certificate's detail where it is, where its key went and
// the runs of ordered rollouts that it is part of.
func (a *API) addCertificateHolders(ctx context.Context, tenantID string, c store.Certificate, out *certificateResponse) error {
	holders, err := a.store.CertificateHolders(ctx, tenantID, []string{c.Fingerprint})
	if err != nil {
		return err
	}
	for _, h := range holders {
		state := "active"
		if h.Beside {
			state = "beside"
		}
		out.Holders = append(out.Holders, certificateHolder{DestinationID: h.DestinationID, Destination: h.Destination,
			UnitID: h.UnitID, Unit: h.Unit, Kind: h.Kind, State: state, Since: h.Since, SeenAt: h.SeenAt})
	}
	copies, err := a.store.CertificateKeyCopies(ctx, tenantID, []string{c.Fingerprint})
	if err != nil {
		return err
	}
	for _, k := range copies {
		out.KeyCopies = append(out.KeyCopies, certificateKeyCopy{RunID: k.RunID, DestinationID: k.DestinationID,
			Destination: k.Destination, AgentID: k.AgentID, MadeAt: k.MadeAt})
	}
	runs, err := a.store.CertificateRolloutRuns(ctx, tenantID, c.Fingerprint)
	if err != nil {
		return err
	}
	for _, r := range runs {
		out.RolloutRuns = append(out.RolloutRuns, certificateRolloutRun(r))
	}
	return nil
}
