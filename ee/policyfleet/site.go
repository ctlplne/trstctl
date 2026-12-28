// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantseal"
)

// ReportDestination is the outbox destination of a report to a center.
const ReportDestination = "policy_fleet.report"

type reportCommand struct {
	CenterID string `json:"center_id"`
}

// saved records what changed at the site and tells the center of it, when the
// center has an address.
func (s *Service) saved(eventType, tenantID string, c *Center) pending {
	p := event(eventType, c)
	if c.URL == "" || s.Outbox == nil {
		return p
	}
	p.send = func(ctx context.Context, tx pgx.Tx) error {
		return s.queueReport(ctx, tx, tenantID, c.ID)
	}
	return p
}

// queueReport queues one report for a center unless one already waits. The report
// says how the site stands when it leaves, so one waiting report is enough.
func (s *Service) queueReport(ctx context.Context, tx pgx.Tx, tenantID, centerID string) error {
	payload, err := json.Marshal(reportCommand{CenterID: centerID})
	if err != nil {
		return err
	}
	lane := ReportDestination + ":" + centerID
	var waiting bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND destination = $2 AND effect_lane = $3
		AND status = 'pending')`, tenantID, ReportDestination, lane).Scan(&waiting); err != nil || waiting {
		return err
	}
	_, err = s.Outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: ReportDestination, EffectLane: lane,
		IdempotencyKey: "policy-fleet-report:" + uuid.NewString(), Payload: payload})
	return err
}

// Centers lists the centers that this installation takes part with.
func (s *Service) Centers(ctx context.Context, tenantID string) ([]*Center, error) {
	return list[*Center](ctx, s, tenantID, kindCenter)
}

// Center returns one of them.
func (s *Service) Center(ctx context.Context, tenantID, id string) (*Center, error) {
	return one[*Center](ctx, s, tenantID, kindCenter, id)
}

// AcceptRequest is what an administrator of a site agrees to.
type AcceptRequest struct {
	Card Card `json:"card"`
	// Fingerprint is the center's, as its administrator read it to this person.
	Fingerprint string `json:"fingerprint"`
	// Kinds are the kinds of settings that the center may offer.
	Kinds  []string `json:"kinds"`
	URL    string   `json:"url,omitempty"`
	Token  bearer   `json:"token,omitempty"`
	CAPEM  string   `json:"ca_pem,omitempty"`
	Egress []string `json:"private_egress_cidrs,omitempty"`
}

func credentialAAD(tenantID, centerID string) []byte {
	return []byte("trstctl/policy-fleet/bearer/v1\x00" + tenantID + "\x00" + centerID)
}

func checkKinds(kinds []string) ([]string, error) {
	out := []string{}
	for _, k := range allKinds {
		if slices.Contains(kinds, k) {
			out = append(out, k)
		}
	}
	for _, k := range kinds {
		if !slices.Contains(allKinds, k) {
			return nil, refuse("Choose kinds of settings from: %s.", strings.Join(allKinds, ", "))
		}
	}
	if len(out) == 0 {
		return nil, refuse("Name at least one kind of settings, or end taking part.")
	}
	return out, nil
}

// Accept makes this installation take part with a center, for the named kinds.
// mayEgress says whether the person may send the control plane to private addresses.
func (s *Service) Accept(ctx context.Context, tenantID, by string, req AcceptRequest, mayEgress bool) (*Center, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	card := req.Card
	enrollment, err := uuid.Parse(card.EnrollmentID)
	if card.Format != cardFormat || err != nil || card.Center == "" || len(card.Center) > 4*maxNameRunes {
		return nil, refuse("This is not a center card. Copy the whole card that the center showed for this installation.")
	}
	if _, err := jose.ParseJWKSet(card.PublicJWKS); err != nil {
		return nil, refuse("The card carries no usable public key. Copy the whole card again.")
	}
	own, err := s.signerKeys(ctx)
	if err != nil {
		return nil, err
	}
	if card.SiteFingerprint != fingerprint(own) {
		return nil, refuse("This card was made for another installation. Ask the center to register this one and to send its card.")
	}
	if got := fingerprint(card.PublicJWKS); !strings.EqualFold(strings.TrimSpace(req.Fingerprint), got) {
		return nil, refuse("The card's key fingerprint is %s. Ask the administrator of the center to read theirs to you, by phone or another way, and give that fingerprint.", got)
	}
	kinds, err := checkKinds(req.Kinds)
	if err != nil {
		return nil, err
	}
	center := &Center{ID: enrollment.String(), Name: card.Center, PublicJWKS: string(card.PublicJWKS),
		Fingerprint: fingerprint(card.PublicJWKS), Kinds: kinds, AcceptedBy: by, AcceptedAt: s.now(), State: StateNone}
	sealed, err := s.sealAccess(ctx, tenantID, center, req, mayEgress)
	if err != nil {
		return nil, err
	}
	all, err := s.Centers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, other := range all {
		if other.ID == center.ID {
			return nil, refuseAs(http.StatusConflict, "This card was already used. Ask the center to register this installation again.")
		}
		if other.EndedAt == nil && other.Fingerprint == center.Fingerprint {
			return nil, refuseAs(http.StatusConflict, "This installation already takes part with %s. End that first.", other.Name)
		}
	}
	if sealed != nil {
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO policyfleet_credentials (tenant_id, center_id, sealed) VALUES ($1, $2, $3)
				ON CONFLICT (tenant_id, center_id) DO UPDATE SET sealed = EXCLUDED.sealed`, tenantID, center.ID, sealed)
			return err
		}); err != nil {
			return nil, err
		}
	}
	err = s.change(ctx, tenantID, func(context.Context, pgx.Tx) ([]pending, error) {
		return []pending{s.saved(EventCenterAccepted, tenantID, center)}, nil
	})
	return center, err
}

// sealAccess checks the address of a center and seals the access key for it.
// Without an address the offers and reports are carried as files.
func (s *Service) sealAccess(ctx context.Context, tenantID string, center *Center, req AcceptRequest, mayEgress bool) ([]byte, error) {
	url := strings.TrimRight(strings.TrimSpace(req.URL), "/")
	if url == "" {
		if len(req.Token) > 0 {
			return nil, refuse("An access key is only used with an address. Add the address or leave the key out.")
		}
		return nil, nil
	}
	// Never this machine: the operator's ceiling excludes loopback for every tenant.
	if !strings.HasPrefix(url, "https://") {
		return nil, refuse("Use an https address.")
	}
	if len(req.Egress) > 0 {
		if !mayEgress {
			return nil, refuse("Reaching a private address needs the permission egress:private. Ask an administrator who has it.")
		}
		if _, err := netsec.PrivateEgressWithinCeiling(req.Egress, s.Ceiling); err != nil {
			return nil, refuse("The private network is outside what the operator of this installation allows: %v.", err)
		}
	}
	if len(req.Token) == 0 {
		return nil, refuse("Give the access key that the center made for this installation.")
	}
	if s.Crypto == nil {
		return nil, refuse("This installation cannot keep an access key safely. Take part without an address and carry files instead.")
	}
	center.URL, center.CAPEM, center.Egress = url, req.CAPEM, req.Egress
	var sealed []byte
	err := s.Crypto.WithTenant(ctx, tenantID, func(c tenantseal.Cipher) error {
		var err error
		sealed, err = c.Seal(req.Token, credentialAAD(tenantID, center.ID))
		return err
	})
	return sealed, err
}

// bearer is an access key as it arrives: bytes, so that it can be wiped.
type bearer []byte

// UnmarshalJSON copies the characters between the quotes. An access key of this
// product has no character that JSON escapes.
func (b *bearer) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || strings.ContainsRune(string(raw[1:len(raw)-1]), '\\') {
		return errors.New("the access key is not a key that this product makes")
	}
	*b = append(bearer(nil), raw[1:len(raw)-1]...)
	return nil
}

// amend changes the record of one center under the lock. do says which event the
// change is, or "" when nothing changes.
func (s *Service) amend(ctx context.Context, tenantID, id string, do func(ctx context.Context, tx pgx.Tx, c *Center) (string, error)) (*Center, error) {
	var out *Center
	err := s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		c, err := oneTx[*Center](ctx, tx, tenantID, kindCenter, id)
		if err != nil {
			return nil, err
		}
		out = c
		eventType, err := do(ctx, tx, c)
		if err != nil || eventType == "" {
			return nil, err
		}
		return []pending{s.saved(eventType, tenantID, c)}, nil
	})
	return out, err
}

func active(c *Center) error {
	if c.EndedAt != nil {
		return refuseAs(http.StatusConflict, "You ended taking part with %s.", c.Name)
	}
	return nil
}

// SetKinds changes which kinds of settings the center may offer. Taking some away
// needs no license.
func (s *Service) SetKinds(ctx context.Context, tenantID, id string, kinds []string) (*Center, error) {
	kinds, err := checkKinds(kinds)
	if err != nil {
		return nil, err
	}
	return s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if err := active(c); err != nil {
			return "", err
		}
		if slices.ContainsFunc(kinds, func(k string) bool { return !slices.Contains(c.Kinds, k) }) {
			if err := s.writable(); err != nil {
				return "", err
			}
		}
		c.Kinds = kinds
		if offered := c.Offer; offered != nil && offered.Action == ActionFollow && offered.Release != nil {
			switch missing := notAccepted(offered.Release, kinds); {
			case len(missing) > 0 && c.State == StateOffered:
				c.State, c.Why = StateRefused, unaccepted(missing)
			case len(missing) == 0 && c.State == StateRefused:
				c.State, c.Why = StateOffered, ""
			}
		}
		return EventCenterChanged, nil
	})
}

// End stops taking part, at once and without a license. What was applied stays.
func (s *Service) End(ctx context.Context, tenantID, id string) (*Center, error) {
	return s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if c.EndedAt != nil {
			return "", nil
		}
		at := s.now()
		c.EndedAt, c.Offer, c.State, c.Why, c.Drift = &at, nil, StateNone, "", nil
		return EventCenterEnded, nil
	})
}

func notAccepted(r *Release, kinds []string) []string {
	var out []string
	for _, k := range kindsOf(r.ChangeSet) {
		if !slices.Contains(kinds, k) {
			out = append(out, k)
		}
	}
	return out
}

func unaccepted(kinds []string) string {
	return "This installation does not accept " + strings.ReplaceAll(strings.Join(kinds, " or "), "_", " ") + " from this center, so nothing of the release is applied."
}

// Receive takes an offer that the center signed. A forged, foreign, old or stale
// one is refused and changes nothing but the note of the refusal.
func (s *Service) Receive(ctx context.Context, tenantID, id string, in Signed) (*Center, error) {
	center, err := s.Center(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if err := active(center); err != nil {
		return nil, err
	}
	var offer Offer
	if err := s.checkOffer(center, in, &offer); err != nil {
		if recorded := s.noteRefusal(ctx, tenantID, id, EventOfferRefused, err); recorded != nil {
			return nil, errors.Join(err, recorded)
		}
		return nil, err
	}
	return s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if err := active(c); err != nil {
			return "", err
		}
		if c.Offer != nil && offer.Sequence <= c.Offer.Sequence {
			if offer.Sequence < c.Offer.Sequence {
				return "", refuseAs(http.StatusConflict, "This offer is older than one that is already here. Ask the center for its newest one.")
			}
			return "", nil
		}
		return s.take(c, offer)
	})
}

func (s *Service) checkOffer(c *Center, in Signed, offer *Offer) error {
	if err := open([]byte(c.PublicJWKS), offerFormat, in, offer, "center"); err != nil {
		return err
	}
	switch {
	case offer.EnrollmentID != c.ID:
		return refuseAs(http.StatusForbidden, "This offer was made for another installation.")
	case offer.IssuedAt.After(s.now().Add(clockSlack)):
		return refuse("This offer is dated in the future. Check the clocks of both installations.")
	case offer.IssuedAt.Before(s.now().Add(-offerLifetime)):
		return refuseAs(http.StatusConflict, "This offer is more than %d days old. Ask the center for a new one.", int(offerLifetime.Hours()/24))
	case c.Offer != nil && offer.Sequence < c.Offer.Sequence:
		return refuseAs(http.StatusConflict, "This offer is older than one that is already here. Ask the center for its newest one.")
	case offer.Release != nil && api.ChangeSetDigest(offer.Release.ChangeSet) != offer.Release.Digest:
		return refuse("The release does not match its digest. Ask the center for a new one.")
	case offer.Action != ActionNone && offer.Release == nil:
		return refuse("The offer names no release.")
	}
	return nil
}

// take puts a checked offer into the record.
func (s *Service) take(c *Center, offer Offer) (string, error) {
	offered := &Offered{Action: offer.Action, Sequence: offer.Sequence, ReceivedAt: s.now(), RolloutID: offer.RolloutID, Release: offer.Release}
	applied := c.applied()
	holds := func(r *Release) bool { return applied != nil && r != nil && applied.ReleaseID == r.ID }
	started := func(r *Release) bool {
		return holds(r) || (c.Offer != nil && r != nil && c.Offer.Release != nil && c.Offer.Release.ID == r.ID && c.State != StateOffered)
	}
	if offer.Action == ActionFollow && !s.licensed() && !started(offer.Release) {
		return "", refuseAs(http.StatusForbidden, "%s", lapsed)
	}
	c.LastError = ""
	sameRelease := c.Offer != nil && c.Offer.Release != nil && offer.Release != nil && c.Offer.Release.ID == offer.Release.ID
	c.Offer = offered
	switch offer.Action {
	case ActionFollow:
		switch missing := notAccepted(offer.Release, c.Kinds); {
		case len(missing) > 0:
			c.State, c.Why, c.Items = StateRefused, unaccepted(missing), nil
		case !sameRelease && !holds(offer.Release):
			c.State, c.Why, c.Items = StateOffered, "", nil
		case c.State == StateTakenBack:
			c.State, c.Why, c.Items = StateOffered, "", nil
		}
	case ActionTakeBack:
		if !holds(offer.Release) {
			// Nothing of it is here, so there is nothing to put back.
			c.State, c.Why, c.Items = StateTakenBack, "Nothing of this release was applied here.", nil
		}
	case ActionNone:
		c.Offer.Release = nil
	}
	return EventOfferReceived, nil
}

// noteRefusal keeps what was refused or what failed, for the person who looks.
func (s *Service) noteRefusal(ctx context.Context, tenantID, id, eventType string, cause error) error {
	var said refusal
	if !errors.As(cause, &said) {
		return nil
	}
	_, err := s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if c.EndedAt != nil || c.LastError == said.sentence {
			return "", nil
		}
		c.LastError = said.sentence
		return eventType, nil
	})
	return err
}

// Refuse records that this installation will not apply the offered release, and why.
func (s *Service) Refuse(ctx context.Context, tenantID, id, reason, by string) (*Center, error) {
	reason, err := text("the reason", reason, maxTextRunes)
	if err != nil {
		return nil, err
	}
	return s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if err := active(c); err != nil {
			return "", err
		}
		if c.Offer == nil || c.Offer.Action != ActionFollow || c.State == StateApplied {
			return "", refuseAs(http.StatusConflict, "There is no release to refuse.")
		}
		c.State, c.Why = StateRefused, by+" refused the release: "+reason
		return EventReleaseRefused, nil
	})
}
