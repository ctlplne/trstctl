// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// A renewal gets the names that an identity has without a new question, and its certificate goes
// where the destination says. Whoever runs that place has the certificate, so a rule that asks a
// second person for the names asks one again before the certificate goes to another place. The
// decision stands where the event is written, so that no way to the write can leave it out.

// ProtectedSite is an identity whose certificate needs a second person to go to another place.
type ProtectedSite struct {
	Identity store.Identity
	// Names are those that its next certificate gets without a question.
	Names []string
	// Why says which rule asks.
	Why string
}

// PlaceUndecidedError refuses a change that sends such a certificate to another place and
// carries no decision of a second person.
type PlaceUndecidedError struct {
	Destination string
	Site        ProtectedSite
}

func (e *PlaceUndecidedError) Error() string {
	return fmt.Sprintf("this sends the next certificate of %s to another place. %s Nothing was changed. Save the new settings of the destination %s on the Connectors page or with 'trstctl-cli connector target update', or set up a new certificate for the other place: both ask the second person",
		e.Site.Identity.Name, e.Site.Why, e.Destination)
}

// ProtectedSites returns those of the identities whose certificate needs a second person to go
// to another place: a rule protects one of its names, its own rule asks for every certificate,
// or two people decide about every certificate here. by is who changes the place; an exception
// in a rule can name them.
func (o *Orchestrator) ProtectedSites(ctx context.Context, tenantID, by string, identities ...string) ([]ProtectedSite, error) {
	if len(identities) == 0 {
		return nil, nil
	}
	rules, err := ActiveRules(ctx, o.store, tenantID)
	if err != nil || !o.authority.TwoPeople && !slices.ContainsFunc(rules, func(rule profile.CertificateProfile) bool { return rule.RequiresApproval }) {
		return nil, err
	}
	var out []ProtectedSite
	for _, id := range identities {
		identity, err := o.store.GetIdentity(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		issued, err := o.store.EveryCertificateIssuedForIdentity(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		names := profile.AskedFromNames(identity.Name)
		for _, certificate := range issued {
			names.Add(CertificateNames(certificate).All()...)
		}
		own, err := o.ProfileApprovalRequirement(ctx, tenantID, id)
		var gone *ProfileNotActiveError
		if err != nil && !errors.As(err, &gone) {
			return nil, err
		}
		verdict := profile.JudgeNames(rules, profile.NameAsk{Names: names, Rule: own.ProfileName, By: by}, time.Now())
		if !o.authority.TwoPeople && !verdict.RequiresApproval(own.RequiresApproval) {
			continue
		}
		why := verdict.Reason()
		switch {
		case why != "":
		case own.RequiresApproval:
			why = "Its rule “" + own.ProfileName + "” needs a second person for each certificate."
		default:
			why = "Here a second person decides about every certificate."
		}
		out = append(out, ProtectedSite{Identity: identity, Names: names.All(), Why: why})
	}
	return out, nil
}

// MovesCertificates reports whether new settings can change where a destination puts a
// certificate. Its name, and where the certificate is looked at afterwards, cannot.
func MovesCertificates(before store.DeploymentTarget, connector string, config json.RawMessage) bool {
	if !strings.EqualFold(strings.TrimSpace(before.Type), strings.TrimSpace(connector)) {
		return true
	}
	was, err := placeSettings(before.Config)
	if err != nil {
		return true
	}
	now, err := placeSettings(config)
	return err != nil || !reflect.DeepEqual(was, now)
}

func placeSettings(config json.RawMessage) (map[string]any, error) {
	settings := map[string]any{}
	if len(bytes.TrimSpace(config)) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(config))
		decoder.UseNumber()
		if err := decoder.Decode(&settings); err != nil {
			return nil, err
		}
	}
	delete(settings, "verify_address")
	delete(settings, "verify_server_name")
	return settings, nil
}

// WithPlaceDecision records in ctx that these settings of a destination were decided for the
// certificates that go there. Only the code that asks the second person calls it.
func WithPlaceDecision(ctx context.Context, target store.DeploymentTarget) context.Context {
	resource, settings := placeDecision(target)
	return WithAuthorityDecision(ctx, resource, settings)
}

func placeDecision(target store.DeploymentTarget) (resource, settings string) {
	return "destination:" + strings.ToLower(target.ID),
		crypto.SHA256Hex([]byte(strings.ToLower(strings.TrimSpace(target.Type)) + "\x00" + string(target.Config)))
}

func placeDecided(ctx context.Context, target store.DeploymentTarget) bool {
	resource, settings := placeDecision(target)
	return requireDecided(ctx, resource, []string{settings}) == nil
}

// requireDecidedSettings holds new settings of a destination, also of one that was deleted and
// is made again, to the rules of the certificates that go there.
func (o *Orchestrator) requireDecidedSettings(ctx context.Context, tenantID string, target store.DeploymentTarget) error {
	before, err := o.store.LastDeploymentTarget(ctx, tenantID, target.ID)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if placeDecided(ctx, target) || !MovesCertificates(before, target.Type, target.Config) {
		return nil
	}
	bound, err := o.store.IdentityIDsBoundToDeploymentTarget(ctx, tenantID, target.ID)
	if err != nil {
		return err
	}
	return o.refuseUndecidedPlace(ctx, tenantID, before.Name, bound...)
}

// requireDecidedBinding holds another destination of an identity to the same rules. The first
// certificate is asked for together with the place that it goes to.
func (o *Orchestrator) requireDecidedBinding(ctx context.Context, tenantID, identityID string, target store.DeploymentTarget) error {
	identity, err := o.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if State(identity.Status) == StateRequested || strings.EqualFold(IdentityDeploymentTargetID(identity.Attributes), target.ID) || placeDecided(ctx, target) {
		return nil
	}
	return o.refuseUndecidedPlace(ctx, tenantID, target.Name, identityID)
}

func (o *Orchestrator) refuseUndecidedPlace(ctx context.Context, tenantID, destination string, identities ...string) error {
	sites, err := o.ProtectedSites(ctx, tenantID, "", identities...)
	if err != nil || len(sites) == 0 {
		return err
	}
	return &PlaceUndecidedError{Destination: destination, Site: sites[0]}
}
