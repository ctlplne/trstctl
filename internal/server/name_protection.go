// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

type (
	protocolRequesterKey struct{}
	previousLeafKey      struct{}
)

// protocolRequester names who asks, as an exception in a rule names them: the ACME account or
// enrollment client of a protocol, else the authenticated actor.
func protocolRequester(ctx context.Context) string {
	if by, ok := ctx.Value(protocolRequesterKey{}).(string); ok && by != "" {
		return by
	}
	actor, _ := events.ActorFromContext(ctx)
	return actor.Subject
}

// protocolAskedNames are the names a protocol request asks for.
func protocolAskedNames(info crypto.CSRInfo) profile.AskedNames {
	return profile.AskedFromNames(slices.Concat(protocolDNSNames(info), info.IPAddresses, info.EmailAddresses, info.URIs)...)
}

// nameVerdict asks the rules that protect names about an enrollment. An enrollment that
// replaces a certificate with the same names under the same rule asks for nobody.
func (p *protocolIssuer) nameVerdict(ctx context.Context, tenantID, rule string, names profile.AskedNames) (profile.NameVerdict, error) {
	if p.store == nil {
		return profile.NameVerdict{}, nil
	}
	previous, _ := ctx.Value(previousLeafKey{}).([]byte)
	renewal, err := renewsSameEnrollment(ctx, p.store, tenantID, rule, names, previous)
	if err != nil {
		return profile.NameVerdict{}, err
	}
	return orchestrator.JudgeCertificateNames(ctx, p.store, tenantID,
		profile.NameAsk{Names: names, Rule: rule, By: protocolRequester(ctx), Renewal: renewal})
}

// renewsSameEnrollment reads the certificate that the admission checks proved this request
// replaces: it has every name, it came under the same rule and it is not revoked.
func renewsSameEnrollment(ctx context.Context, st *store.Store, tenantID, rule string, names profile.AskedNames, previous []byte) (bool, error) {
	if len(previous) == 0 {
		return false, nil
	}
	info, err := certinfo.Inspect(previous)
	if err != nil {
		return false, nil
	}
	held := profile.AskedFromNames(info.Names()...)
	if len(held.All()) == 0 {
		held.Add(info.CommonName)
	}
	if !names.Within(held) {
		return false, nil
	}
	known, err := st.GetCertificateByFingerprint(ctx, tenantID, info.SHA256Fingerprint)
	if store.IsNotFound(err) {
		return false, nil
	}
	return err == nil && known.IssuanceProfile == rule && known.Status != "revoked", err
}

// protectHostRequestNames asks the rules that protect names again where the request of a
// host's job is signed, about the names it really carries. The command that queued the job
// judged the identity's own name; only a request with further names costs a read here. An
// approval of this identity, a renewal of names that it holds and a certificate that no rule
// protects pass.
func (d *issuanceDispatcher) protectHostRequestNames(ctx context.Context, tenantID string, ident store.Identity, intent RelayDeployIntent, csrDER []byte) error {
	info, err := d.inspectSubjectCSR(csrDER)
	if err != nil {
		return err
	}
	ask := profile.NameAsk{Names: protocolAskedNames(info)}
	if ask.Names.Within(profile.AskedFromNames(ident.Name)) {
		return nil
	}
	if intent.Issuance != nil {
		ask.Rule = intent.Issuance.ProfileName
	}
	verdict, err := orchestrator.JudgeCertificateNames(ctx, d.store, tenantID, ask)
	if err != nil || verdict.Rule == "" {
		return err
	}
	if held, err := d.identityHoldsNames(ctx, tenantID, ident, intent, ask.Names); err != nil || held {
		return err
	}
	// Who asked decides which exceptions of a rule apply.
	requester, approval, err := d.orch.IdentityIssuanceCommand(ctx, tenantID, ident.ID)
	if err != nil {
		return err
	}
	if approval != nil {
		if approved, err := approval.ApprovesIdentity(ident); err != nil || approved {
			return err
		}
	}
	ask.By = requester
	verdict, err = orchestrator.JudgeCertificateNames(ctx, d.store, tenantID, ask)
	if err != nil || verdict.Rule == "" {
		return err
	}
	return &profile.NameProtectedError{Verdict: verdict, By: requester}
}

// identityHoldsNames reports a renewal: every asked name is on the certificate that the job
// replaces, or on one that the identity has.
func (d *issuanceDispatcher) identityHoldsNames(ctx context.Context, tenantID string, ident store.Identity, intent RelayDeployIntent, names profile.AskedNames) (bool, error) {
	held, err := d.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, ident.OwnerID, ident.Name)
	if err != nil {
		return false, err
	}
	if id := intent.PredecessorCertificateID; id != "" {
		certificate, err := d.store.GetCertificate(ctx, tenantID, id)
		if err != nil && !store.IsNotFound(err) {
			return false, err
		}
		held = append(held, certificate)
	}
	for _, fingerprint := range []string{intent.PQCPredecessorFingerprint, intent.ReprotectPredecessorFingerprint} {
		if fingerprint == "" {
			continue
		}
		certificate, err := d.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
		if err != nil && !store.IsNotFound(err) {
			return false, err
		}
		held = append(held, certificate)
	}
	return slices.ContainsFunc(held, func(c store.Certificate) bool {
		return names.Within(profile.AskedFromNames(c.SANs...))
	}), nil
}

// refuseProtectedWorkloadName refuses a workload identity that a rule protects by listing its
// URI. These ways carry no rule and no approval.
func refuseProtectedWorkloadName(ctx context.Context, st *store.Store, tenantID, spiffeID string) error {
	if st == nil {
		return nil
	}
	names := profile.AskedFromNames(spiffeID)
	by := protocolRequester(ctx)
	verdict, err := orchestrator.JudgeCertificateNames(ctx, st, tenantID, profile.NameAsk{Names: names, By: by})
	if err != nil || verdict.Rule == "" {
		return err
	}
	return &profile.NameProtectedError{Verdict: verdict, By: by}
}
