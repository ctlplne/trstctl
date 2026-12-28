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
	return err == nil && known.IssuedHere() && known.IssuanceProfile == rule && known.Status != "revoked", err
}

type approvedNamesKey struct{}

// withApprovedNames marks the job of a renewal whose command a second person approved with
// every name of the certificate that it replaces.
func withApprovedNames(ctx context.Context, approval *store.OperationApprovalUse, replaced store.Certificate) context.Context {
	if approval == nil || !approval.ApprovesNames(profile.AskedFromNames(replaced.SANs...).All()) {
		return ctx
	}
	return context.WithValue(ctx, approvedNamesKey{}, true)
}

func namesApproved(ctx context.Context) bool {
	approved, _ := ctx.Value(approvedNamesKey{}).(bool)
	return approved
}

// protectHostRequestNames asks the rules that protect names again where the request of a
// host's job is signed, about the names it really carries. The command that queued the job
// judged the identity's own name; only a request with further names costs a read here. A
// renewal of names that a certificate from here has, an approval whose approver read these
// names and a certificate that no rule protects pass.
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
	if intent.NamesApproved {
		return nil
	}
	if held, err := d.identityHoldsNames(ctx, tenantID, ident, intent, ask.Names); err != nil || held {
		return err
	}
	if approved, err := d.moveApproved(ctx, tenantID, intent); err != nil || approved {
		return err
	}
	// Who asked decides which exceptions of a rule apply.
	requester, approval, err := d.orch.IdentityIssuanceCommand(ctx, tenantID, ident.ID)
	if err != nil {
		return err
	}
	if approval != nil {
		// Who approved the identity read its own names, and not those of a certificate that
		// was found where it was installed.
		read, err := d.identityOwnNames(ctx, tenantID, ident)
		if err != nil {
			return err
		}
		if ask.Names.Within(profile.AskedFromNames(read...)) {
			if approved, err := approval.ApprovesIdentity(ident); err != nil || approved {
				return err
			}
		}
	}
	ask.By = requester
	verdict, err = orchestrator.JudgeCertificateNames(ctx, d.store, tenantID, ask)
	if err != nil || verdict.Rule == "" {
		return err
	}
	return &profile.NameProtectedError{Verdict: verdict, By: requester}
}

// identityOwnNames are the names that the identity itself asks for, without those of a
// certificate that it replaces.
func (d *issuanceDispatcher) identityOwnNames(ctx context.Context, tenantID string, ident store.Identity) ([]string, error) {
	reviewed, err := d.reviewedSwitchingDNSNames(ctx, tenantID, ident)
	if err != nil {
		return nil, err
	}
	targetType := ""
	if id := orchestrator.IdentityDeploymentTargetID(ident.Attributes); id != "" {
		target, err := d.store.GetDeploymentTarget(ctx, tenantID, id)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
		targetType = target.Type
	}
	return orchestrator.IdentitySubjectNames(ident, targetType, reviewed), nil
}

// moveApproved reports whether a second person approved the start of the move to another CA
// that queued this job, with this identity and the certificate that it replaces.
func (d *issuanceDispatcher) moveApproved(ctx context.Context, tenantID string, intent RelayDeployIntent) (bool, error) {
	if intent.MigrationRunID == "" {
		return false, nil
	}
	recorded, err := d.store.GetMigrationRun(ctx, tenantID, intent.MigrationRunID)
	if err != nil {
		return false, err
	}
	return recorded.Run.Approval.CoversMember(intent.IdentityID, intent.PredecessorCertificateID), nil
}

// identityHoldsNames reports a renewal: every asked name is on the certificate that the job
// replaces, or on one that the identity has, and that certificate was issued here.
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
		return c.IssuedHere() && names.Within(profile.AskedFromNames(c.SANs...))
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
