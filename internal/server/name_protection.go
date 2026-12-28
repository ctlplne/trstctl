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
