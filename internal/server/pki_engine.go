// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
)

// The secret store's PKI engine under certificate rules. It has no check of its
// own: the rule, its names, key, usages and lifetime, its issuing CA and its
// default owner are decided by the issuer that serves the enrollment protocols.

// pkiEngineProtocol is what a rule's allowed_protocols calls a request made over the API.
const pkiEngineProtocol = "api"

type (
	pkiEngineKey    struct{}
	approvedRuleKey struct{}
)

type approvedRule struct {
	name    string
	version int
}

func fromPKIEngine(ctx context.Context) bool {
	_, ok := ctx.Value(pkiEngineKey{}).(bool)
	return ok
}

// approvedPKIRule reports whether the API already holds the second person's
// approval for this exact version of the rule.
func approvedPKIRule(ctx context.Context, name string, version int) bool {
	approved, ok := ctx.Value(approvedRuleKey{}).(approvedRule)
	return ok && approved == approvedRule{name, version}
}

type servedPKIEngine struct{ server *Server }

// JudgePKIRequest applies every check of the issuance to the request and signs,
// records and audits nothing.
func (e servedPKIEngine) JudgePKIRequest(ctx context.Context, tenantID string, req api.PKIRuleRequest) (api.PKIRuleJudgement, error) {
	issuer := e.server.newProtocolIssuer()
	issuer.log = nil // a judgement is not a decision to record
	ctx = context.WithValue(ctx, approvedRuleKey{}, approvedRule{req.Rule, req.Version})
	route, err := issuer.profileRoute(ctx, tenantID, req.Rule)
	if err != nil {
		return api.PKIRuleJudgement{}, pkiEngineRefusal(err)
	}
	var info crypto.CSRInfo
	if req.Subject != nil {
		info = *req.Subject
	} else if info, _, err = issuer.inspectCSR(req.CSRDER); err != nil {
		return api.PKIRuleJudgement{}, &api.PKIRuleRefusal{Err: err}
	}
	names := protocolDNSNames(info)
	_, ttl, _, err := issuer.enforceRoutedProfileUse(ctx, tenantID, pkiEngineProtocol, req.Rule, info, names, req.TTL, &route)
	if err != nil {
		return api.PKIRuleJudgement{}, pkiEngineRefusal(err)
	}
	issuerID, issuerSource := IssuingCAID(), ""
	switch {
	case route.external != "":
		issuerID, issuerSource = route.external, "external"
	case route.managed != "":
		if _, err := issuer.enrollmentAuthority(ctx, tenantID, route.managed); err != nil {
			return api.PKIRuleJudgement{}, pkiEngineRefusal(err)
		}
		issuerID, issuerSource = route.managed, "private"
	default:
		shared, err := e.server.builtInCAShared(ctx)
		if err != nil {
			return api.PKIRuleJudgement{}, err
		}
		if shared {
			if err := e.server.builtInCANames(ctx, tenantID, names); err != nil {
				return api.PKIRuleJudgement{}, pkiEngineRefusal(err)
			}
		}
	}
	if req.Subject == nil {
		if err := refuseCompromisedCSRKey(ctx, issuer.store, tenantID, req.CSRDER); err != nil {
			return api.PKIRuleJudgement{}, pkiEngineRefusal(err)
		}
	}
	return api.PKIRuleJudgement{
		TTL: ttl, IssuerID: issuerID, IssuerSource: issuerSource, DNSNames: names,
		KeyAlgorithm: info.KeyAlgorithm, KeyBits: info.KeyBits,
	}, nil
}

// IssuePKIRequest signs and records through the protocol issuer, which judges again.
func (e servedPKIEngine) IssuePKIRequest(ctx context.Context, tenantID string, req api.PKIRuleRequest) (api.PKIRuleLeaf, error) {
	ctx = context.WithValue(ctx, pkiEngineKey{}, true)
	if req.Approved {
		ctx = context.WithValue(ctx, approvedRuleKey{}, approvedRule{req.Rule, req.Version})
	}
	leaf, chain, err := e.server.newProtocolIssuer().issueProtocolLeafChainWithOriginProfile(
		ctx, tenantID, pkiEngineProtocol, "pki-engine:"+req.IssueKey, req.CSRDER, req.TTL, req.KeyOrigin, req.Rule)
	if err != nil {
		return api.PKIRuleLeaf{}, pkiEngineRefusal(err)
	}
	return api.PKIRuleLeaf{CertificateDER: leaf, IssuerChainPEM: chain}, nil
}

// pkiEngineRefusal marks the errors that say the request is not allowed, so that
// the API answers them as such and everything else as a failure.
func pkiEngineRefusal(err error) error {
	if protocolRefusalCause(err) != enrollmentdiag.CauseUnknown || crypto.RefusedSubjectKey(err) ||
		errors.Is(err, errEnrollmentAuthorityUnavailable) {
		return &api.PKIRuleRefusal{Err: err}
	}
	return err
}
