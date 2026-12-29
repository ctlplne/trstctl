// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	mdmchallenge "trstctl.com/trstctl/internal/mdm/challenge"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/protocols/cmp"
	"trstctl.com/trstctl/internal/protocols/est"
	"trstctl.com/trstctl/internal/protocols/scep"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/protocols/ssh"
	"trstctl.com/trstctl/internal/ratelimit"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tsa"
)

const (
	// protocolRATTL is the validity of the in-process SCEP/CMP transport RA cert.
	protocolRATTL = 365 * 24 * time.Hour
	// transportRenewBefore is when a start renews a timestamping or SAML encryption
	// certificate for its key: long before the end, because a server may run for months.
	transportRenewBefore = 180 * 24 * time.Hour
	// samlEncryptionTTL is long because an identity provider keeps a copy of the
	// certificate, which somebody has to replace by hand.
	samlEncryptionTTL = 10 * 365 * 24 * time.Hour
	// sshCAHandle is the fixed signer handle for the SSH CA key (stable across
	// restarts, constrained to PurposeSSHCert).
	sshCAHandle = "ssh-ca"
	// spiffeJWTHandle is the fixed signer handle for the SPIFFE JWT-SVID signing key.
	spiffeJWTHandle = "spiffe-jwt-ca"
	// tsaSignerHandle is the fixed signer handle for the RFC 3161 timestamping key.
	tsaSignerHandle = "tsa-timestamping"
	// defaultSPIFFESocket is the default UDS path the SPIFFE Workload API binds when
	// the operator does not configure one. Its parent is a private runtime
	// directory owned by the control-plane uid, not a shared temporary directory.
	defaultSPIFFESocket = "/run/trstctl-spiffe/workload.sock"
)

// SPIFFESocketPath resolves the path used for both startup and diagnostics.
func SPIFFESocketPath(cfg config.SPIFFEProtocol) string {
	if cfg.SocketPath == "" {
		return defaultSPIFFESocket
	}
	return cfg.SocketPath
}

// CheckSPIFFESocket inspects the effective protocol profile before startup.
// The listener repeats all checks and decides if an existing socket is stale.
func CheckSPIFFESocket(protocols config.Protocols) error {
	effective, err := protocols.Effective()
	if err != nil || !effective.SPIFFE.Enabled {
		return err
	}
	path := SPIFFESocketPath(effective.SPIFFE)
	if err := spiffe.CheckWorkloadSocket(path); err != nil {
		return fmt.Errorf("SPIFFE Workload API socket %q: %w. Set TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH to an absolute socket path in a private 0700 directory owned by the service account", path, err)
	}
	return nil
}

// servedProtocols holds the issuance-protocol servers the control plane mounts on
// its TLS listener (EXC-WIRE-02). It is assembled only when an issuing CA is
// provisioned (a signer is configured); each protocol routes issuance through the
// shared protocolIssuer, which signs via the signer (AN-3/AN-4), records the cert as
// an event (AN-2), is tenant-scoped (AN-1), idempotent (AN-5), and profile-gated. The
// SPIFFE Workload API is a gRPC service on a UDS, so it is run by RunSPIFFE rather
// than mounted on the HTTP mux.
type servedProtocols struct {
	tenantServiceCheck tenancy.ServiceCheck
	tenantServiceWork  tenancy.ServiceWork
	scepRateStore      *store.Store
	acme               *acme.Server
	est                http.Handler
	estServer          *est.Server
	scep               http.Handler
	scepChallenge      http.Handler // A154: hmac-dynamic per-device challenge page
	cmp                *cmp.Server
	tsa                *tsa.Authority
	tsaState           *tsaCertificateState
	ssh                *sshProtocol
	spiffe             *spiffeProtocol

	estTenant                 string
	acmeTenant                string
	acmePrivateValidation     bool
	scepPlainHTTP             bool
	scepTenant                string
	cmpTenant                 string
	tsaTenant                 string
	cmpClientTrustAnchorCount int
	cmpBulkheadReady          bool

	names []string // protocols actually served (logging / assertions)

	// activation is set only for the explicit eval profile. Its first-run action
	// opens every HTTP route and the SPIFFE worker together; normal production
	// protocol toggles leave it nil and retain their existing startup behavior.
	activation *protocolActivationGate
}

func (sp *servedProtocols) Close() {
	if sp == nil {
		return
	}
	if sp.acme != nil {
		sp.acme.Destroy()
	}
}

// buildServedProtocols constructs the enabled protocol servers over the served
// issuance seam. It returns nil (no error) when no issuing CA is provisioned — like
// revocation, protocol serving is then unavailable rather than backed by an
// in-process key. tenantFallback is the platform default tenant a protocol binds when
// its own TenantID is unset.
func (s *Server) buildServedProtocols(ctx context.Context, cfg config.Protocols, tenantFallback string, keyWrapper sealKeyWrapper, acmeValidators *acme.Validators) (*servedProtocols, error) {
	if s.caSigner == nil || len(s.caCertDER) == 0 {
		return nil, nil // no issuing CA → protocols not served (fail closed)
	}
	issuer := s.newProtocolIssuer()
	sp := &servedProtocols{tenantServiceCheck: s.tenantServiceCheck, tenantServiceWork: s.store.BeginTenantService, scepRateStore: s.store}

	// Protocols run on their own bounded pool (AN-7) so an enrollment burst sheds
	// rather than starving the API/liveness pools; fall back to the API pool when a
	// custom bulkhead set omits a protocols pool.
	pool := s.bulk.Pool(bulkhead.SubsystemProtocols)
	if pool == nil {
		pool = s.bulk.Pool(bulkhead.SubsystemAPI)
	}

	if cfg.ACME.Enabled {
		acmeSrv, err := s.buildServedACME(ctx, cfg, tenantFallback, issuer, acmeValidators)
		if err != nil {
			return nil, err
		}
		sp.acme = acmeSrv
		sp.acmeTenant = firstNonEmpty(cfg.ACME.TenantID, tenantFallback)
		sp.acmePrivateValidation = len(cfg.ACMEValidation.PrivateCIDRs) > 0
		sp.names = append(sp.names, "acme")
	}

	if cfg.EST.Enabled {
		sp.estTenant = firstNonEmpty(cfg.EST.TenantID, tenantFallback)
		estAuth := servedEnrollAuth{store: s.store, tenantID: sp.estTenant, tenantServiceCheck: s.tenantServiceCheck, perm: authz.CertsIssue,
			authority: func(ctx context.Context, rec store.APITokenRecord) (authz.Principal, error) {
				return s.api.TokenAuthority(ctx, rec)
			}}
		estSrv := est.New(est.Config{
			Enroller:            enrollerAdapter{tenantID: sp.estTenant, issuer: issuer},
			Auth:                estAuth,
			AuthorizeEnrollment: s.estEnrollmentAdmission(sp.estTenant, issuer, estAuth),
			RefusalCause:        protocolRefusalCause,
			// CR-059, CR-058: the mutual-TLS listener renews only active EST
			// leaves the platform CA issued into this mount's tenant.
			MTLSClientCertificate: s.estMTLSClientCertificate(sp.estTenant),
			ResolveCAChain: func(ctx context.Context) ([][]byte, error) {
				return issuer.estCAChain(ctx, sp.estTenant, s.caCertDER)
			},
			Pool:         pool,
			Log:          s.log,
			CSRVerifier:  issuer.verifyCSR,
			CSRInspector: issuer.inspectCSRInfo,
			FailureDiagnosis: func(requestCtx context.Context, diagnosis enrollmentdiag.Diagnosis) {
				if s.api == nil {
					return
				}
				if err := s.api.RecordEnrollmentDiagnosis(requestCtx, sp.estTenant, diagnosis); err != nil && s.logger != nil {
					s.logger.Warn("enrollment diagnosis persistence failed", slog.String("protocol", string(diagnosis.Protocol)), slog.String("error", err.Error()))
				}
			},
		})
		// P12: factory-provisioned devices enroll on first boot and renew at
		// /.well-known/est/factory with a proof the gate verifies.
		dispatcher, err := est.NewDispatcher([]est.ProfileRoute{{Server: estSrv},
			{PathID: "factory", Server: s.buildFactoryEST(sp.estTenant, issuer, pool)}})
		if err != nil {
			return nil, fmt.Errorf("server: build served EST dispatcher: %w", err)
		}
		sp.est = s.factoryESTGate(sp.estTenant, dispatcher)
		sp.estServer = estSrv
		sp.names = append(sp.names, "est")
	}

	// SCEP / CMP need keys of their own, DELIBERATELY NOT the CA key (AN-4):
	// the CA key stays in the signer and only issues. The RA identity is three
	// CA-issued certificates, one job each (C0153, C0156); see protocol_ra.go.
	if cfg.SCEP.Enabled || cfg.CMP.Enabled {
		var scepTenant, cmpTenant string
		if cfg.SCEP.Enabled {
			scepTenant = firstNonEmpty(cfg.SCEP.TenantID, tenantFallback)
		}
		if cfg.CMP.Enabled {
			cmpTenant = firstNonEmpty(cfg.CMP.TenantID, tenantFallback)
		}
		if _, err := s.protocolRA(ctx, cfg.RAKeyFile, keyWrapper, scepTenant, cmpTenant); err != nil {
			return nil, fmt.Errorf("server: provision protocol RA identity: %w", err)
		}
		if cfg.SCEP.Enabled {
			scepHandler, scepTenant, err := s.buildServedSCEP(cfg, tenantFallback, issuer, pool, keyWrapper)
			if err != nil {
				return nil, err
			}
			sp.scepTenant = scepTenant
			sp.scepPlainHTTP = cfg.SCEPPlainHTTP
			sp.scep = scepHandler
			sp.scepChallenge = s.mdmSCEPChallengePage(scepTenant, keyWrapper)
			sp.names = append(sp.names, "scep")
		}
		if cfg.CMP.Enabled {
			if err := s.buildServedCMP(cfg, tenantFallback, issuer, pool, sp); err != nil {
				return nil, err
			}
		}
	}

	if cfg.SSH.Enabled {
		sshTenant := firstNonEmpty(cfg.SSH.TenantID, tenantFallback)
		sshCA, err := s.buildSSHCA(ctx, sshTenant, pool, cfg.SSHUserPrincipals, cfg.SSHHostPrincipals, cfg.SSHAttestedPrincipalClaims)
		if err != nil {
			return nil, fmt.Errorf("server: build SSH CA: %w", err)
		}
		sshCA.userRules = slices.Clone(cfg.SSHUserCertificateRules)
		sshCA.resetKeysFile = strings.TrimSpace(cfg.SSHKRLResetKeysFile)
		sp.ssh = sshCA
		sp.names = append(sp.names, "ssh")
	}

	if cfg.TSA.Enabled {
		sp.tsaTenant = firstNonEmpty(cfg.TSA.TenantID, tenantFallback)
		authority, err := s.buildTSA(ctx, sp.tsaTenant, cfg.TSACertFile)
		if err != nil {
			return nil, fmt.Errorf("server: build TSA: %w", err)
		}
		sp.tsa = authority
		sp.tsaState = &tsaCertificateState{certFile: cfg.TSACertFile}
		sp.names = append(sp.names, "tsa")
	}

	if cfg.SPIFFE.Enabled && cfg.SPIFFE.TrustDomain != "" {
		spf, err := s.buildSPIFFE(ctx, cfg.SPIFFE, tenantFallback, pool)
		if err != nil {
			return nil, fmt.Errorf("server: build SPIFFE Workload API: %w", err)
		}
		sp.spiffe = spf
		sp.names = append(sp.names, "spiffe")
	}

	return sp, nil
}

// protocolUpstream is the external CA registry profiles route protocol issuance
// to (A159), read at issuance time; a nil registry routes nothing.
func (s *Server) protocolUpstream() externalCAIssuer {
	if s.externalCAs == nil {
		return nil
	}
	return s.externalCAs
}

func (s *Server) newProtocolIssuer() *protocolIssuer {
	return &protocolIssuer{
		revocationIssuer:   s.protocolRevocationIssuer,
		tenantServiceCheck: s.tenantServiceCheck,
		issue:              s.IssueLeafWithProfile,
		hierarchy:          s.caHierarchy,
		managedStatus:      s.managedCARevocationService,
		issueLicensed:      s.IssueLicensedLeafWithProfile,
		inspectLicensedCSR: s.licensedCSRInspector,
		parseLicensedCSR:   s.licensedCSRParser,
		orch:               s.orch,
		idem:               s.idem,
		store:              s.store,
		log:                s.log,
		caID:               IssuingCAID(),
		defaultProfile:     s.defaultProfile,
		leafProfile:        s.leafProfile,
		upstream:           s.protocolUpstream,
		revokeUpstream:     s.revokeProtocolLeafAtUpstream,
		ensureCRL: func(ctx context.Context, tenantID string) error {
			if s.revoc == nil {
				return nil
			}
			return s.revoc.ensureCRL(ctx, tenantID)
		},
		publishCRL: func(ctx context.Context, tenantID string) error {
			if s.revoc == nil {
				return nil
			}
			// RevokeProtocolLeaf has already committed the exact revocation and
			// CA ledger. Publishing must not wait for a global read-model rebuild.
			_, err := s.revoc.generateCRLFromCurrentProjection(ctx, tenantID)
			return err
		},
		tenantCrypto: s.tenantCrypto,
	}
}

func (s *Server) buildServedACME(ctx context.Context, cfg config.Protocols, tenantFallback string, issuer *protocolIssuer, acmeValidators *acme.Validators) (*acme.Server, error) {
	// ACME (RFC 8555) brokers issuance to a ca.CA; we hand it an adapter minting
	// through the served signer path. Validation uses the production validators
	// (real HTTP-01/DNS-01/TLS-ALPN-01, fail closed) unless an override is injected
	// (the acceptance test points a loopback-capable validator at a test challenge
	// server; production never sets the override).
	acmeTenant := firstNonEmpty(cfg.ACME.TenantID, tenantFallback)
	network, err := acmeValidationNetwork(cfg.ACMEValidation)
	if err != nil {
		return nil, err
	}
	validators := acme.ValidatorsFor(network)
	if acmeValidators != nil {
		validators = *acmeValidators
	}
	acmeSrv := acme.New(protocolCAAdapter{
		tenantID:  acmeTenant,
		issuer:    issuer,
		caCertDER: append([]byte(nil), s.caCertDER...),
	}, validators).
		WithQuota(acmeQuotaConfig(cfg.ACMEQuota)).
		WithDeviceAttestationPolicy(acmeDeviceAttestationProfiles{
			store:       s.store,
			profileName: s.defaultProfile,
		}).
		WithFactoryBirthAuthority(factoryACMEAuthority{server: s})
	if s.defaultProfile != "" {
		acmeSrv = acmeSrv.WithCertificateProfileResolver(acmeActiveCertificateProfile{
			store: s.store, tenantID: acmeTenant, profileName: s.defaultProfile,
		}.Resolve).WithDefaultProfileName(s.defaultProfile)
	} else {
		acmeSrv = acmeSrv.WithUnboundWildcardPolicy(func(ctx context.Context, domain string) (bool, error) {
			return s.unboundACMEWildcardAllowed(ctx, acmeTenant, domain)
		})
	}
	if s.store != nil {
		// A55/A56: a credential-pinned or client-requested profile is read by
		// name from the tenant's active profile versions.
		acmeSrv = acmeSrv.WithNamedCertificateProfileResolver(acmeNamedCertificateProfile{store: s.store, tenantID: acmeTenant}.Resolve)
	}
	if s.acmeDNS01 != nil {
		var txtResolver acme.Resolver
		switch validator := validators.DNS01.(type) {
		case acme.DNS01Validator:
			txtResolver = validator.Resolver
		case *acme.DNS01Validator:
			if validator != nil {
				txtResolver = validator.Resolver
			}
		}
		if txtResolver == nil {
			txtResolver = netsec.ExactResolver{}
		}
		s.acmeDNS01.txtResolvers = []acme.Resolver{txtResolver}
		if acmeValidators != nil {
			// An injected network replaces the DNS that is asked, the zone's
			// name servers included.
			s.acmeDNS01.zones = nil
		}
		acmeSrv = acmeSrv.WithDNS01Automation(s.acmeDNS01).WithDomainValidationPolicy(s.acmeDNS01)
	}
	// P1: persistent DNS validation for standing records that name this CA.
	acmeSrv = acmeSrv.WithDNSPersist(cfg.ACMEDNSPersist.IssuerDomainNames, validators.DNSPersist01).
		WithDNSPersistHashedAccountURI(cfg.ACMEDNSPersist.Hashed())
	// P15: S/MIME certificates for mailboxes proved by email-reply-00.
	if s.acmeEmail != nil {
		acmeSrv = acmeSrv.WithEmailChallenges(cfg.ACMEEmail.From, cfg.ACMEEmail.Domains, cfg.ACMEEmail.Profile, s.acmeEmail)
	}
	// I4: every refusal this server issues becomes a classified diagnosis an
	// operator can read. Wired here rather than left as a library the served
	// binary never calls — which is what it was.
	if s.api != nil {
		acmeSrv.SetFailureDiagnosis(func(requestCtx context.Context, diagnosis enrollmentdiag.Diagnosis) {
			if err := s.api.RecordEnrollmentDiagnosis(requestCtx, acmeTenant, diagnosis); err != nil && s.logger != nil {
				s.logger.Warn("enrollment diagnosis persistence failed", slog.String("protocol", string(diagnosis.Protocol)), slog.String("error", err.Error()))
			}
		})
	}
	eabKeys, err := acmeExternalAccountBindingKeys(cfg.ACMEEAB)
	if err != nil {
		return nil, err
	}
	if cfg.ACMEEAB.Required || len(eabKeys) > 0 {
		// A54: a rotated credential's MAC key is read from the tenant secret
		// store by reference, both on the rotate verb and on replay; the
		// resolver is wired before the state log so replay can resolve.
		acmeSrv = acmeSrv.WithEABSecretResolver(s.acmeEABSecretResolver(acmeTenant))
		acmeSrv, err = acmeSrv.WithExternalAccountBindings(cfg.ACMEEAB.Required, eabKeys)
		destroyACMEEABKeyCopies(eabKeys)
		if err != nil {
			return nil, fmt.Errorf("build served ACME EAB: %w", err)
		}
	}
	acmeSrv = acmeSrv.WithAccountOrderLimiter(ratelimit.NewACMEAccountOrders(s.store))
	state := acmeRegistrationLog{log: s.log, store: s.store, tenantID: acmeTenant}
	acmeSrv, err = acmeSrv.WithStateScope(state.scope).WithStateLog(ctx, acmeTenant, state)
	if err != nil {
		return nil, fmt.Errorf("build served ACME state: %w", err)
	}
	// P15-L7: nonces and finalize claims every replica shares, so ACME needs
	// no affinity to one replica.
	acmeSrv = acmeSrv.WithSharedState(newACMESharedState(s.store, acmeTenant, acmeSrv.NonceLimit()))
	return acmeSrv.WithRevocationHook(func(ctx context.Context, req acme.RevocationRequest) error {
		err := issuer.RevokeProtocolLeaf(ctx, acmeTenant, "acme", req.Fingerprint, req.Serial, req.Reason, req.CertDER)
		if errors.Is(err, orchestrator.ErrCertificateRevocationUnsupported) {
			// The issuer cannot carry this revocation out; the client is told
			// so, as unauthorized, not as a server failure.
			return fmt.Errorf("%w: %v", acme.ErrRevocationRefused, err)
		}
		return err
	}), nil
}

func acmeExternalAccountBindingKeys(cfg config.ACMEExternalAccountBinding) ([]acme.ExternalAccountBindingKey, error) {
	if len(cfg.Keys) == 0 {
		return nil, nil
	}
	keys := make([]acme.ExternalAccountBindingKey, 0, len(cfg.Keys))
	for _, in := range cfg.Keys {
		raw := append([]byte(nil), in.HMACKey...)
		if in.HMACKeyFile != "" {
			data, err := os.ReadFile(in.HMACKeyFile)
			if err != nil {
				destroyACMEEABKeyCopies(keys)
				return nil, fmt.Errorf("read protocols.acme_eab key file %q: %w", in.HMACKeyFile, err)
			}
			raw = append(raw[:0], bytes.TrimSpace(data)...)
			secret.Wipe(data)
		}
		notAfter, err := in.NotAfterTime()
		if err != nil {
			destroyACMEEABKeyCopies(keys)
			secret.Wipe(raw)
			return nil, fmt.Errorf("protocols.acme_eab key %q not_after: %w", in.KeyID, err)
		}
		keys = append(keys, acme.ExternalAccountBindingKey{
			KeyID: in.KeyID, HMACKey: raw,
			// The scope travels with the key so a credential is an authorization
			// rather than a doorbell (B4).
			Policy: acme.EABPolicy{
				AllowedIdentifiers: append([]string(nil), in.AllowedIdentifiers...),
				MaxOrders:          in.MaxOrders,
				NotAfter:           notAfter,
				Disabled:           in.Disabled,
				Profile:            strings.TrimSpace(in.Profile),
			},
		})
	}
	return keys, nil
}

func destroyACMEEABKeyCopies(keys []acme.ExternalAccountBindingKey) {
	for _, key := range keys {
		secret.Wipe(key.HMACKey)
	}
}

func (s *Server) buildServedSCEP(cfg config.Protocols, tenantFallback string, issuer *protocolIssuer, pool *bulkhead.Pool, keyWrapper sealKeyWrapper) (http.Handler, string, error) {
	tenantID := firstNonEmpty(cfg.SCEP.TenantID, tenantFallback)
	challengeValidator, err := s.buildSCEPChallengeProfileValidator(cfg.SCEPIntuneChallenge, tenantID, keyWrapper)
	if err != nil {
		return nil, "", err
	}
	var countRefusal func(string)
	if s.registry != nil {
		counter := s.registry.CounterVec("trstctl_scep_unverified_requests_total",
			"SCEP requests refused before enrollment authorization by fixed validation stage.", []string{"stage"})
		for _, stage := range []string{"body", "message", "message_rate", "csr", "challenge"} {
			counter.WithLabelValues(stage)
		}
		countRefusal = func(stage string) { counter.WithLabelValues(stage).Inc() }
	}
	// GetCACert returns the RSA encryption certificate FIRST (the CMS recipient
	// a SCEP client envelops its request to; the issuing CA key is in the
	// signer and cannot be one, AN-4), then the reply-signing certificate, then
	// the platform CA that signed both. The device leaf can have its own
	// issuing chain, resolved from the active profile for this tenant.
	ra := s.protoRA
	scepSrv := scep.New(scep.Config{
		AdmitRenewal: s.scepRenewalAdmission(tenantID, issuer),
		Enroller:     enrollerAdapter{tenantID: tenantID, issuer: issuer},
		CSRVerifier:  issuer.verifyCSR,
		CSRInspector: issuer.inspectCSRInfo,
		ProfileName:  s.defaultProfile,
		EnrollmentChain: func(ctx context.Context) ([][]byte, error) {
			return issuer.managedEnrollmentChain(ctx, tenantID)
		},
		Identity: func() *scep.Identity {
			id := ra.Identity()
			if id == nil {
				return nil
			}
			return &scep.Identity{
				ChainDER:         append([][]byte{id.EncCertDER, id.SCEPSignCertDER}, id.scepIssuer.ChainDER...),
				RecipientCertDER: id.EncCertDER, RecipientKeyPKCS8: id.EncKeyPKCS8,
				SignerCertDER: id.SCEPSignCertDER, Signer: id.scepSigner,
			}
		},
		Pool:                      pool,
		Log:                       s.log,
		ChallengeProfileValidator: challengeValidator,
		RefusalCount:              countRefusal,
		RefusalCause:              protocolRefusalCause,
		FailureDiagnosis: func(requestCtx context.Context, diagnosis enrollmentdiag.Diagnosis) {
			if s.api == nil {
				return
			}
			if err := s.api.RecordEnrollmentDiagnosis(requestCtx, tenantID, diagnosis); err != nil && s.logger != nil {
				s.logger.Warn("enrollment diagnosis persistence failed", slog.String("protocol", string(diagnosis.Protocol)), slog.String("error", err.Error()))
			}
		},
	})
	dispatcher, err := scep.NewDispatcher([]scep.ProfileRoute{{Server: scepSrv}})
	if err != nil {
		return nil, "", fmt.Errorf("server: build served SCEP dispatcher: %w", err)
	}
	return dispatcher, tenantID, nil
}

// routes mounts the HTTP-served protocols (ACME/EST/SCEP/CMP/SSH) on mux, each on the
// protocol HTTP bulkhead pool. The EST/SCEP/CMP handlers carry their bound tenant into the
// serving context so their protocol audit events are tenant-attributed (AN-1/AN-2);
// the actual mint is already tenant-correct via the Enroller. SPIFFE is not mounted
// here (a gRPC UDS service).
func (sp *servedProtocols) routes(mux *http.ServeMux, bulk *bulkhead.Set) {
	wrap := func(h http.Handler) http.Handler {
		return bulkheadHandler(bulk, bulkhead.SubsystemProtocolHTTP, protocolActivationHandler(sp.activation, h))
	}
	if sp.acme != nil {
		for _, pattern := range protocolHTTPMountPatterns("acme") {
			mux.Handle(pattern, wrap(tenantProtocolAdmission(sp.tenantServiceWork, sp.tenantServiceCheck, sp.acmeTenant, sp.acme)))
		}
	}
	if sp.est != nil {
		h := tenantCtxHandler(sp.est, func(ctx context.Context) context.Context { return est.WithTenant(ctx, sp.estTenant) })
		for _, pattern := range protocolHTTPMountPatterns("est") {
			mux.Handle(pattern, wrap(h))
		}
	}
	if sp.scep != nil {
		for _, pattern := range protocolHTTPMountPatterns("scep") {
			mux.Handle(pattern, wrap(sp.scepMount()))
		}
		if sp.scepChallenge != nil {
			// A154: the per-device challenge page an MDM fetches with an
			// hmac-dynamic policy's credential.
			mux.Handle("GET /scep/mscep_admin/{policy}", wrap(sp.scepChallenge))
		}
	}
	if sp.cmp != nil {
		h := tenantCtxHandler(sp.cmp, func(ctx context.Context) context.Context { return cmp.WithTenant(ctx, sp.cmpTenant) })
		for _, pattern := range protocolHTTPMountPatterns("cmp") {
			mux.Handle(pattern, wrap(h))
		}
	}
	if sp.tsa != nil {
		admission := newTimestampAdmission(timestampRequestsPerClientMinute, timestampRequestsGlobalMinute, timestampTrackedClients)
		clientLimit := clientLimitForPool(bulk, bulkhead.SubsystemProtocolHTTP)
		for _, pattern := range protocolHTTPMountPatterns("tsa") {
			mux.Handle(pattern, admission.wrap(clientLimit.wrap(wrap(tenantProtocolAdmission(sp.tenantServiceWork, sp.tenantServiceCheck, sp.tsaTenant, sp.tsa.Handler())))))
		}
	}
	if sp.ssh != nil {
		for _, pattern := range protocolHTTPMountPatterns("ssh") {
			mux.Handle(pattern, wrap(sp.ssh))
		}
	}
}

// scepMount is the SCEP handler with its tenant binding and source admission.
// The TLS mount and the plain-HTTP publication mount share it, so both carry
// the same limits, tenant and diagnostics.
func (sp *servedProtocols) scepMount() http.Handler {
	return tenantCtxHandler(sp.scepSourceAdmission(sp.scep), func(ctx context.Context) context.Context { return scep.WithTenant(ctx, sp.scepTenant) })
}

// routesSCEPPlainHTTP mounts SCEP on the plain-HTTP publication mux. A SCEP
// message is signed and encrypted (RFC 8894), so the transport adds nothing the
// protocol lacks. The per-device challenge page is not mounted: it takes the
// policy's password, which must not cross a plain connection.
func (sp *servedProtocols) routesSCEPPlainHTTP(mux *http.ServeMux, bulk *bulkhead.Set) {
	if sp == nil || sp.scep == nil || !sp.scepPlainHTTP {
		return
	}
	handler := bulkheadHandler(bulk, bulkhead.SubsystemProtocolHTTP, protocolActivationHandler(sp.activation, sp.scepMount()))
	for _, pattern := range protocolHTTPMountPatterns("scep") {
		mux.Handle(pattern, handler)
	}
}

var httpProtocolNames = []string{"acme", "est", "scep", "cmp", "ssh", "tsa"}

// registerProtocolNamespaceFallbacks owns every HTTP protocol-shaped path that no
// enabled protocol handler owns. Without this layer, the final React handler treats
// a machine URL as a client-side browser route and returns index.html with HTTP 200.
func registerProtocolNamespaceFallbacks(mux *http.ServeMux, sp *servedProtocols) {
	for _, protocol := range httpProtocolNames {
		patterns := protocolHTTPNamespacePatterns(protocol)
		handler := protocolNotServedHandler(protocol)
		if sp.hasHTTPProtocol(protocol) {
			patterns = unmatchedProtocolNamespacePatterns(protocol)
			handler = protocolRouteNotFoundHandler(protocol)
		}
		for _, pattern := range patterns {
			mux.Handle(pattern, handler)
		}
	}
}

func (sp *servedProtocols) hasHTTPProtocol(protocol string) bool {
	if sp == nil {
		return false
	}
	switch protocol {
	case "acme":
		return sp.acme != nil
	case "est":
		return sp.est != nil
	case "scep":
		return sp.scep != nil
	case "cmp":
		return sp.cmp != nil
	case "ssh":
		return sp.ssh != nil
	case "tsa":
		return sp.tsa != nil
	default:
		return false
	}
}

// unmatchedProtocolNamespacePatterns are reservation-only child paths not already
// covered by the enabled protocol's mount. Prefix mounts such as /acme/ delegate
// their own unknown children to a protocol mux, which already returns non-HTML 404.
func unmatchedProtocolNamespacePatterns(protocol string) []string {
	mounted := make(map[string]struct{}, len(protocolHTTPMountPatterns(protocol)))
	for _, pattern := range protocolHTTPMountPatterns(protocol) {
		mounted[pattern] = struct{}{}
	}
	var unmatched []string
	for _, pattern := range protocolHTTPNamespacePatterns(protocol) {
		if _, ok := mounted[pattern]; !ok {
			unmatched = append(unmatched, pattern)
		}
	}
	return unmatched
}

func protocolNotServedHandler(protocol string) http.Handler {
	return protocolNamespaceProblemHandler(protocol, "urn:trstctl:problem:protocol-not-served", "Protocol is not served")
}

func protocolRouteNotFoundHandler(protocol string) http.Handler {
	return protocolNamespaceProblemHandler(protocol, "urn:trstctl:problem:protocol-route-not-found", "Protocol route not found")
}

func protocolNamespaceProblemHandler(protocol, problemType, title string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(struct {
			Type     string `json:"type"`
			Title    string `json:"title"`
			Status   int    `json:"status"`
			Protocol string `json:"protocol"`
		}{Type: problemType, Title: title, Status: http.StatusNotFound, Protocol: protocol})
	})
}

// tenantCtxHandler returns an http.Handler that injects a per-protocol tenant into
// the request context (via the protocol's WithTenant) before delegating, so the
// protocol's audit events are tenant-attributed.
func tenantCtxHandler(next http.Handler, with func(context.Context) context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(with(r.Context())))
	})
}

// firstNonEmpty returns the first non-empty string.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) buildSCEPChallengeProfileValidator(cfg config.SCEPIntuneChallenge, tenantID string, keyWrapper sealKeyWrapper) (scep.ChallengeProfileValidator, error) {
	trust := make([][]byte, 0, max(len(cfg.TrustAnchorsDER), len(cfg.TrustAnchorFiles)))
	for _, der := range cfg.TrustAnchorsDER {
		trust = append(trust, append([]byte(nil), der...))
	}
	for _, path := range cfg.TrustAnchorFiles {
		der, err := loadSCEPIntuneTrustAnchor(path)
		if err != nil {
			return nil, err
		}
		trust = append(trust, der)
	}
	validator := mdmchallenge.NewIntuneChallengeValidator(tenantID, trust,
		mdmchallenge.WithIntuneAudience(cfg.ExpectedAudience),
		mdmchallenge.WithIntuneClockSkewTolerance(time.Duration(cfg.ClockSkewSeconds)*time.Second),
		mdmchallenge.WithIntuneEventLog(s.log),
		mdmchallenge.WithIntuneNonceConsumer(s.store.ConsumeMDMSCEPNonce),
		mdmchallenge.WithIntuneTrustConfigResolver(s.mdmSCEPIntuneTrustConfigResolver(keyWrapper)),
	)
	// A154: a dynamic challenge names its hmac-dynamic policy; every other
	// challenge goes to the Intune validator exactly as before.
	dynamic := mdmchallenge.NewDynamicChallengeValidator(tenantID, func(ctx context.Context, tenant, policyID string) (mdmchallenge.DynamicPolicy, error) {
		return s.mdmSCEPDynamicPolicy(ctx, tenant, policyID, keyWrapper)
	}, s.store.ConsumeMDMSCEPNonce, s.log, nil)
	return func(ctx context.Context, req scep.ChallengeRequest) (string, error) {
		decision := mdmchallenge.IntuneChallengeRequest{
			TenantID:      req.TenantID,
			Challenge:     req.Challenge,
			CSRDER:        req.CSRDER,
			TransactionID: req.TransactionID,
		}
		var profile string
		var err error
		if mdmchallenge.IsDynamic(req.Challenge) {
			profile, err = dynamic.ValidateProfile(ctx, decision)
		} else {
			profile, err = validator.ValidateProfile(ctx, decision)
		}
		if err != nil {
			refused := err
			err = &scep.ChallengeError{
				Kind: scep.ChallengeRefusal(mdmchallenge.RefusalKind(refused)), Err: refused,
				Record: func(ctx context.Context) { mdmchallenge.RecordRefusal(ctx, s.log, req.TenantID, decision, refused) },
			}
		}
		return profile, err
	}, nil
}

func (s *Server) mdmSCEPIntuneTrustConfigResolver(keyWrapper sealKeyWrapper) mdmchallenge.IntuneTrustConfigResolver {
	if s.store == nil || keyWrapper == nil {
		return nil
	}
	return func(ctx context.Context, req mdmchallenge.IntuneChallengeRequest) ([]mdmchallenge.IntuneTrustConfig, error) {
		tenantID := strings.TrimSpace(req.TenantID)
		if tenantID == "" {
			return nil, nil
		}
		policies, err := s.store.ListMDMSCEPPolicies(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		configs := make([]mdmchallenge.IntuneTrustConfig, 0, len(policies))
		for _, policy := range policies {
			if !policy.Enabled || policy.Provider != "intune" || policy.ChallengeMode != "intune-jws" {
				continue
			}
			anchors, err := s.mdmSCEPPolicyTrustAnchors(ctx, tenantID, policy.TrustAnchorRefs, keyWrapper)
			if err != nil {
				return nil, err
			}
			if len(anchors) == 0 {
				continue
			}
			configs = append(configs, mdmchallenge.IntuneTrustConfig{
				TrustAnchorsDER:  anchors,
				ExpectedAudience: policy.ExpectedAudience,
				ProfileName:      policy.SCEPProfile,
			})
		}
		return configs, nil
	}
}

func (s *Server) mdmSCEPPolicyTrustAnchors(ctx context.Context, tenantID string, raw json.RawMessage, keyWrapper sealKeyWrapper) ([][]byte, error) {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "{}" {
		return nil, nil
	}
	var refs map[string]string
	if err := json.Unmarshal(raw, &refs); err != nil {
		return nil, fmt.Errorf("server: MDM SCEP trust_anchor_refs are invalid")
	}
	anchors := make([][]byte, 0, len(refs))
	for key, ref := range refs {
		loaded, err := s.loadMDMSCEPTrustAnchorRef(ctx, tenantID, key, ref, keyWrapper)
		if err != nil {
			return nil, err
		}
		anchors = append(anchors, loaded...)
	}
	return anchors, nil
}

func (s *Server) loadMDMSCEPTrustAnchorRef(ctx context.Context, tenantID, key, ref string, keyWrapper sealKeyWrapper) ([][]byte, error) {
	reference, err := credref.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("server: MDM SCEP trust anchor %s: %w", key, err)
	}
	if keyWrapper == nil {
		return nil, fmt.Errorf("server: MDM SCEP trust-anchor references require a credential KEK")
	}
	sealed, err := readFormerlyLiteralSecretReference(ctx, s.store, tenantID, reference)
	if errors.Is(err, store.ErrSecretReferenceLiteralConflict) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("server: MDM SCEP trust anchor %s is not readable", key)
	}
	plain, err := openTenantValue(ctx, s.tenantCrypto, keyWrapper, tenantID, sealed, secretStoreAADForMDMSCEP(tenantID, reference.Name))
	if err != nil {
		return nil, fmt.Errorf("server: MDM SCEP trust anchor %s is not openable", key)
	}
	defer secret.Wipe(plain)
	anchors, err := decodeMDMSCEPTrustAnchorSecret(plain)
	if err != nil {
		return nil, fmt.Errorf("server: MDM SCEP trust anchor %s is invalid: %w", key, err)
	}
	return anchors, nil
}

func secretStoreAADForMDMSCEP(tenantID, name string) []byte {
	return []byte(tenantID + "/secret-store/" + name)
}

func decodeMDMSCEPTrustAnchorSecret(raw []byte) ([][]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty certificate")
	}
	var anchors [][]byte
	rest := trimmed
	for len(rest) > 0 {
		blk, after := pem.Decode(rest)
		if blk == nil {
			if len(anchors) > 0 {
				return nil, errors.New("trailing non-PEM data")
			}
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Bytes) == 0 {
			return nil, errors.New("PEM block is not a certificate")
		}
		anchors = append(anchors, append([]byte(nil), blk.Bytes...))
		rest = bytes.TrimSpace(after)
	}
	if len(anchors) > 0 {
		return anchors, nil
	}
	return [][]byte{append([]byte(nil), trimmed...)}, nil
}

func loadSCEPIntuneTrustAnchor(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304,G703 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("server: read SCEP Intune trust anchor %q: %w", path, err)
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		if blk.Type != "CERTIFICATE" || len(blk.Bytes) == 0 {
			return nil, fmt.Errorf("server: SCEP Intune trust anchor %q is not a PEM certificate", path)
		}
		return append([]byte(nil), blk.Bytes...), nil
	}
	return append([]byte(nil), raw...), nil
}

func acmeQuotaConfig(q config.ACMEQuota) acme.QuotaConfig {
	return acme.QuotaConfig{
		MaxNonces:                          q.MaxNonces,
		MaxAccounts:                        q.MaxAccounts,
		MaxPendingOrders:                   q.MaxPendingOrders,
		MaxPendingAuthorizations:           q.MaxPendingAuthorizations,
		MaxPendingChallenges:               q.MaxPendingChallenges,
		MaxPendingOrdersPerAccount:         q.MaxPendingOrdersPerAccount,
		MaxPendingAuthorizationsPerAccount: q.MaxPendingAuthorizationsPerAccount,
		MaxPendingChallengesPerAccount:     q.MaxPendingChallengesPerAccount,
		MaxPendingAuthorizationsPerEAB:     q.MaxPendingAuthorizationsPerEAB,
		MaxPendingChallengesPerEAB:         q.MaxPendingChallengesPerEAB,
		MaxNewOrdersPerAccount:             q.MaxNewOrdersPerAccount,
		MaxAccountMutationsPerAccount:      q.MaxAccountMutationsPerAccount,
		MaxAccountMutationsPerTenant:       q.MaxAccountMutationsPerTenant,
		MaxNewNoncesPerSource:              q.MaxNewNoncesPerSource,
		MaxNewAccountsPerSource:            q.MaxNewAccountsPerSource,
		MaxNewOrdersPerSource:              q.MaxNewOrdersPerSource,
		MaxAccountMutationsPerSource:       q.MaxAccountMutationsPerSource,
		SourceWindow:                       time.Duration(q.SourceWindowSeconds) * time.Second,
		NonceTTL:                           time.Duration(q.NonceTTLSeconds) * time.Second,
		StateTTL:                           time.Duration(q.StateTTLSeconds) * time.Second,
	}
}

func (s *Server) buildTSA(ctx context.Context, tenantID, certFile string) (*tsa.Authority, error) {
	if tenantID == "" {
		return nil, errors.New("tenant id required")
	}
	if s.signer == nil || s.signer.Client() == nil {
		return nil, errors.New("signer is required")
	}
	c := s.signer.Client()
	// A145: a rotated TSA signs under the handle its certificate was
	// registered with.
	handle := s.activeTSAHandle(ctx, tenantID, certFile)
	tsaSigner, err := c.SignerForHandleWithPurpose(ctx, handle, signing.PurposeGeneric)
	replacedKey := false
	if err != nil {
		generated, genErr := c.GenerateConstrainedKeyHandle(ctx, crypto.RSA2048, handle,
			[]signing.KeyPurpose{signing.PurposeGeneric}, signing.PurposeGeneric)
		if genErr != nil {
			if status.Code(genErr) == codes.AlreadyExists {
				generated, genErr = c.SignerForHandleWithPurpose(ctx, handle, signing.PurposeGeneric)
			}
			if genErr != nil {
				return nil, fmt.Errorf("provision timestamping key in signer: %w", genErr)
			}
		} else {
			replacedKey = true
		}
		tsaSigner = generated
	}
	certDER, err := s.tsaCertificate(ctx, tsaSigner, certFile, replacedKey)
	if err != nil {
		return nil, err
	}
	// The CA's CRL and OCSP responder answer for the TSA certificate only
	// once its ledger holds it.
	if err := s.registerTSACertificate(ctx, tenantID, handle, certDER); err != nil {
		return nil, fmt.Errorf("register the TSA certificate in the CA ledger: %w", err)
	}
	return tsa.New(tsa.Config{
		TenantID:   tenantID,
		TSACertDER: certDER,
		TSASigner:  tsaSigner,
		Audit:      audit.NewAuditor(s.log),
	})
}

func (s *Server) tsaCertificate(_ context.Context, tsaSigner crypto.DigestSigner, certFile string, allowReplace bool) ([]byte, error) {
	if certFile != "" {
		certDER, found, err := readCertPEM(certFile)
		if err != nil {
			return nil, fmt.Errorf("load TSA certificate: %w", err)
		}
		if found {
			pub, err := crypto.PublicKeyDERFromCert(certDER)
			if err != nil {
				return nil, fmt.Errorf("parse TSA certificate public key: %w", err)
			}
			if bytes.Equal(pub, tsaSigner.Public().DER) {
				if !s.tsaCertificateNeedsRenewal(certDER) {
					return certDER, nil
				}
			} else if !allowReplace {
				return nil, errors.New("persisted TSA certificate does not match signer-held timestamping key")
			}
		}
	}
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName:    "trstctl TSA",
		RequestedEKUs: []string{"timeStamping"},
	}, tsaSigner)
	if err != nil {
		return nil, fmt.Errorf("create TSA CSR: %w", err)
	}
	certDER, err := crypto.SignTimestampingCertFromCSR(s.caCertDER, s.caSigner, csr, protocolRATTL)
	if err != nil {
		return nil, fmt.Errorf("sign TSA certificate: %w", err)
	}
	if certFile != "" {
		if err := writeCertPEM(certFile, certDER); err != nil {
			return nil, fmt.Errorf("persist TSA certificate: %w", err)
		}
	}
	return certDER, nil
}

// tsaCertificateNeedsRenewal reports whether the certificate nears its end and the
// issuing CA lives long enough for a new one to last longer.
func (s *Server) tsaCertificateNeedsRenewal(certDER []byte) bool {
	_, end, err := crypto.CertValidity(certDER)
	if err != nil || time.Until(end) > transportRenewBefore {
		return false
	}
	_, issuerEnd, err := crypto.CertValidity(s.caCertDER)
	return err == nil && issuerEnd.After(end.Add(24*time.Hour))
}

func readCertPEM(path string) ([]byte, bool, error) {
	pemBytes, err := os.ReadFile(path) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	blk, _ := pem.Decode(pemBytes)
	if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Bytes) == 0 {
		return nil, false, fmt.Errorf("%s is not a PEM certificate", path)
	}
	return append([]byte(nil), blk.Bytes...), true, nil
}

const (
	protocolRAAAD   = "trstctl-protocol-ra-transport-v1"
	protocolRAMagic = "TRRA1"
)

// protocolRARenewBefore is how long before expiry the RA identity is replaced.
const protocolRARenewBefore = 30 * 24 * time.Hour

// newProtocolTransportIdentity mints an RSA-2048 key under a self-signed
// end-entity certificate. The SAML service provider uses it for assertion
// encryption; the SCEP/CMP RA identity is CA-issued (protocol_ra.go).
func newProtocolTransportIdentity(commonName string) (certDER, keyPKCS8 []byte, err error) {
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		return nil, nil, err
	}
	defer signer.Destroy()
	der, err := crypto.SelfSignedTransportCert(signer, commonName, samlEncryptionTTL)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := signer.PKCS8()
	if err != nil {
		return nil, nil, err
	}
	return der, pkcs8, nil
}

// samlSPEncryptionAAD binds a sealed SAML SP encryption identity to its purpose
// (A77), so a protocol RA file cannot be presented as one or vice versa.
const samlSPEncryptionAAD = "trstctl-saml-sp-encryption-v1"

// SAMLEncryptionIdentity loads the sealed RSA identity a SAML service provider
// advertises for assertion encryption (A77), generating and sealing one on
// first use the way the protocol RA identity is: RSA-2048 under a self-signed
// certificate, sealed with the deployment KEK, created atomically so replicas
// that race converge on one file. The caller owns and wipes the returned key.
func SAMLEncryptionIdentity(path string, wrapper sealKeyWrapper) (certDER, keyPKCS8 []byte, err error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errors.New("SAML SP encryption key file is required")
	}
	if wrapper == nil {
		return nil, nil, errors.New("SAML SP encryption key requires a KEK (secrets.kek_file)")
	}
	if certDER, keyPKCS8, err := loadSealedTransportIdentity(path, wrapper, samlSPEncryptionAAD); err == nil {
		return renewSAMLEncryptionCertificate(path, wrapper, certDER, keyPKCS8), keyPKCS8, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	der, pkcs8, err := newProtocolTransportIdentity(samlEncryptionName)
	if err != nil {
		return nil, nil, err
	}
	if err := saveSealedTransportIdentity(path, wrapper, samlSPEncryptionAAD, der, pkcs8, os.Link); err != nil {
		secret.Wipe(pkcs8)
		if errors.Is(err, os.ErrExist) {
			return SAMLEncryptionIdentity(path, wrapper)
		}
		return nil, nil, err
	}
	return der, pkcs8, nil
}

const samlEncryptionName = "trstctl SAML SP encryption"

// renewSAMLEncryptionCertificate returns a certificate for the same key when certDER nears
// its end. An identity provider that still has the previous one encrypts to that key all
// the same. If a renewal cannot be made or kept, the previous certificate stays in use.
func renewSAMLEncryptionCertificate(path string, wrapper sealKeyWrapper, certDER, keyPKCS8 []byte) []byte {
	_, end, err := crypto.CertValidity(certDER)
	if err != nil || time.Until(end) > transportRenewBefore {
		return certDER
	}
	signer, err := crypto.LockedKeyFromPKCS8(keyPKCS8)
	if err != nil {
		return certDER
	}
	defer signer.Destroy()
	renewed, err := crypto.SelfSignedTransportCert(signer, samlEncryptionName, samlEncryptionTTL)
	if err != nil || saveSealedTransportIdentity(path, wrapper, samlSPEncryptionAAD, renewed, keyPKCS8, os.Rename) != nil {
		return certDER
	}
	return renewed
}

func loadSealedTransportIdentity(path string, wrapper sealKeyWrapper, aad string) (certDER, keyPKCS8 []byte, err error) {
	sealed, err := os.ReadFile(path) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := seal.Open(wrapper, sealed, []byte(aad))
	if err != nil {
		return nil, nil, fmt.Errorf("open sealed transport identity: %w", err)
	}
	defer secret.Wipe(plaintext)
	return decodeProtocolTransportKey(plaintext)
}

// saveSealedTransportIdentity publishes the sealed identity under path with os.Link, which
// loses to a file that is there, or os.Rename, which replaces it.
func saveSealedTransportIdentity(path string, wrapper sealKeyWrapper, aad string, certDER, keyPKCS8 []byte, publish func(from, to string) error) error {
	plaintext := encodeProtocolTransportKey(certDER, keyPKCS8)
	defer secret.Wipe(plaintext)
	sealed, err := seal.Seal(wrapper, plaintext, []byte(aad))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".protocol-ra-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return publish(tmpName, path)
}

func encodeProtocolTransportKey(certDER, keyPKCS8 []byte) []byte {
	out := make([]byte, 0, len(protocolRAMagic)+8+len(certDER)+len(keyPKCS8))
	out = append(out, protocolRAMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(certDER))) // #nosec G115 -- DER lengths of certificates/keys are orders of magnitude under the uint32 bound (CWE-190)
	out = append(out, certDER...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(keyPKCS8))) // #nosec G115 -- DER lengths of certificates/keys are orders of magnitude under the uint32 bound (CWE-190)
	out = append(out, keyPKCS8...)
	return out
}

func decodeProtocolTransportKey(b []byte) (certDER, keyPKCS8 []byte, err error) {
	if len(b) < len(protocolRAMagic)+8 || string(b[:len(protocolRAMagic)]) != protocolRAMagic {
		return nil, nil, errors.New("protocol RA identity is malformed")
	}
	off := len(protocolRAMagic)
	certLen := int(binary.BigEndian.Uint32(b[off:]))
	off += 4
	if certLen <= 0 || len(b) < off+certLen+4 {
		return nil, nil, errors.New("protocol RA identity has invalid certificate length")
	}
	certDER = append([]byte(nil), b[off:off+certLen]...)
	off += certLen
	keyLen := int(binary.BigEndian.Uint32(b[off:]))
	off += 4
	if keyLen <= 0 || len(b) != off+keyLen {
		secret.Wipe(certDER)
		return nil, nil, errors.New("protocol RA identity has invalid key length")
	}
	keyPKCS8 = append([]byte(nil), b[off:off+keyLen]...)
	return certDER, keyPKCS8, nil
}

// buildSSHCA provisions the SSH CA key in the signer (its own handle, constrained to
// PurposeSSHCert) and returns the served SSH protocol surface. The operator
// principal lists bound direct user and host issuance to approved identities.
func (s *Server) buildSSHCA(ctx context.Context, tenantID string, pool *bulkhead.Pool, userPrincipals, hostPrincipals, attestedClaims []string) (*sshProtocol, error) {
	c := s.signer.Client()
	if c == nil {
		return nil, fmt.Errorf("server: signer unavailable for SSH CA")
	}
	sshSigner, err := s.sshCASigner(ctx, c)
	if err != nil {
		return nil, err
	}
	ca, err := ssh.New(ssh.Config{TenantID: tenantID, Signer: sshSigner, Pool: pool, Audit: audit.NewAuditor(s.log)})
	if err != nil {
		return nil, err
	}
	// The mutating SSH routes run under the API's own mutation guard: issuance
	// requires certs:issue (an SSH user certificate names its own principals, so
	// minting one is an issuance decision, not a request for someone else to
	// approve) and revocation requires certs:write, as on the product route. The
	// API is resolved per request because it is assembled after the protocols.
	guard := func(perm authz.Permission, fn api.ProtocolMutationFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.api == nil {
				http.Error(w, "ssh: the control-plane API is not ready", http.StatusServiceUnavailable)
				return
			}
			s.api.ProtocolMutation(perm, fn)(w, r)
		}
	}
	protocol, err := newSSHProtocol(ca, tenantID, guard, s)
	if err != nil {
		return nil, err
	}
	protocol.userPrincipals = slices.Clone(userPrincipals)
	protocol.hostPrincipals = slices.Clone(hostPrincipals)
	protocol.attestedPrincipalClaims = slices.Clone(attestedClaims)
	if err := protocol.restoreRevocations(ctx, s.log); err != nil {
		return nil, err
	}
	if err := protocol.enableKRLTimestamps(ctx); err != nil {
		return nil, err
	}
	return protocol, nil
}

// sshCASigner returns a signer-backed DigestSigner for the SSH CA key, generated in
// the signer under a fixed handle constrained to PurposeSSHCert (stable across
// restarts; cannot be coerced into X.509 signing). The CA key never leaves the
// signer (AN-4).
func (s *Server) sshCASigner(ctx context.Context, c *signing.Client) (crypto.DigestSigner, error) {
	if remote, err := s.signerForPrivilegedHandle(ctx, c, sshCAHandle, signing.PurposeSSHCert); err == nil {
		return remote, nil
	}
	return s.generatePrivilegedKeyHandle(ctx, c, crypto.ECDSAP256, sshCAHandle,
		[]signing.KeyPurpose{signing.PurposeSSHCert}, signing.PurposeSSHCert)
}

// buildSPIFFE provisions the SPIFFE Workload API server: the X509-SVID CA is the
// served issuing CA in the signer; the JWT-SVID signing key gets its own signer
// handle. It returns the assembled gRPC server + socket (served by RunSPIFFE).
func (s *Server) buildSPIFFE(ctx context.Context, cfg config.SPIFFEProtocol, tenantFallback string, pool *bulkhead.Pool) (*spiffeProtocol, error) {
	c := s.signer.Client()
	if c == nil {
		return nil, fmt.Errorf("server: signer unavailable for SPIFFE")
	}
	tenant := firstNonEmpty(cfg.TenantID, tenantFallback)
	caSigner, caCertDER, err := s.provisionTenantSPIFFECA(ctx, c, tenant)
	if err != nil {
		return nil, err
	}
	pointers, err := s.buildSPIFFERevocation(ctx, c, tenant, caSigner, caCertDER)
	if err != nil {
		return nil, err
	}
	jwtAlgorithm := spiffeJWTKeyAlgorithm(cfg)
	jwtSigner, err := s.spiffeJWTSigner(ctx, c, jwtAlgorithm)
	if err != nil {
		return nil, err
	}
	td := cfg.TrustDomain
	issuer := &spiffe.CAIssuer{
		CACertDER: caCertDER,
		CASigner:  caSigner, // tenant-specific signer-held root (AN-1/AN-4)
		Status:    pointers,
		JWTSigner: jwtSigner,
		JWTKeyID:  projections.WorkloadJWTKeyID(1),
	}
	// N5-L3: the JWT key rotates; generation 1 is the key above.
	var jwtKeys *workloadJWTKeyRing
	if s.store != nil {
		jwtKeys = newWorkloadJWTKeyRing(s, c, tenant, jwtSigner, jwtAlgorithm)
		issuer.JWTKeys = jwtKeys.keys
	}
	// M4-L5: the exchange's other tenants, each with its own key.
	exchanges, err := s.buildExchangeTenants(ctx, c, cfg, jwtAlgorithm)
	if err != nil {
		return nil, err
	}
	// A default registration entry so the served socket is immediately usable: a
	// local UDS caller (selector "unix") receives an SVID for the trust domain's
	// default workload ID. Production registers per-workload entries.
	x509TTL, err := config.ParseSPIFFEX509TTL(cfg.X509SVIDTTL, config.DefaultSPIFFEX509TTL)
	if err != nil {
		return nil, fmt.Errorf("server: protocols.spiffe.x509_svid_ttl: %w", err)
	}
	entries := []spiffe.RegistrationEntry{{
		SPIFFEID:  "spiffe://" + td + "/workload",
		Selectors: []string{"unix"},
	}}
	// B8-D1: an operator's entry is deliverable only by the host agent it
	// names. Its ParentID is that agent's own certificate identity, the value
	// the agent channel derives from the certificate a caller presents, so no
	// other agent can obtain it and the control plane's own socket never
	// serves it.
	for _, e := range cfg.Entries {
		ttl, err := config.ParseSPIFFEX509TTL(e.X509TTL, x509TTL)
		if err != nil {
			return nil, fmt.Errorf("server: protocols.spiffe.entries: %w", err)
		}
		entries = append(entries, spiffe.RegistrationEntry{
			X509TTL:  ttl,
			SPIFFEID: e.SPIFFEID, Selectors: append([]string(nil), e.Selectors...),
			ParentID: mtls.AgentSPIFFEID(tenant, e.Agent),
		})
	}
	tenantIssuer := tenantSPIFFEIssuer{Issuer: issuer, tenantID: tenant, check: s.tenantServiceCheck, work: s.store.BeginTenantService, store: s.store}
	wl, err := spiffe.New(spiffe.Config{
		Issuer: tenantIssuer, TenantID: tenant, TrustDomain: td, Entries: entries, Pool: pool,
		TenantServiceWork: s.store.BeginTenantService,
		// AN-2: SVID issuance is audited into the event log (the source of truth),
		// the same adapter the rest of the spine uses.
		Audit:          audit.NewAuditor(s.log),
		DefaultX509TTL: x509TTL,
		Admit: func(ctx context.Context, spiffeID, nodeID string) error {
			return s.admitWorkloadIdentity(ctx, tenant, spiffeID, nodeID)
		},
		Record: func(ctx context.Context, entry spiffe.RegistrationEntry, nodeID string, certDER []byte) error {
			return s.recordWorkloadIdentity(ctx, tenant, entry, nodeID, certDER)
		},
	})
	if err != nil {
		return nil, err
	}
	socket := SPIFFESocketPath(cfg)
	var workloadOpts []spiffe.WorkloadAPIOption
	if !cfg.ServeLocalWorkloads {
		// A85: the control plane's own socket no longer issues to local
		// workloads unless the operator says so explicitly.
		workloadOpts = append(workloadOpts, spiffe.WithLocalWorkloadsRefused())
	}
	// This socket generates each X.509-SVID key in the control plane, so the
	// tenant's switch decides before every one (owner decision 2026-10-24).
	keygenStore := s.store
	workloadOpts = append(workloadOpts, spiffe.WithX509KeygenCheck(func(ctx context.Context) error {
		allowed, err := controlPlaneKeygenAllowed(ctx, keygenStore, tenant)
		if err != nil {
			return fmt.Errorf("cannot read whether control-plane key generation is on for this tenant: %w", err)
		}
		if !allowed {
			return orchestrator.ControlPlaneKeygenOff(orchestrator.WorkloadSocketKeygenReplacement)
		}
		return nil
	}))
	if cfg.HybridSVIDs {
		if s.licensedSPIFFESVIDFactory == nil {
			return nil, errors.New("server: hybrid SPIFFE SVIDs requested but the additional issuer is unavailable")
		}
		additional, err := s.licensedSPIFFESVIDFactory(caCertDER, caSigner, pointers)
		if err != nil {
			return nil, fmt.Errorf("server: build licensed SPIFFE X509-SVID issuer: %w", err)
		}
		if additional == nil {
			return nil, errors.New("server: licensed SPIFFE X509-SVID factory returned nil (fail closed)")
		}
		workloadOpts = append(workloadOpts, spiffe.WithAdditionalX509SVIDIssuer(additional))
	}
	return &spiffeProtocol{
		issuer:                 tenantIssuer,
		server:                 spiffe.NewWorkloadAPIServer(wl, []string{"unix"}, workloadOpts...),
		socket:                 socket,
		tenantID:               tenant,
		registrationEntryCount: registrationEntryCount(cfg),
		hostEntries:            slices.Clone(cfg.Entries),
		entries:                entries,
		issued:                 newSPIFFEIssuanceLedger(spiffeEntryIDs(cfg.Entries)),
		bulkheadReady:          pool != nil,
		localWorkloadsServed:   cfg.ServeLocalWorkloads,
		// B3: the agent channel issues through the SAME server, so a workload
		// gets the same identity whichever socket it reached — the control
		// plane's during the deprecation window, or its own host's after.
		wl:             wl,
		trustDomain:    td,
		oidcIssuerBase: cfg.OIDCIssuerURL,
		jwtKeys:        jwtKeys,
		// M4-L3: audiences whose access tokens are opaque.
		opaqueAudiences:  boolMap(cfg.OpaqueTokenAudiences),
		exchanges:        exchanges,
		exchangeLimiter:  newClientRateLimiter(exchangeRequestsPerMinute(cfg), tokenExchangeMaxClients),
		exchangeEndpoint: newClientRateLimiter(exchangeRequestsPerMinute(cfg)*tokenExchangeEndpointFactor, 1),
		// N5-L2: every live tenant, each created on first use.
		allTenants: cfg.ExchangeAllTenants, tenantSuffix: cfg.TenantTrustDomainSuffix,
		jwtClient: c, jwtAlgorithm: jwtAlgorithm, lazy: map[string]*workloadExchange{},
	}, nil
}

// spiffeJWTSigner returns a signer-backed DigestSigner for the SPIFFE JWT-SVID
// signing key (its own handle). The key never leaves the signer (AN-4).
// spiffeJWTSigner is the first JWT signing key: the one in the signer, or one
// of the configured algorithm created there (OD-6).
func (s *Server) spiffeJWTSigner(ctx context.Context, c *signing.Client, alg crypto.Algorithm) (crypto.DigestSigner, error) {
	if remote, err := s.signerForPrivilegedHandle(ctx, c, spiffeJWTHandle, signing.PurposeGeneric); err == nil {
		return remote, nil
	}
	return s.generatePrivilegedKeyHandle(ctx, c, alg, spiffeJWTHandle,
		[]signing.KeyPurpose{signing.PurposeGeneric}, signing.PurposeGeneric)
}

// spiffeJWTKeyAlgorithm is the algorithm of the JWT signing keys the signer
// creates (OD-6): ES256's ECDSA P-256 by default, or RSA-2048 for RS256, for
// a relying party (a cloud's token exchange) that accepts only RS256.
func spiffeJWTKeyAlgorithm(cfg config.SPIFFEProtocol) crypto.Algorithm {
	if cfg.JWTKeyAlgorithm == "RS256" {
		return crypto.RSA2048
	}
	return crypto.ECDSAP256
}

// acmeEABPosture reads the mounted ACME server's external account binding state
// for a tenant (B4). It is a read-time seam rather than a value captured at
// construction because API construction precedes protocol construction, and
// because the counters it exposes are live.
//
// The tenant check is the AN-1 boundary for this surface: one ACME mount binds
// one tenant, so a caller authenticated for a different tenant sees an unserved
// posture rather than another tenant's credentials.
func (s *Server) acmeEABPosture(ctx context.Context, tenantID string) (api.ACMEEABPosture, error) {
	out := api.ACMEEABPosture{GeneratedAt: time.Now().UTC(), Items: []api.ACMEEABCredential{}}
	sp := s.protocols
	if sp == nil || sp.acme == nil || sp.acmeTenant == "" || sp.acmeTenant != tenantID {
		return out, nil
	}
	out.Served = true
	out.Required = sp.acme.ExternalAccountRequired()
	creds, err := sp.acme.EABCredentialsContext(ctx)
	if err != nil {
		return out, err
	}
	for _, cred := range creds {
		out.Items = append(out.Items, toAPIACMEEABCredential(cred))
	}
	return out, nil
}

// setACMEEABDisabled applies an operator's runtime enable/disable decision to one
// credential on this tenant's ACME mount.
func (s *Server) setACMEEABDisabled(ctx context.Context, tenantID, keyID string, disabled bool) (api.ACMEEABCredential, bool, error) {
	sp := s.protocols
	if sp == nil || sp.acme == nil || sp.acmeTenant == "" || sp.acmeTenant != tenantID {
		return api.ACMEEABCredential{}, false, nil
	}
	status, ok, err := sp.acme.SetEABDisabled(ctx, keyID, disabled)
	if err != nil {
		return api.ACMEEABCredential{}, ok, err
	}
	if !ok {
		return api.ACMEEABCredential{}, false, nil
	}
	return toAPIACMEEABCredential(status), true, nil
}

func toAPIACMEEABCredential(in acme.EABCredentialStatus) api.ACMEEABCredential {
	return api.ACMEEABCredential{
		KeyID: in.KeyID, State: in.State, Reason: in.Reason,
		AllowedIdentifiers: append([]string(nil), in.AllowedIdentifiers...),
		MaxOrders:          in.MaxOrders, NotAfter: in.NotAfter,
		AccountsBound: in.AccountsBound, OrdersCreated: in.OrdersCreated, OrdersDenied: in.OrdersDenied,
		DisabledInConfig: in.DisabledInConfig, DisabledByOperator: in.DisabledByOperator,
		LastUsedAt: in.LastUsedAt, Profile: in.Profile, HMACKeyRef: in.HMACKeyRef,
	}
}

// updateACMEEABPolicy replaces one credential's served policy on this tenant's
// ACME mount (A53). The change is recorded in the ACME state log.
func (s *Server) updateACMEEABPolicy(ctx context.Context, tenantID, keyID string, update api.ACMEEABPolicyUpdate) (api.ACMEEABCredential, bool, error) {
	sp := s.protocols
	if sp == nil || sp.acme == nil || sp.acmeTenant == "" || sp.acmeTenant != tenantID {
		return api.ACMEEABCredential{}, false, nil
	}
	in := acme.EABPolicyUpdate{AllowedIdentifiers: update.AllowedIdentifiers, MaxOrders: update.MaxOrders, Profile: update.Profile}
	if update.NotAfter != nil {
		in.NotAfter = *update.NotAfter
	}
	status, ok, err := sp.acme.UpdateEABPolicy(ctx, keyID, in)
	if err != nil || !ok {
		return api.ACMEEABCredential{}, ok, err
	}
	return toAPIACMEEABCredential(status), true, nil
}

// rotateACMEEABCredential registers a successor credential whose MAC key is a
// reference into the tenant secret store (A50/A54). The key is resolved here,
// held in locked memory on the mount, and never serialized.
func (s *Server) rotateACMEEABCredential(ctx context.Context, tenantID, keyID string, req api.ACMEEABRotationRequest) (api.ACMEEABCredential, bool, error) {
	sp := s.protocols
	if sp == nil || sp.acme == nil || sp.acmeTenant == "" || sp.acmeTenant != tenantID {
		return api.ACMEEABCredential{}, false, nil
	}
	status, ok, err := sp.acme.RotateEABCredential(ctx, keyID, req.SuccessorKeyID, req.HMACKeyRef)
	if err != nil || !ok {
		return api.ACMEEABCredential{}, ok, err
	}
	return toAPIACMEEABCredential(status), true, nil
}

// acmeEABSecretResolver reads a secret:// reference from the tenant's secret
// store for the ACME mount. The caller gets its own copy and is responsible
// for wiping it; the lease's locked buffer is destroyed here. The cause of a
// failed resolution is logged, never returned, so a client-facing error cannot
// echo store internals.
func (s *Server) acmeEABSecretResolver(tenantID string) func(context.Context, string) ([]byte, error) {
	return func(ctx context.Context, ref string) ([]byte, error) {
		lease := &connectorCredentialLease{store: s.store, kek: s.kek, crypto: s.tenantCrypto, tenantID: tenantID}
		defer lease.Close()
		reference, err := credref.Parse(ref)
		if err != nil {
			return nil, fmt.Errorf("the MAC key reference does not resolve in this tenant's secret store")
		}
		value, err := lease.openReference(ctx, reference)
		if err != nil {
			if s.logger != nil {
				s.logger.Warn("acme eab: MAC key reference did not resolve", slog.String("tenant_id", tenantID), slog.String("error", err.Error()))
			}
			return nil, fmt.Errorf("the MAC key reference does not resolve in this tenant's secret store")
		}
		return append([]byte(nil), value...), nil
	}
}

// auditTimestamper resolves the TSA at CALL time for audit-chain anchoring
// (epic J1).
//
// Lazy on purpose. The API surface is constructed before the protocol mounts
// are, so a value passed at construction would always be nil — and a nil
// timestamper does not fail loudly, it produces exports that quietly say
// "unanchored" forever. That is the shape of defect this workstream exists to
// remove: a capability wired in the wrong order, shipping as a permanent
// downgrade nobody notices.
type auditTimestamper struct{ srv *Server }

// Timestamp countersigns an audit chain head, or reports that it cannot.
func (a auditTimestamper) Timestamp(ctx context.Context, hashedMessage []byte) (tsa.Token, error) {
	if a.srv == nil || a.srv.protocols == nil || a.srv.protocols.tsa == nil {
		return tsa.Token{}, fmt.Errorf(
			"server: %w: enable protocols.tsa to countersign audit chain heads", auditanchor.ErrNoTimestamper)
	}
	return a.srv.protocols.tsa.Timestamp(ctx, hashedMessage)
}

// acmeValidationNetwork turns the operator's validation settings into the
// network the validators may use.
func acmeValidationNetwork(cfg config.ACMEValidation) (acme.ValidationNetwork, error) {
	prefixes, err := cfg.PrivatePrefixes()
	if err != nil {
		return acme.ValidationNetwork{}, fmt.Errorf("protocols.acme_validation.private_cidrs: %w", err)
	}
	network := acme.ValidationNetwork{PrivateCIDRs: prefixes}
	if resolver := strings.TrimSpace(cfg.Resolver); resolver != "" {
		network.Resolver, network.ResolverAddr = acme.NewValidationResolver(resolver), resolver
	}
	return network, nil
}

func spiffeEntryIDs(entries []config.SPIFFEEntry) []string {
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.SPIFFEID)
	}
	return ids
}

// registrationEntryCount is how many entries the operator can count on: their
// own, and the control plane's default one where its own socket serves
// workloads. Without any of their own it is the default one that is attached.
func registrationEntryCount(cfg config.SPIFFEProtocol) int {
	switch {
	case len(cfg.Entries) == 0:
		return 1
	case cfg.ServeLocalWorkloads:
		return len(cfg.Entries) + 1
	default:
		return len(cfg.Entries)
	}
}
