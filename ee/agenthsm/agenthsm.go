// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package agenthsm keeps an offline site's edge CA key in a PKCS#11 HSM. Only
// the trstctl-agent-pkcs11 image links it, through cmd/trstctl-agent's tagged
// attach file. The agent holds no license: the control plane checks it before
// an offline site may keep its CA key in an HSM. A site that was delegated
// goes on issuing from its key.
package agenthsm

import (
	"fmt"

	"trstctl.com/trstctl/ee/kms/pkcs11"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/deviceattest"
)

// Token names the PKCS#11 token and the user PIN that opens it. The caller
// owns UserPIN and wipes it.
type Token struct {
	ModulePath     string
	TokenLabel     string
	KeyLabelPrefix string
	UserPIN        []byte
}

func (t Token) open() (pkcs11.Session, error) {
	return pkcs11.OpenModuleSession(pkcs11.ModuleConfig{
		ModulePath: t.ModulePath, TokenLabel: t.TokenLabel,
		UserPIN: t.UserPIN, KeyLabelPrefix: t.KeyLabelPrefix,
	})
}

// OpenEdgeCAKeyProvider opens the token. The returned close function ends the
// session.
func OpenEdgeCAKeyProvider(t Token) (crypto.EdgeCAKeyProvider, func() error, error) {
	session, err := t.open()
	if err != nil {
		return nil, nil, err
	}
	return pkcs11.New(session), session.Close, nil
}

// certificateReader is the PKCS#11 session's certificate-object read.
type certificateReader interface {
	CertificatesByLabel(labels ...string) ([][]byte, error)
}

// ReadAttestation reads the token's own attestation of the edge key (A175):
// the certificate objects the operator names, leaf first. The leaf must
// certify exactly the CSR's key, checked here before the chain is written, so
// a host never sends an attestation of some other key.
func ReadAttestation(t Token, labels []string, csrDER []byte) ([][]byte, error) {
	session, err := t.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	reader, ok := session.(certificateReader)
	if !ok {
		return nil, fmt.Errorf("this PKCS#11 build cannot read certificate objects")
	}
	chain, err := reader.CertificatesByLabel(labels...)
	if err != nil {
		return nil, err
	}
	if err := deviceattest.TokenAttestationCertifiesCSR(chain[0], csrDER); err != nil {
		return nil, err
	}
	return chain, nil
}
