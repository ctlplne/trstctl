// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// ErrDeploymentMaterial is wrapped by every refusal of CheckDeployment. Nothing
// has been sent to the target when it is returned.
var ErrDeploymentMaterial = errors.New("connector: the certificate material cannot be delivered")

// DeploymentMaterialReason is why CheckDeployment refused, in its own words, or
// "" for any other error. The words name certificates and never hold key material.
func DeploymentMaterialReason(err error) string {
	var refusal *materialRefusal
	if !errors.As(err, &refusal) {
		return ""
	}
	return refusal.why
}

type materialRefusal struct{ why string }

func (r *materialRefusal) Error() string { return ErrDeploymentMaterial.Error() + ": " + r.why }

func (*materialRefusal) Unwrap() error { return ErrDeploymentMaterial }

func refuseMaterial(format string, args ...any) error {
	return &materialRefusal{why: fmt.Sprintf(format, args...)}
}

// rsaOrECDSAFamilies are the appliances and cloud stores. Their documents name
// RSA and ECDSA keys; none that was read says that they take another kind.
var rsaOrECDSAFamilies = map[string]bool{
	"a10": true, "aws-acm": true, "azure-keyvault": true, "cisco": true, "f5": true, "fortigate": true,
	"gcp-certificate-manager": true, "kemp": true, "netscaler": true, "paloalto": true,
}

// CheckDeployment is run on what is about to be delivered, before anything is
// sent: the certificate comes first and each certificate is signed by the one
// after it, the key belongs to the certificate, and the target takes that kind
// of key. A target that gets a chain out of order, or a key of another
// certificate, fails for its clients, not for the sender.
func CheckDeployment(family string, dep Deployment, now time.Time) error {
	var chain [][]byte
	for rest := dep.CertPEM; len(bytes.TrimSpace(rest)) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return refuseMaterial("the certificate file holds something other than certificates")
		}
		chain = append(chain, block.Bytes)
	}
	if err := crypto.VerifyCertificateChainLinks(chain, now); err != nil {
		return refuseMaterial("the certificate file must hold the certificate first and then each issuer in order: %v", err)
	}
	info, err := certinfo.Inspect(chain[0])
	if err != nil {
		return refuseMaterial("the certificate does not parse")
	}
	classical := info.KeyAlgorithm == "RSA" || info.KeyAlgorithm == "ECDSA"
	if rsaOrECDSAFamilies[family] && !classical {
		return refuseMaterial("%s takes an RSA or ECDSA key, and this certificate has a %s key", family, info.KeyAlgorithm)
	}
	// The standard TLS loader reads no post-quantum key, so for one the pair
	// is proven by the listener check after the delivery.
	// A TPM or token reference and an encrypted key cannot be opened here; the
	// service that loads them refuses a pair that does not match.
	if !readableKey(dep.KeyPEM) || !classical && !strings.EqualFold(info.KeyAlgorithm, "Ed25519") {
		return nil
	}
	if err := crypto.VerifyCertKeyMatchPEM(dep.CertPEM, dep.KeyPEM); err != nil {
		return refuseMaterial("the private key does not belong to the certificate")
	}
	return nil
}

// readableKey reports whether keyPEM is a private key in the clear.
func readableKey(keyPEM []byte) bool {
	block, _ := pem.Decode(keyPEM)
	if block == nil || len(block.Headers) != 0 {
		return false
	}
	defer secret.Wipe(block.Bytes)
	return block.Type == "PRIVATE KEY" || block.Type == "RSA PRIVATE KEY" || block.Type == "EC PRIVATE KEY"
}

// CheckDelivery is CheckDeployment for a delivery the control plane is about
// to make. A refusal is one that reached no target.
func CheckDelivery(p DeployPayload, now time.Time) error {
	err := CheckDeployment(p.Connector, Deployment{CertPEM: p.CertPEM, KeyPEM: p.KeyPEM}, now)
	if err != nil {
		return notBuilt(err)
	}
	return nil
}

// SplitChain separates the first certificate of certPEM from the issuers behind
// it. issuers is nil when there are none, and data that is not PEM counts as
// the certificate.
func SplitChain(certPEM []byte) (leaf, issuers []byte) {
	block, rest := pem.Decode(certPEM)
	if block == nil || len(bytes.TrimSpace(rest)) == 0 {
		return certPEM, nil
	}
	return pem.EncodeToMemory(block), rest
}
