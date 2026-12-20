// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Adopting an installed predecessor (A45).
//
// A host that served a certificate before trstctl's first deploy, or whose
// agent was re-enrolled and lost its ledger, had nothing to roll back to until
// a second deploy landed. The agent now reads the pair the host already serves
// before its first deploy to a target. The agent saves both generations in
// one encrypted write. No private key leaves the host.

type adoptablePredecessor struct {
	ok          bool
	retained    bool
	leafPEM     []byte
	key         *secret.Buffer
	fingerprint string
	certPEM     []byte
	keyPEM      []byte
}

func (a *adoptablePredecessor) wipe() {
	if a == nil {
		return
	}
	if a.key != nil {
		a.key.Destroy()
	}
	*a = adoptablePredecessor{}
}

// readAdoptablePredecessor returns the installed pair when this is the agent's
// first deploy to the target, the family has an exact file layout and the
// installed leaf differs from the one about to be deployed. Every other case
// returns an empty value; adoption is best effort and never blocks a deploy.
func readAdoptablePredecessor(profile connector.LocalOpsConfig, ledger *HostRollbackStore, hostJob bool, intent DeployIntent) *adoptablePredecessor {
	out := &adoptablePredecessor{}
	if !hostJob || ledger == nil || strings.TrimSpace(intent.TargetID) == "" || len(intent.TargetConfig) == 0 ||
		!SupportsPQCCertificatePredecessor(intent.Connector) {
		return out
	}
	if has, err := ledger.HasState(intent.Connector, intent.TargetID); err != nil || has {
		return out
	}
	var target HostTargetConfig
	if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
		return out
	}
	certPEM, keyPEM, err := readInstalledHostPredecessor(profile, intent.Connector, target)
	if err != nil {
		return out
	}
	defer secret.Wipe(keyPEM)
	defer secret.Wipe(certPEM)
	info, err := certinfo.Inspect(certPEM)
	if err != nil || sameHostRollbackFingerprint(info.SHA256Fingerprint, intent.Fingerprint) {
		return out
	}
	installed, err := installedPredecessor(profile, intent.Connector, strings.ToLower(info.SHA256Fingerprint), certPEM, keyPEM)
	if err != nil {
		return out
	}
	return installed
}

// installedPredecessor checks the same key binding and host policy used by
// rollback. The full public chain stays in the local ledger. Only the leaf
// belongs in the receipt. The caller owns the key buffer until wipe.
func installedPredecessor(profile connector.LocalOpsConfig, name, fingerprint string, certPEM, keyPEM []byte) (*adoptablePredecessor, error) {
	chain, err := certinfo.CertificateChainDER(certPEM)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := crypto.VerifyCertificateChainLinks(chain, now); err != nil {
		return nil, err
	}
	for i, der := range chain {
		info, err := certinfo.Inspect(der)
		if err != nil || (i == 0 && info.IsCA) || now.Before(info.NotBefore) || !now.Before(info.NotAfter) {
			return nil, errors.New("relay: installed predecessor has an unusable certificate")
		}
	}
	intent := DeployIntent{Connector: name, Fingerprint: fingerprint}
	if err := resolveHostKeyCustody(&intent, keyPEM); err != nil {
		return nil, err
	}
	serving, key, err := validateHostMaterial(profile, intent, Material{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM})
	if err != nil {
		return nil, err
	}
	return &adoptablePredecessor{ok: true, fingerprint: fingerprint, certPEM: serving,
		leafPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0]}),
		key:     key, keyPEM: key.Bytes()}, nil
}

// recoverReceipt reads only public material from the previously saved pair.
// The caller sets retained after the refreshed ledger is durable.
func (a *adoptablePredecessor) recoverReceipt(previous *hostRollbackSnapshot) error {
	der, err := certinfo.LeafDER(previous.CertPEM)
	if err != nil || crypto.SHA256Hex(der) != previous.Fingerprint {
		return ErrHostRollbackStateMismatch
	}
	a.fingerprint = previous.Fingerprint
	a.leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return nil
}
