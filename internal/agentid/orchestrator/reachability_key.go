// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agentid/reach"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/fsatomic"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/editionseam"
)

const reachKeyFile = "agid-control-plane/reachability-verdict-v1.sealed"
const reachPublicFile = "agid-control-plane/reachability-verdict-v1.pub"
const reachKeyDomain = "agid-control-plane-reachability-verdict/v1"

// provisionReachabilityVerdictSigner reopens one sealed control-plane key and
// binds its public half to the isolated signer over the authenticated RPC. The
// two processes deliberately have different volumes; no shared-file inference.
func provisionReachabilityVerdictSigner(floorDir string, wrapper seal.KeyWrapper, remote editionseam.AgentReachabilityKeyProvisioner) (crypto.Signer, reach.VerdictKeyRef, error) {
	if floorDir == "" || wrapper == nil || remote == nil {
		return nil, reach.VerdictKeyRef{}, errors.New("agentid outbox: sealed verdict custody and isolated signer provisioner are required")
	}
	key, public, err := PrepareReachabilityVerdictKey(floorDir, wrapper)
	if err != nil {
		return nil, reach.VerdictKeyRef{}, err
	}
	if err := remote.ProvisionAgentReachabilityKey(context.Background(), key.ID, public.DER); status.Code(err) == codes.AlreadyExists {
		return nil, reach.VerdictKeyRef{}, fmt.Errorf("agentid outbox: the signer trusts the verdict key of another control plane, not %s: %w; "+
			"if this control plane was restored, its own sealed key (the directory %s) is missing: put it back from the full backup that holds it "+
			"(trstctl --full-restore-dir does this for a backup that lists control-plane-keys), or from a replica that runs. "+
			"A backup without it cannot bring that key back. Then give the signer the new key instead, with the signer stopped: "+
			"1. delete <the signer's key store>/agid-reach-verdict-keys/%s.der; "+
			"2. run trstctl-signer --keystore <the signer's key store> --agid-provision-verdict-pem=%s --agid-verdict-key-id=%s; "+
			"3. start the signer, then this control plane. A signer never replaces that trust by itself, and nothing that the old key vouched for stays trusted",
			ReachabilityPublicKeyPath(floorDir), err, filepath.Dir(ReachabilityPublicKeyPath(floorDir)), key.ID, ReachabilityPublicKeyPath(floorDir), key.ID)
	} else if err != nil {
		return nil, reach.VerdictKeyRef{}, fmt.Errorf("agentid outbox: confirm signer verdict trust (operator public key: %s): %w; this is the one-time signer-operator step: review that public key, run trstctl-signer --keystore <the signer key store> --agid-provision-trust=<binding.json> once (or --agid-provision-verdict-pem=<that public key PEM file, or - for stdin> --agid-verdict-key-id=%s), then start again (see docs/getting-started.md, section \"Bare-binary first boot\"). Public key PEM:\n%s", ReachabilityPublicKeyPath(floorDir), err, key.ID, crypto.MarshalPublicKeyPEM(public.DER))
	}
	readback, err := remote.ReadAgentReachabilityKey(context.Background(), key.ID)
	if err != nil || !bytes.Equal(readback, public.DER) {
		return nil, reach.VerdictKeyRef{}, errors.New("agentid outbox: signer verdict trust readback differs from sealed key")
	}
	return &sealedReachabilitySigner{floorDir: floorDir, wrapper: wrapper, public: public}, key, nil
}

// PrepareReachabilityVerdictKey creates or reopens only control-plane sealed
// custody and publishes the public half for a separate signer operator to
// review. It does not change the signer's trust floor.
func PrepareReachabilityVerdictKey(floorDir string, wrapper seal.KeyWrapper) (reach.VerdictKeyRef, crypto.PublicKey, error) {
	locked, err := loadOrCreateReachabilityKey(floorDir, wrapper)
	if err != nil {
		return reach.VerdictKeyRef{}, crypto.PublicKey{}, err
	}
	public := locked.Public()
	public.DER = append([]byte(nil), public.DER...)
	locked.Destroy()
	if err := writeReachabilityPublic(floorDir, public.DER); err != nil {
		return reach.VerdictKeyRef{}, crypto.PublicKey{}, fmt.Errorf("agentid outbox: export verdict public key for operator review: %w", err)
	}
	return reach.VerdictKeyRef{ID: defaultReachabilityVerdictKeyID, Algorithm: string(public.Algorithm)}, public, nil
}

// ReachabilityPublicKeyPath holds only the public half of the sealed verdict
// key. The signer operator reviews it and provisions the matching local floor.
func ReachabilityPublicKeyPath(floorDir string) string {
	return filepath.Join(floorDir, reachPublicFile)
}

func writeReachabilityPublic(floorDir string, publicDER []byte) error {
	root, err := os.OpenRoot(floorDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	want := crypto.MarshalPublicKeyPEM(publicDER)
	if existing, err := root.ReadFile(reachPublicFile); err == nil {
		if !bytes.Equal(existing, want) {
			return errors.New("retained verdict public key differs from sealed custody")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(ReachabilityPublicKeyPath(floorDir))
	f, err := os.CreateTemp(dir, ".reachability-public-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(want); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), ReachabilityPublicKeyPath(floorDir)); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	stored, err := root.ReadFile(reachPublicFile)
	if err != nil || !bytes.Equal(stored, want) {
		return errors.New("retained verdict public key differs from sealed custody")
	}
	return fsatomic.SyncDirectory(dir)
}

// sealedReachabilitySigner keeps only the public key in memory. Each signature
// opens the deployment-sealed private key into a locked buffer, checks that its
// public half still matches the signer trust binding, and destroys it before
// returning. Losing or replacing custody therefore fails closed immediately.
type sealedReachabilitySigner struct {
	floorDir string
	wrapper  seal.KeyWrapper
	public   crypto.PublicKey
}

func (s *sealedReachabilitySigner) Public() crypto.PublicKey {
	return crypto.PublicKey{Algorithm: s.public.Algorithm, DER: append([]byte(nil), s.public.DER...)}
}

func (s *sealedReachabilitySigner) Algorithm() crypto.Algorithm { return s.public.Algorithm }

func (s *sealedReachabilitySigner) Sign(message []byte, opts crypto.SignOptions) ([]byte, error) {
	locked, err := openReachabilityKey(s.floorDir, s.wrapper)
	if err != nil {
		return nil, fmt.Errorf("agentid outbox: reopen verdict custody for signing: %w", err)
	}
	defer locked.Destroy()
	if !bytes.Equal(locked.Public().DER, s.public.DER) {
		return nil, errors.New("agentid outbox: sealed verdict authority changed after signer trust binding")
	}
	return crypto.SignerFromDigestSigner(locked).Sign(message, opts)
}

func openReachabilityKey(floorDir string, wrapper seal.KeyWrapper) (*crypto.LockedSigner, error) {
	root, err := os.OpenRoot(floorDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	sealed, err := root.ReadFile(reachKeyFile)
	if err != nil {
		return nil, err
	}
	plain, err := seal.OpenDomain(wrapper, sealed, []byte(defaultReachabilityVerdictKeyID), []byte(reachKeyDomain))
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(plain)
	locked, err := crypto.LockedKeyFromPKCS8(plain)
	if err != nil {
		return nil, err
	}
	if locked.Algorithm() != crypto.ECDSAP256 {
		locked.Destroy()
		return nil, errors.New("agentid outbox: retained verdict key algorithm changed")
	}
	return locked, nil
}

// ReachabilityKeyPath is the sealed verdict key's file under floorDir; a
// deployment KEK rotation re-wraps it in place (A198).
func ReachabilityKeyPath(floorDir string) string { return filepath.Join(floorDir, reachKeyFile) }

// loadOrCreateReachabilityKey seals private PKCS#8 under the deployment wrapper.
// A synced temporary file plus no-replace link makes concurrent startup choose
// one first writer; a loser reopens the winner instead of rotating trust.
func loadOrCreateReachabilityKey(floorDir string, wrapper seal.KeyWrapper) (*crypto.LockedSigner, error) {
	path := ReachabilityKeyPath(floorDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if locked, err := openReachabilityKey(floorDir, wrapper); err == nil {
		return locked, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("agentid outbox: reopen sealed verdict key: %w", err)
	}
	generated, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return nil, err
	}
	defer generated.Destroy()
	privateDER, err := generated.PKCS8()
	if err != nil {
		return nil, err
	}
	sealed, err := seal.SealDomain(wrapper, privateDER, []byte(defaultReachabilityVerdictKeyID), []byte(reachKeyDomain))
	secret.Wipe(privateDER)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reachability-key-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	dir, err := os.Open(filepath.Dir(path)) // #nosec G304 -- configured control-plane key directory; open only to fsync the sealed-key publication
	if err != nil {
		return nil, err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return nil, err
	}
	if err := dir.Close(); err != nil {
		return nil, err
	}
	locked, err := openReachabilityKey(floorDir, wrapper)
	if err != nil {
		return nil, fmt.Errorf("agentid outbox: read committed verdict key: %w", err)
	}
	return locked, nil
}
