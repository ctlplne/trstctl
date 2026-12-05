// SPDX-License-Identifier: BUSL-1.1

package signerwiring

import (
	"errors"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession/minter"
)

// Config configures the production succession minter attached to the isolated
// signer (INT-02). A missing dual-control authority leaves minting disabled.
// Tests may omit FloorDir for an interim in-memory floor and spent-token store;
// the served signer supplies FloorDir so both survive restart.
type Config struct {
	// OnRecoveryAttestationKey receives the public half of the signer's
	// recovery receipt attestation key once custody is bound. The signer binary
	// prints it so custodians pin it from the signer host.
	OnRecoveryAttestationKey func(crypto.PublicKey)
	// SignerID identifies this signer; bound into signer attestations when an
	// AttestSigner is set.
	SignerID string
	// Keygen generates successor keys INSIDE the signer. Default: software backend.
	// INT-07 replaces this with a module-resident (PKCS#11/KMS) backend.
	Keygen crypto.KeyGenerator
	// Floors is the per-identity epoch floor. Default: interim in-memory (or durable
	// when FloorDir is set, INT-05).
	Floors minter.FloorStore
	// FloorDir, when set and Floors is nil, selects a DURABLE, restart-surviving
	// file-backed epoch floor under this directory within the signer custody boundary
	// (INT-05, PCAS-claim-21). Empty (and Floors nil) => interim in-memory floor.
	FloorDir string
	// JournalWrapper seals request-bound mint intents and exact results under the
	// same signer-local KEK as the private key store. Required with FloorDir.
	JournalWrapper seal.KeyWrapper
	// AttestSigner, when set, countersigns every minted record with the signer's
	// attestation key. INT-11 makes attestation mandatory with a frozen vector.
	AttestSigner crypto.Signer
	// Delegation, when set, enforces delegated-authority scope floors inside the
	// signer before successor key generation.
	Delegation minter.DelegationConstraint
	// BreakGlassAuthorityPubDER, when set, is the DER public key of the offline
	// break-glass authority (a key-ceremony artifact, docs/pcas-ceremony.md).
	// With it, a class DOWNGRADE succession can proceed only when the request
	// carries a valid, single-use token signed by that authority; single-use
	// state is durable inside the signer custody dir when FloorDir is set.
	// Unset — the default — keeps downgrades refused unconditionally: the
	// authority key is an operator ceremony input, never a control-plane one,
	// so an unconfigured deployment fails closed rather than accepting tokens
	// from anywhere (PCAS-claim-17).
	BreakGlassAuthorityPubDER []byte
	// DualControlAuthorityPubDER is the operator-provisioned approval authority's
	// public key. The signer requires a request-bound, single-use token on EVERY
	// succession. Without this key it refuses all succession mints, including
	// tokens a control-plane peer supplies, rather than trusting that peer.
	DualControlAuthorityPubDER []byte
	// RecoveryRoots returns the recovery trust roots the signer's operator
	// pinned (LoadRecoveryRoots over the custody directory). The signer mints a
	// recovery record only under one of them; the request's own copy of the
	// root is compared, never trusted. Unset refuses every recovery mint.
	RecoveryRoots func() ([][]byte, error)
}

type unavailableDualControl struct{}

func (unavailableDualControl) VerifyAndConsume([]byte, signing.MintRequest, []byte) error {
	return errors.New("pcas dual-control approval authority is not provisioned in the signer")
}

// NewProductionMinter builds a fully-gated succession minter for attachment to the
// isolated signer via signing.WithSuccessionMinter. Strength-ordered downgrade
// refusal is on by default. The minter's predecessor resolver is intentionally
// left unbound: the signer injects its own key custody at attach time
// (UsePredecessorResolver), so a minter that is never attached fails closed rather
// than resolving predecessors from any control-plane-supplied source.
func NewProductionMinter(cfg Config) (*ProductionMinter, error) {
	keygen := cfg.Keygen
	if keygen == nil {
		keygen = crypto.NewSoftwareBackend()
	}
	floors := cfg.Floors
	if floors == nil {
		if cfg.FloorDir != "" {
			df, err := minter.NewDurableFloorStore(cfg.FloorDir)
			if err != nil {
				return nil, err
			}
			floors = df
		} else {
			floors = newInterimFloorStore()
		}
	}
	// Downgrade refusal on by default (PCAS-claim-17): a weaker-class successor is
	// refused outright unless the operator provisioned a break-glass authority
	// key, in which case a valid single-use token signed by that authority can
	// authorize one. Durable single-use state when the custody dir is known.
	var breakGlass minter.BreakGlassVerifier
	if len(cfg.BreakGlassAuthorityPubDER) > 0 {
		if cfg.FloorDir != "" {
			bg, err := minter.NewDurableSignedBreakGlassAuthorizer(cfg.BreakGlassAuthorityPubDER, cfg.FloorDir)
			if err != nil {
				return nil, err
			}
			breakGlass = bg
		} else {
			breakGlass = minter.NewSignedBreakGlassAuthorizer(cfg.BreakGlassAuthorityPubDER)
		}
	}
	opts := []minter.Option{
		minter.WithStrengthOrdering(breakGlass),
		// Production records use the v2 commitment (INT-08): RecordType, authz digest,
		// attestation evidence + type, and delegation path are bound IN the commitment,
		// so base chain verification detects a tamper of any of them.
		minter.WithCommitmentV2(),
	}
	var approval minter.AuthVerifier = unavailableDualControl{}
	if len(cfg.DualControlAuthorityPubDER) > 0 {
		if cfg.FloorDir != "" {
			verified, err := minter.NewDurableSignedTokenAuthorizer(cfg.DualControlAuthorityPubDER, cfg.FloorDir)
			if err != nil {
				return nil, err
			}
			approval = verified
		} else {
			approval = minter.NewSignedTokenAuthorizer(cfg.DualControlAuthorityPubDER)
		}
	}
	opts = append(opts, minter.WithDualControl(approval))
	if cfg.AttestSigner != nil {
		opts = append(opts, minter.WithAttestation(cfg.AttestSigner, cfg.SignerID))
	}
	if cfg.Delegation != nil {
		opts = append(opts, minter.WithDelegation(cfg.Delegation))
	}
	if cfg.FloorDir != "" {
		journal, err := minter.NewDurableMintJournal(cfg.FloorDir, cfg.JournalWrapper)
		if err != nil {
			return nil, err
		}
		opts = append(opts, minter.WithMintJournal(journal))
	}
	m, err := minter.New(unboundResolver{}, keygen, floors, opts...)
	if err != nil {
		return nil, err
	}
	return &ProductionMinter{Minter: m, onRecoveryAttestationKey: cfg.OnRecoveryAttestationKey, recoveryRoots: cfg.RecoveryRoots}, nil
}

// ProductionMinter is a succession minter for attachment to the isolated signer. It
// embeds the base minter (so it satisfies signing.SuccessionMinter) and additionally
// accepts the signer's own key custody as its predecessor resolver at attach time,
// via the signer's resolver-injection seam (INT-02). A bare minter.Minter is not
// resolver-aware and keeps whatever resolver it was built with.
type ProductionMinter struct {
	*minter.Minter
	pairedMu sync.Mutex
	custody  signing.SignerCustody
	// onRecoveryAttestationKey receives the receipt attestation key once the
	// signer's custody is bound.
	onRecoveryAttestationKey func(crypto.PublicKey)
	kem                      signing.KEMCustody
	recoveryRoots            func() ([][]byte, error)
}

// UseSignerCustody binds the signer's key custody into this minter: predecessor
// handles resolve against keys the signer holds, and successor keys are generated
// and PERSISTED in the signer keystore under their per-epoch handle (INT-03). The
// signer calls it once at construction, before serving.
func (p *ProductionMinter) UseSignerCustody(c signing.SignerCustody) {
	p.custody = c
	p.SetPredecessorResolver(predecessorResolverAdapter{r: c})
	p.SetSuccessorKeyStore(c)
	if p.onRecoveryAttestationKey != nil {
		if pub, err := p.RecoveryAttestationPublicKey(); err == nil {
			p.onRecoveryAttestationKey(pub)
		}
	}
}

func (p *ProductionMinter) UseKEMCustody(c signing.KEMCustody) { p.kem = c }

// predecessorResolverAdapter adapts the signer's PredecessorResolver to the minter's
// KeyResolver — both resolve a handle to a message Signer.
type predecessorResolverAdapter struct{ r signing.PredecessorResolver }

func (a predecessorResolverAdapter) Resolve(handle string) (crypto.Signer, error) {
	return a.r.ResolvePredecessor(handle)
}

// unboundResolver fails closed until the signer injects its custody via
// UsePredecessorResolver (INT-02).
type unboundResolver struct{}

func (unboundResolver) Resolve(string) (crypto.Signer, error) {
	return nil, errors.New("signerwiring: predecessor resolver not bound by the signer")
}

// interimFloorStore is an in-memory epoch floor used until INT-05 provides a
// durable, restart-surviving floor within the signer custody boundary. It is NOT
// durable: a signer restart resets it, so INT-05 is a hard prerequisite for the
// DELIVERED status of INT-02/INT-03.
type interimFloorStore struct {
	mu sync.Mutex
	m  map[string]uint64
}

func newInterimFloorStore() *interimFloorStore { return &interimFloorStore{m: map[string]uint64{}} }

func (f *interimFloorStore) Load() (map[string]uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]uint64, len(f.m))
	for k, v := range f.m {
		out[k] = v
	}
	return out, nil
}

// Advance records a new floor for id and is MONOTONIC: an epoch less than or equal
// to the current floor is an idempotent no-op, never a regression. This is the same
// contract minter.DurableFloorStore and the module-resident hsmFloor enforce, and it
// is deliberately re-enforced here rather than left to the caller: the floor is the
// anti-rollback state a stale-epoch succession refusal rests on (PCAS-claim-12 /
// INV-3), so whether it can fall must not depend on which FloorStore an operator's
// flags happen to select. AN4-FLOORMONO in floorstore_contract_test.go holds every
// implementation to one shared contract.
func (f *interimFloorStore) Advance(id string, epoch uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if epoch <= f.m[id] {
		return nil // monotonic: never lower the floor
	}
	f.m[id] = epoch
	return nil
}
