// SPDX-License-Identifier: LicenseRef-trstctl-EE

//go:build cgo

package pkcs11

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	p11 "github.com/miekg/pkcs11"

	"trstctl.com/trstctl/internal/crypto"
)

// ModuleConfig describes a logged-in PKCS#11 module session. ModulePath is the
// native PKCS#11 shared library, TokenLabel selects the initialized token, and
// UserPIN authenticates the user session. UserPIN is kept as []byte at this
// boundary; the upstream PKCS#11 wrapper requires a transient string only at
// C_Login.
type ModuleConfig struct {
	ModulePath     string
	TokenLabel     string
	UserPIN        []byte
	KeyLabelPrefix string
}

type moduleSession struct {
	mu      sync.Mutex
	module  *sharedModule
	path    string
	slot    uint
	ctx     *p11.Ctx
	session p11.SessionHandle
	label   string
	closed  bool
	handles map[string]objectPair
}

var _ Session = (*moduleSession)(nil)
var _ LifecycleSession = (*moduleSession)(nil)
var _ OperationSession = (*moduleSession)(nil)
var _ SecretKeySession = (*moduleSession)(nil)

// sharedModules keeps one loaded, initialized context per module path.
// PKCS#11 initializes a library once per process and holds a token's login for
// the whole process, so a second session on the same module (managed keys and
// tenant KEK custody in one signer) reuses the first one's context: only the
// last session on a token logs out, and only the last on the module finalizes.
var sharedModules = struct {
	sync.Mutex
	byPath map[string]*sharedModule
}{byPath: make(map[string]*sharedModule)}

type sharedModule struct {
	ctx      *p11.Ctx
	sessions int
	slots    map[uint]int
}

type objectPair struct {
	public   p11.ObjectHandle
	private  p11.ObjectHandle
	revoked  bool
	zeroized bool
	// alg is the pair's algorithm, read from the token (P9-L3): RSA-2048,
	// or an EC curve, whose CKM_ECDSA signature is converted to ASN.1.
	alg crypto.Algorithm
}

// OpenModuleSession opens, initializes, and logs into a real PKCS#11 module.
// This is the KMS-03 real-binding path: compile-time Go interface injection in
// the prior-art crypto.Signer/JCA/OpenSSL ENGINE/PKCS#11 style, not a runtime
// crypto-provider registry.
func OpenModuleSession(cfg ModuleConfig) (Session, error) {
	if cfg.ModulePath == "" {
		return nil, errors.New("pkcs11: module path is required")
	}
	if cfg.TokenLabel == "" {
		return nil, errors.New("pkcs11: token label is required")
	}
	if len(cfg.UserPIN) == 0 {
		return nil, errors.New("pkcs11: user PIN is required")
	}
	sharedModules.Lock()
	defer sharedModules.Unlock()
	module := sharedModules.byPath[cfg.ModulePath]
	loaded := module == nil
	if loaded {
		ctx := p11.New(cfg.ModulePath)
		if ctx == nil {
			return nil, fmt.Errorf("pkcs11: load module %q", cfg.ModulePath)
		}
		if err := ctx.Initialize(); err != nil {
			ctx.Destroy()
			return nil, fmt.Errorf("pkcs11: initialize module: %w", err)
		}
		module = &sharedModule{ctx: ctx, slots: make(map[uint]int)}
	}
	// unload undoes only what this call did: a module another session is
	// using stays initialized.
	unload := func() {
		if loaded {
			_ = module.ctx.Finalize()
			module.ctx.Destroy()
		}
	}
	ctx := module.ctx
	slot, err := findTokenSlot(ctx, cfg.TokenLabel)
	if err != nil {
		unload()
		return nil, err
	}
	sh, err := ctx.OpenSession(slot, p11.CKF_SERIAL_SESSION|p11.CKF_RW_SESSION)
	if err != nil {
		unload()
		return nil, fmt.Errorf("pkcs11: open session: %w", err)
	}
	pin := string(cfg.UserPIN)
	if err := ctx.Login(sh, p11.CKU_USER, pin); err != nil && !isPKCS11Error(err, p11.CKR_USER_ALREADY_LOGGED_IN) {
		_ = ctx.CloseSession(sh)
		unload()
		return nil, fmt.Errorf("pkcs11: login user: %w", err)
	}
	label := cfg.KeyLabelPrefix
	if label == "" {
		label = "trstctl-pkcs11"
	}
	module.sessions++
	module.slots[slot]++
	sharedModules.byPath[cfg.ModulePath] = module
	return &moduleSession{
		module:  module,
		path:    cfg.ModulePath,
		slot:    slot,
		ctx:     ctx,
		session: sh,
		label:   label,
		handles: make(map[string]objectPair),
	}, nil
}

func findTokenSlot(ctx *p11.Ctx, label string) (uint, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("pkcs11: list token slots: %w", err)
	}
	for _, slot := range slots {
		info, err := ctx.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if info.Label == label {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("pkcs11: token %q not found", label)
}

func isPKCS11Error(err error, code uint) bool {
	var e p11.Error
	return errors.As(err, &e) && uint(e) == code
}

func (s *moduleSession) GenerateKey(alg crypto.Algorithm) (string, []byte, error) {
	keyID, err := crypto.RandomBytes(16)
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11: generate object id: %w", err)
	}
	return s.generateKeyWithID(alg, keyID)
}

func (s *moduleSession) GenerateKeyForOperation(operationID string, alg crypto.Algorithm) (string, []byte, error) {
	if operationID == "" || len(operationID) > 256 {
		return "", nil, fmt.Errorf("pkcs11: durable operation id is required and must be at most 256 bytes")
	}
	digest, err := crypto.Digest(crypto.SHA256, []byte("trstctl:pkcs11:managed-key:"+operationID))
	if err != nil {
		return "", nil, fmt.Errorf("pkcs11: derive operation object id: %w", err)
	}
	return s.generateKeyWithID(alg, digest[:16])
}

func (s *moduleSession) generateKeyWithID(alg crypto.Algorithm, keyID []byte) (string, []byte, error) {
	_, mldsa := mldsaParameterSet(alg)
	if alg != crypto.RSA2048 && !crypto.IsPKCS11ECAlgorithm(alg) && !mldsa {
		return "", nil, fmt.Errorf("pkcs11: unsupported algorithm %q", alg)
	}
	if len(keyID) != 16 {
		return "", nil, fmt.Errorf("pkcs11: object id must be 16 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", nil, errors.New("pkcs11: session is closed")
	}
	handle := hex.EncodeToString(keyID)
	pub, priv, err := s.findObjectsByIDLocked(handle, keyID)
	if err != nil {
		return "", nil, err
	}
	if pub != 0 || priv != 0 {
		if pub == 0 || priv == 0 {
			return "", nil, fmt.Errorf("pkcs11: operation object %q is only partially present", handle)
		}
		der, existing, err := s.publicKeyLocked(pub)
		if err != nil {
			return "", nil, err
		}
		if existing != alg {
			return "", nil, fmt.Errorf("pkcs11: operation object %q holds a %s key, not %s", handle, existing, alg)
		}
		if err := s.requireGeneratedCustodyLocked(handle, priv); err != nil {
			return "", nil, err
		}
		s.handles[handle] = objectPair{public: pub, private: priv, alg: existing}
		return handle, der, nil
	}
	label := fmt.Sprintf("%s-%s", s.label, hex.EncodeToString(keyID))
	// P9-L4: a managed key signs and verifies, nothing else. The token's
	// defaults would let the private key decrypt and unwrap and the public key
	// encrypt and wrap (SoftHSM did), so the template says so explicitly; an
	// EC private key also may not derive (ECDH).
	keyType, mechanism := uint(p11.CKK_RSA), uint(p11.CKM_RSA_PKCS_KEY_PAIR_GEN)
	publicAttrs := []*p11.Attribute{
		p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PUBLIC_KEY),
		p11.NewAttribute(p11.CKA_TOKEN, true),
		p11.NewAttribute(p11.CKA_VERIFY, true),
		p11.NewAttribute(p11.CKA_ENCRYPT, false),
		p11.NewAttribute(p11.CKA_WRAP, false),
		p11.NewAttribute(p11.CKA_LABEL, label),
		p11.NewAttribute(p11.CKA_ID, keyID),
	}
	privateAttrs := []*p11.Attribute{
		p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY),
		p11.NewAttribute(p11.CKA_TOKEN, true),
		p11.NewAttribute(p11.CKA_PRIVATE, true),
		p11.NewAttribute(p11.CKA_SIGN, true),
		p11.NewAttribute(p11.CKA_DECRYPT, false),
		p11.NewAttribute(p11.CKA_UNWRAP, false),
		p11.NewAttribute(p11.CKA_SENSITIVE, true),
		p11.NewAttribute(p11.CKA_EXTRACTABLE, false),
		p11.NewAttribute(p11.CKA_LABEL, label),
		p11.NewAttribute(p11.CKA_ID, keyID),
	}
	if set, ok := mldsaParameterSet(alg); ok {
		// An ML-DSA key (PKCS #11 3.2). It can only sign and verify, so the
		// template carries no encrypt, decrypt, wrap or unwrap attribute: a
		// token may refuse an attribute the key type has no meaning for.
		keyType, mechanism = ckkMLDSA, ckmMLDSAKeyPairGen
		publicAttrs = []*p11.Attribute{
			p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PUBLIC_KEY),
			p11.NewAttribute(p11.CKA_TOKEN, true),
			p11.NewAttribute(p11.CKA_VERIFY, true),
			p11.NewAttribute(p11.CKA_LABEL, label),
			p11.NewAttribute(p11.CKA_ID, keyID),
			p11.NewAttribute(ckaParameterSet, set),
		}
		privateAttrs = []*p11.Attribute{
			p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY),
			p11.NewAttribute(p11.CKA_TOKEN, true),
			p11.NewAttribute(p11.CKA_PRIVATE, true),
			p11.NewAttribute(p11.CKA_SIGN, true),
			p11.NewAttribute(p11.CKA_SENSITIVE, true),
			p11.NewAttribute(p11.CKA_EXTRACTABLE, false),
			p11.NewAttribute(p11.CKA_LABEL, label),
			p11.NewAttribute(p11.CKA_ID, keyID),
		}
	} else if crypto.IsPKCS11ECAlgorithm(alg) {
		// P9-L3: an EC key on the curve alg names.
		params, err := crypto.PKCS11ECParams(alg)
		if err != nil {
			return "", nil, err
		}
		keyType, mechanism = p11.CKK_EC, p11.CKM_EC_KEY_PAIR_GEN
		publicAttrs = append(publicAttrs, p11.NewAttribute(p11.CKA_EC_PARAMS, params))
		privateAttrs = append(privateAttrs, p11.NewAttribute(p11.CKA_DERIVE, false))
	} else {
		publicAttrs = append(publicAttrs,
			p11.NewAttribute(p11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
			p11.NewAttribute(p11.CKA_MODULUS_BITS, 2048))
	}
	publicAttrs = append(publicAttrs, p11.NewAttribute(p11.CKA_KEY_TYPE, keyType))
	privateAttrs = append(privateAttrs, p11.NewAttribute(p11.CKA_KEY_TYPE, keyType))
	pub, priv, err = s.ctx.GenerateKeyPair(s.session,
		[]*p11.Mechanism{p11.NewMechanism(mechanism, nil)},
		publicAttrs,
		privateAttrs,
	)
	if err != nil {
		// A different signer process can win the deterministic CKA_ID race
		// while this request is in flight. Resolve that exact pair before
		// declaring the operation indeterminate.
		existingPub, existingPriv, lookupErr := s.findObjectsByIDLocked(handle, keyID)
		if lookupErr == nil && existingPub != 0 && existingPriv != 0 {
			der, existing, readErr := s.publicKeyLocked(existingPub)
			if readErr == nil && existing == alg && s.requireGeneratedCustodyLocked(handle, existingPriv) == nil {
				s.handles[handle] = objectPair{public: existingPub, private: existingPriv, alg: existing}
				return handle, der, nil
			}
		}
		return "", nil, fmt.Errorf("pkcs11: generate %s key pair: %w", alg, err)
	}
	der, got, err := s.publicKeyLocked(pub)
	if err != nil {
		return "", nil, err
	}
	if got != alg {
		return "", nil, fmt.Errorf("pkcs11: the token generated a %s key for a %s request", got, alg)
	}
	s.handles[handle] = objectPair{public: pub, private: priv, alg: got}
	return handle, der, nil
}

// requireGeneratedCustodyLocked refuses to adopt a pre-existing private key
// that is not what this module generates: sensitive, non-extractable, created
// on the token (CKA_LOCAL) and usable for signing. The object id is derived from
// the operation id alone, so without this check an object planted under that id
// would be adopted as an HSM-custodied key (N0203).
func (s *moduleSession) requireGeneratedCustodyLocked(handle string, priv p11.ObjectHandle) error {
	want := []struct {
		attr uint
		name string
		val  bool
	}{
		{p11.CKA_SENSITIVE, "sensitive", true}, {p11.CKA_EXTRACTABLE, "extractable", false},
		{p11.CKA_LOCAL, "generated on the token", true}, {p11.CKA_SIGN, "usable for signing", true},
	}
	template := make([]*p11.Attribute, len(want))
	for i, w := range want {
		template[i] = p11.NewAttribute(w.attr, nil)
	}
	got, err := s.ctx.GetAttributeValue(s.session, priv, template)
	if err != nil || len(got) != len(want) {
		return fmt.Errorf("pkcs11: cannot read the custody attributes of operation object %q", handle)
	}
	for i, w := range want {
		if got[i].Type != w.attr || len(got[i].Value) != 1 || (got[i].Value[0] != 0) != w.val {
			return fmt.Errorf("pkcs11: operation object %q is not a token-generated %s key (attribute %s)", handle, "signing", w.name)
		}
	}
	return nil
}

// publicKeyLocked reads a public object's key type and its PKIX DER: an RSA
// key from its modulus and exponent, an EC key (P9-L3) from its curve
// parameters and point.
func (s *moduleSession) publicKeyLocked(pub p11.ObjectHandle) ([]byte, crypto.Algorithm, error) {
	attrs, err := s.ctx.GetAttributeValue(s.session, pub, []*p11.Attribute{p11.NewAttribute(p11.CKA_KEY_TYPE, nil)})
	if err != nil || len(attrs) != 1 {
		return nil, "", fmt.Errorf("pkcs11: read the public key's type: %w", err)
	}
	switch keyTypeOf(attrs[0].Value) {
	case p11.CKK_RSA:
		der, err := s.publicDERLocked(pub)
		return der, crypto.RSA2048, err
	case p11.CKK_EC:
		attrs, err := s.ctx.GetAttributeValue(s.session, pub, []*p11.Attribute{
			p11.NewAttribute(p11.CKA_EC_PARAMS, nil),
			p11.NewAttribute(p11.CKA_EC_POINT, nil),
		})
		if err != nil {
			return nil, "", fmt.Errorf("pkcs11: read EC public key attributes: %w", err)
		}
		var params, point []byte
		for _, attr := range attrs {
			switch attr.Type {
			case p11.CKA_EC_PARAMS:
				params = bytes.Clone(attr.Value)
			case p11.CKA_EC_POINT:
				point = bytes.Clone(attr.Value)
			}
		}
		return crypto.ECDSAPublicKeyDERFromPKCS11(params, point)
	case ckkMLDSA:
		attrs, err := s.ctx.GetAttributeValue(s.session, pub, []*p11.Attribute{
			p11.NewAttribute(ckaParameterSet, nil),
			p11.NewAttribute(p11.CKA_VALUE, nil),
		})
		if err != nil || len(attrs) != 2 {
			return nil, "", fmt.Errorf("pkcs11: read ML-DSA public key attributes: %w", err)
		}
		var alg crypto.Algorithm
		var value []byte
		for _, attr := range attrs {
			switch attr.Type {
			case ckaParameterSet:
				alg = mldsaAlgorithm(keyTypeOf(attr.Value))
			case p11.CKA_VALUE:
				value = bytes.Clone(attr.Value)
			}
		}
		if alg == "" {
			return nil, "", errors.New("pkcs11: the token's ML-DSA key names no known parameter set")
		}
		// trstctl holds an ML-DSA public key as its FIPS 204 bytes.
		if err := crypto.CheckMLDSAPublicKey(crypto.PublicKey{Algorithm: alg, DER: value}); err != nil {
			return nil, "", fmt.Errorf("pkcs11: %w", err)
		}
		return value, alg, nil
	default:
		return nil, "", errors.New("pkcs11: the token key is neither RSA, EC nor ML-DSA")
	}
}

// PKCS #11 3.2 numbers for ML-DSA. The Go binding this build links predates
// 3.2 and names none of them; the binding passes any mechanism or attribute
// number through to the token unchanged.
const (
	ckkMLDSA           = 0x0000004a
	ckmMLDSAKeyPairGen = 0x0000001c
	ckmMLDSA           = 0x0000001d
	ckaParameterSet    = 0x0000061d
)

// mldsaParameterSet is the CKP_ML_DSA_* value of an ML-DSA algorithm.
func mldsaParameterSet(alg crypto.Algorithm) (uint, bool) {
	switch set, _ := crypto.MLDSAParameterSet(alg); set {
	case 44:
		return 1, true
	case 65:
		return 2, true
	case 87:
		return 3, true
	default:
		return 0, false
	}
}

func mldsaAlgorithm(parameterSet uint) crypto.Algorithm {
	switch parameterSet {
	case 1:
		return crypto.Algorithm("ML-DSA-44")
	case 2:
		return crypto.Algorithm("ML-DSA-65")
	case 3:
		return crypto.Algorithm("ML-DSA-87")
	default:
		return ""
	}
}

// keyTypeOf reads a CK_KEY_TYPE attribute value (a CK_ULONG in host order).
func keyTypeOf(value []byte) uint {
	var v uint64
	switch len(value) {
	case 8:
		v = binary.NativeEndian.Uint64(value)
	case 4:
		v = uint64(binary.NativeEndian.Uint32(value))
	default:
		return ^uint(0)
	}
	return uint(v)
}

func (s *moduleSession) publicDERLocked(pub p11.ObjectHandle) ([]byte, error) {
	attrs, err := s.ctx.GetAttributeValue(s.session, pub, []*p11.Attribute{
		p11.NewAttribute(p11.CKA_MODULUS, nil),
		p11.NewAttribute(p11.CKA_PUBLIC_EXPONENT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11: read RSA public key attributes: %w", err)
	}
	modulus, exponent, err := rsaPublicComponents(attrs)
	if err != nil {
		return nil, err
	}
	der, err := crypto.RSAPublicKeyDERFromComponents(modulus, exponent)
	if err != nil {
		return nil, err
	}
	return der, nil
}

func rsaPublicComponents(attrs []*p11.Attribute) ([]byte, []byte, error) {
	var modulus, exponent []byte
	for _, attr := range attrs {
		switch attr.Type {
		case p11.CKA_MODULUS:
			modulus = bytes.Clone(attr.Value)
		case p11.CKA_PUBLIC_EXPONENT:
			exponent = bytes.Clone(attr.Value)
		}
	}
	if len(modulus) == 0 || len(exponent) == 0 {
		return nil, nil, errors.New("pkcs11: token did not return complete RSA public key attributes")
	}
	return modulus, exponent, nil
}

func (s *moduleSession) SignDigest(handle string, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	requested := opts.Hash
	if opts.Hash == "" {
		opts.Hash = crypto.SHA256
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("pkcs11: session is closed")
	}
	pair, err := s.findPairLocked(handle)
	if err != nil {
		return nil, err
	}
	if pair.revoked {
		return nil, fmt.Errorf("pkcs11: object handle %q is revoked", handle)
	}
	if pair.zeroized {
		return nil, fmt.Errorf("pkcs11: object handle %q is zeroized", handle)
	}
	if _, ok := mldsaParameterSet(pair.alg); ok {
		// ML-DSA signs the whole message, not a digest of it: the caller says
		// so with crypto.HashNone. CKM_ML_DSA with no parameter is the pure
		// form with an empty context, hedged if the token prefers it.
		if requested != crypto.HashNone {
			return nil, fmt.Errorf("pkcs11: %s signs the whole message; hash %q is refused", pair.alg, requested)
		}
		if opts.RSAPadding != "" && opts.RSAPadding != crypto.RSAPKCS1v15 {
			return nil, fmt.Errorf("pkcs11: %s takes no RSA padding (%q)", pair.alg, opts.RSAPadding)
		}
		if err := s.ctx.SignInit(s.session, []*p11.Mechanism{p11.NewMechanism(ckmMLDSA, nil)}, pair.private); err != nil {
			return nil, fmt.Errorf("pkcs11: sign init: %w", err)
		}
		sig, err := s.ctx.Sign(s.session, digest)
		if err != nil {
			return nil, fmt.Errorf("pkcs11: sign message: %w", err)
		}
		return sig, nil
	}
	if requested == crypto.HashNone {
		return nil, fmt.Errorf("pkcs11: a %s key signs a digest, not a whole message", pair.alg)
	}
	if crypto.IsPKCS11ECAlgorithm(pair.alg) {
		// P9-L3: CKM_ECDSA signs the host-computed digest as it is and
		// returns r||s, which trstctl stores and verifies as ASN.1. The
		// signer's wire carries PKCS #1 v1.5 as its default padding, which
		// an EC key ignores; asking for PSS is refused.
		if opts.RSAPadding == crypto.RSAPSS {
			return nil, fmt.Errorf("pkcs11: an EC key takes no RSA padding (%q)", opts.RSAPadding)
		}
		if err := s.ctx.SignInit(s.session, []*p11.Mechanism{p11.NewMechanism(p11.CKM_ECDSA, nil)}, pair.private); err != nil {
			return nil, fmt.Errorf("pkcs11: sign init: %w", err)
		}
		raw, err := s.ctx.Sign(s.session, digest)
		if err != nil {
			return nil, fmt.Errorf("pkcs11: sign digest: %w", err)
		}
		return crypto.ECDSASignatureDERFromRaw(raw, pair.alg)
	}
	if opts.RSAPadding != "" && opts.RSAPadding != crypto.RSAPKCS1v15 {
		return nil, fmt.Errorf("pkcs11: unsupported RSA padding %q", opts.RSAPadding)
	}
	digestInfo, err := rsaDigestInfo(opts.Hash, digest)
	if err != nil {
		return nil, err
	}
	if err := s.ctx.SignInit(s.session, []*p11.Mechanism{p11.NewMechanism(p11.CKM_RSA_PKCS, nil)}, pair.private); err != nil {
		return nil, fmt.Errorf("pkcs11: sign init: %w", err)
	}
	sig, err := s.ctx.Sign(s.session, digestInfo)
	if err != nil {
		return nil, fmt.Errorf("pkcs11: sign digest: %w", err)
	}
	return sig, nil
}

func (s *moduleSession) RevokeKey(handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("pkcs11: session is closed")
	}
	keyID, err := decodeObjectHandle(handle)
	if err != nil {
		return err
	}
	pub, priv, err := s.findObjectsByIDLocked(handle, keyID)
	if err != nil {
		return err
	}
	if priv == 0 {
		// An absent private object cannot sign. This is the reconciled revoke
		// state even when a prior response was lost after deletion.
		delete(s.handles, handle)
		return nil
	}
	if err := s.ctx.SetAttributeValue(s.session, priv, []*p11.Attribute{
		p11.NewAttribute(p11.CKA_SIGN, false),
	}); err != nil {
		return fmt.Errorf("pkcs11: disable signing for %q: %w", handle, err)
	}
	attrs, err := s.ctx.GetAttributeValue(s.session, priv, []*p11.Attribute{p11.NewAttribute(p11.CKA_SIGN, nil)})
	if err != nil {
		return fmt.Errorf("pkcs11: read back disabled signing for %q: %w", handle, err)
	}
	if len(attrs) != 1 || len(attrs[0].Value) == 0 || attrs[0].Value[0] != 0 {
		return fmt.Errorf("pkcs11: token did not confirm disabled signing for %q", handle)
	}
	s.handles[handle] = objectPair{public: pub, private: priv, revoked: true}
	return nil
}

func (s *moduleSession) RevokeKeyForOperation(operationID, handle string) error {
	if operationID == "" || len(operationID) > 256 {
		return fmt.Errorf("pkcs11: durable operation id is required and must be at most 256 bytes")
	}
	return s.RevokeKey(handle)
}

func (s *moduleSession) ZeroizeKey(handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("pkcs11: session is closed")
	}
	keyID, err := decodeObjectHandle(handle)
	if err != nil {
		return err
	}
	pub, priv, err := s.findObjectsByIDLocked(handle, keyID)
	if err != nil {
		return err
	}
	for _, obj := range []p11.ObjectHandle{priv, pub} {
		if obj == 0 {
			continue
		}
		if err := s.ctx.DestroyObject(s.session, obj); err != nil && !isPKCS11Error(err, p11.CKR_OBJECT_HANDLE_INVALID) {
			return fmt.Errorf("pkcs11: destroy object for %q: %w", handle, err)
		}
	}
	delete(s.handles, handle)
	pub, priv, err = s.findObjectsByIDLocked(handle, keyID)
	if err != nil {
		return fmt.Errorf("pkcs11: verify zeroized object %q: %w", handle, err)
	}
	if pub != 0 || priv != 0 {
		return fmt.Errorf("pkcs11: token did not confirm object %q was zeroized", handle)
	}
	return nil
}

func (s *moduleSession) ZeroizeKeyForOperation(operationID, handle string) error {
	if operationID == "" || len(operationID) > 256 {
		return fmt.Errorf("pkcs11: durable operation id is required and must be at most 256 bytes")
	}
	return s.ZeroizeKey(handle)
}

// findPairLocked resolves a provider-stable CKA_ID on demand. PKCS#11 object
// handles are session-local numbers, so persisting those numbers (or only an
// in-memory map) makes every managed key disappear after a signer restart. The
// public handle exposed to the control plane is instead the hex CKA_ID; a fresh
// signer session re-discovers both token objects from that id.
func (s *moduleSession) findPairLocked(handle string) (objectPair, error) {
	keyID, err := decodeObjectHandle(handle)
	if err != nil {
		return objectPair{}, err
	}
	pub, priv, err := s.findObjectsByIDLocked(handle, keyID)
	if err != nil {
		return objectPair{}, err
	}
	if pub == 0 || priv == 0 {
		return objectPair{}, fmt.Errorf("pkcs11: object handle %q does not resolve to a complete token key pair", handle)
	}
	if cached, ok := s.handles[handle]; ok && cached.public == pub && cached.private == priv && cached.alg != "" {
		return cached, nil
	}
	_, alg, err := s.publicKeyLocked(pub)
	if err != nil {
		return objectPair{}, err
	}
	pair := objectPair{public: pub, private: priv, alg: alg}
	s.handles[handle] = pair
	return pair, nil
}

func decodeObjectHandle(handle string) ([]byte, error) {
	keyID, err := hex.DecodeString(handle)
	if err != nil || len(keyID) == 0 {
		return nil, fmt.Errorf("pkcs11: invalid object handle %q", handle)
	}
	return keyID, nil
}

func (s *moduleSession) findObjectsByIDLocked(handle string, keyID []byte) (p11.ObjectHandle, p11.ObjectHandle, error) {
	find := func(class uint) (p11.ObjectHandle, error) {
		if err := s.ctx.FindObjectsInit(s.session, []*p11.Attribute{
			p11.NewAttribute(p11.CKA_TOKEN, true),
			p11.NewAttribute(p11.CKA_CLASS, class),
			p11.NewAttribute(p11.CKA_ID, keyID),
		}); err != nil {
			return 0, err
		}
		objects, _, findErr := s.ctx.FindObjects(s.session, 2)
		finalErr := s.ctx.FindObjectsFinal(s.session)
		if findErr != nil {
			return 0, findErr
		}
		if finalErr != nil {
			return 0, finalErr
		}
		if len(objects) > 1 {
			return 0, fmt.Errorf("pkcs11: object handle %q resolved to %d token objects", handle, len(objects))
		}
		if len(objects) == 0 {
			return 0, nil
		}
		return objects[0], nil
	}
	pub, err := find(p11.CKO_PUBLIC_KEY)
	if err != nil {
		return 0, 0, fmt.Errorf("pkcs11: resolve public object %q: %w", handle, err)
	}
	priv, err := find(p11.CKO_PRIVATE_KEY)
	if err != nil {
		return 0, 0, fmt.Errorf("pkcs11: resolve private object %q: %w", handle, err)
	}
	return pub, priv, nil
}

func rsaDigestInfo(hash crypto.Hash, digest []byte) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	var wantLen int
	switch hash {
	case "", crypto.SHA256:
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
		wantLen = 32
	case crypto.SHA384:
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
		wantLen = 48
	case crypto.SHA512:
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
		wantLen = 64
	default:
		return nil, fmt.Errorf("pkcs11: unsupported hash %q", hash)
	}
	if len(digest) != wantLen {
		return nil, fmt.Errorf("pkcs11: %s digest length %d, want %d", hash, len(digest), wantLen)
	}
	return asn1.Marshal(struct {
		Algorithm pkixAlgorithmIdentifier
		Digest    []byte
	}{
		Algorithm: pkixAlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{Tag: 5}},
		Digest:    digest,
	})
}

type pkixAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// Close ends this session. The token's login and the module's initialization
// are process-wide, so they end only with the last session that uses them.
func (s *moduleSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	sharedModules.Lock()
	defer sharedModules.Unlock()
	var err error
	s.module.slots[s.slot]--
	if s.module.slots[s.slot] == 0 {
		delete(s.module.slots, s.slot)
		if logoutErr := s.ctx.Logout(s.session); logoutErr != nil && !isPKCS11Error(logoutErr, p11.CKR_USER_NOT_LOGGED_IN) {
			err = errors.Join(err, fmt.Errorf("pkcs11: logout: %w", logoutErr))
		}
	}
	if closeErr := s.ctx.CloseSession(s.session); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("pkcs11: close session: %w", closeErr))
	}
	s.module.sessions--
	if s.module.sessions == 0 {
		delete(sharedModules.byPath, s.path)
		if finalizeErr := s.ctx.Finalize(); finalizeErr != nil {
			err = errors.Join(err, fmt.Errorf("pkcs11: finalize module: %w", finalizeErr))
		}
		s.ctx.Destroy()
	}
	s.handles = nil
	return err
}
