// SPDX-License-Identifier: BUSL-1.1

package jose

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"

	"golang.org/x/crypto/pbkdf2"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// maxPBES2Iterations bounds the work one key file can ask for.
const maxPBES2Iterations = 2_000_000

// TokenKey signs the one-time tokens that a CA accepts from the holder of a
// provisioner key. The algorithm follows the key.
type TokenKey struct {
	kid    string
	signer *boundarycrypto.LockedSigner
	// seed and hmac hold the two kinds of key that are not a digest signer.
	seed []byte
	hmac []byte
}

// LoadTokenKey reads a token signing key: a private key as PEM or as a JWK, or
// a password-encrypted JWK (a JWE with PBES2, as a CA publishes it). Any other
// bytes are a shared HS256 secret, used as they are and without a key ID.
// password is needed only for an encrypted key.
func LoadTokenKey(material, password []byte) (*TokenKey, error) {
	trimmed := bytes.TrimSpace(material)
	switch {
	case len(trimmed) == 0:
		return nil, errors.New("jose: the signing key is empty")
	case bytes.HasPrefix(trimmed, []byte("-----BEGIN ")):
		return tokenKeyFromPEM(trimmed)
	case trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"ciphertext"`)):
		return tokenKeyFromJWEDocument(trimmed, password)
	case trimmed[0] == '{':
		return tokenKeyFromJWK(trimmed)
	case bytes.HasPrefix(trimmed, []byte("eyJ")) && bytes.Count(trimmed, []byte(".")) == 4:
		parts := bytes.Split(trimmed, []byte("."))
		return tokenKeyFromJWE(parts, password)
	default:
		return &TokenKey{hmac: append([]byte(nil), material...)}, nil
	}
}

// KeyID is the "kid" the token names the key by.
func (k *TokenKey) KeyID() string { return k.kid }

// Algorithm is the JWS algorithm the key signs with.
func (k *TokenKey) Algorithm() string {
	if k.seed != nil {
		return "EdDSA"
	}
	if k.signer == nil {
		return "HS256"
	}
	switch k.signer.Algorithm() {
	case boundarycrypto.ECDSAP256:
		return "ES256"
	case boundarycrypto.ECDSAP384:
		return "ES384"
	case boundarycrypto.ECDSAP521:
		return "ES512"
	default:
		return "RS256"
	}
}

// Sign returns claims as a compact JWS in a buffer that the caller wipes.
func (k *TokenKey) Sign(claims []byte) ([]byte, error) {
	if k.signer != nil {
		return boundarycrypto.SignJWTBytes(k.signer, k.kid, json.RawMessage(claims))
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid,omitempty"`
		Typ string `json:"typ"`
	}{k.Algorithm(), k.kid, "JWT"})
	if err != nil {
		return nil, err
	}
	input := b64.AppendEncode(nil, header)
	input = append(input, '.')
	input = b64.AppendEncode(input, claims)
	var signature []byte
	if k.seed != nil {
		private := ed25519.NewKeyFromSeed(k.seed)
		signature = ed25519.Sign(private, input)
		secret.Wipe(private)
	} else {
		mac := hmac.New(sha256.New, k.hmac)
		_, _ = mac.Write(input)
		signature = mac.Sum(nil)
	}
	defer secret.Wipe(signature)
	input = append(input, '.')
	return b64.AppendEncode(input, signature), nil
}

// Destroy erases the key.
func (k *TokenKey) Destroy() {
	if k == nil {
		return
	}
	secret.Wipe(k.hmac)
	secret.Wipe(k.seed)
	if k.signer != nil {
		k.signer.Destroy()
	}
}

func tokenKeyFromPEM(data []byte) (*TokenKey, error) {
	unusable := errors.New("jose: the PEM signing key must be one unencrypted EC, RSA or Ed25519 private key; " +
		"for an encrypted key, give the CA's encrypted key (JWE) and its password")
	// "step crypto" writes an EC parameters block before the key.
	block, rest := pem.Decode(data)
	if block != nil && block.Type == "EC PARAMETERS" {
		block, rest = pem.Decode(rest)
	}
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, unusable
	}
	defer secret.Wipe(block.Bytes)
	parsed, err := parsePEMPrivateKey(block)
	if err != nil {
		return nil, unusable
	}
	return lockTokenKey(parsed, "")
}

func parsePEMPrivateKey(block *pem.Block) (any, error) {
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	}
}

// lockTokenKey moves a parsed private key into locked memory. An empty kid
// becomes the key's RFC 7638 thumbprint, which is how a CA names a key that
// carries no name of its own.
func lockTokenKey(private any, kid string) (*TokenKey, error) {
	if key, ok := private.(ed25519.PrivateKey); ok {
		defer secret.Wipe(key)
		if kid == "" {
			spki, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				return nil, errors.New("jose: unreadable public key")
			}
			if kid, err = publicKeyThumbprint(spki); err != nil {
				return nil, err
			}
		}
		return &TokenKey{kid: kid, seed: key.Seed()}, nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, errors.New("jose: unsupported private key")
	}
	defer secret.Wipe(der)
	signer, err := boundarycrypto.LockedKeyFromPKCS8(der)
	if err != nil {
		return nil, errors.New("jose: unsupported private key")
	}
	if kid == "" {
		kid, err = publicKeyThumbprint(signer.Public().DER)
		if err != nil {
			signer.Destroy()
			return nil, err
		}
	}
	return &TokenKey{kid: kid, signer: signer}, nil
}

// publicKeyThumbprint is the RFC 7638 SHA-256 thumbprint of a public key.
func publicKeyThumbprint(spki []byte) (string, error) {
	public, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return "", errors.New("jose: unreadable public key")
	}
	var members string
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			return "", errors.New("jose: unreadable public key")
		}
		size := (len(point) - 1) / 2
		members = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, key.Curve.Params().Name,
			b64.EncodeToString(point[1:1+size]), b64.EncodeToString(point[1+size:]))
	case *rsa.PublicKey:
		members = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`,
			b64.EncodeToString(big.NewInt(int64(key.E)).Bytes()), b64.EncodeToString(key.N.Bytes()))
	case ed25519.PublicKey:
		members = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, b64.EncodeToString(key))
	default:
		return "", errors.New("jose: unsupported public key")
	}
	sum := sha256.Sum256([]byte(members))
	return b64.EncodeToString(sum[:]), nil
}

// jwkSecret is a private JWK member, kept as bytes so that it can be erased. Its
// base64url text never needs a JSON escape.
type jwkSecret []byte

// UnmarshalJSON copies the text between the quotes without making a Go string.
func (m *jwkSecret) UnmarshalJSON(src []byte) error {
	if string(src) == "null" {
		return nil
	}
	if len(src) < 2 || src[0] != '"' || src[len(src)-1] != '"' || bytes.IndexByte(src, '\\') >= 0 {
		return errors.New("jose: a JWK member is not a base64url string")
	}
	*m = append(jwkSecret(nil), src[1:len(src)-1]...)
	return nil
}

type privateJWK struct {
	Kty string    `json:"kty"`
	Kid string    `json:"kid"`
	Crv string    `json:"crv"`
	N   string    `json:"n"`
	E   string    `json:"e"`
	X   string    `json:"x"`
	D   jwkSecret `json:"d"`
	P   jwkSecret `json:"p"`
	Q   jwkSecret `json:"q"`
	K   jwkSecret `json:"k"`
}

func (k *privateJWK) wipe() {
	for _, member := range [][]byte{k.D, k.P, k.Q, k.K} {
		secret.Wipe(member)
	}
}

func decodeMember(encoded []byte) ([]byte, error) {
	out := make([]byte, b64.DecodedLen(len(encoded)))
	n, err := b64.Decode(out, encoded)
	if err != nil || n == 0 {
		secret.Wipe(out)
		return nil, errors.New("jose: the JWK has a missing or malformed member")
	}
	return out[:n], nil
}

func decodeInt(encoded []byte) (*big.Int, error) {
	raw, err := decodeMember(encoded)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(raw)
	return new(big.Int).SetBytes(raw), nil
}

func tokenKeyFromJWK(data []byte) (*TokenKey, error) {
	var jwk privateJWK
	if err := json.Unmarshal(data, &jwk); err != nil {
		return nil, errors.New("jose: the signing key is not a JWK")
	}
	defer jwk.wipe()
	switch jwk.Kty {
	case "oct":
		raw, err := decodeMember(jwk.K)
		if err != nil {
			return nil, err
		}
		return &TokenKey{kid: jwk.Kid, hmac: raw}, nil
	case "EC":
		return ecTokenKey(&jwk)
	case "OKP":
		seed, err := decodeMember(jwk.D)
		if err != nil {
			return nil, err
		}
		defer secret.Wipe(seed)
		if jwk.Crv != "Ed25519" || len(seed) != ed25519.SeedSize {
			return nil, errors.New("jose: only Ed25519 is supported for an OKP key")
		}
		private := ed25519.NewKeyFromSeed(seed)
		defer secret.Wipe(private)
		return lockTokenKey(private, jwk.Kid)
	case "RSA":
		return rsaTokenKey(&jwk)
	default:
		return nil, errors.New("jose: the JWK is not an EC, RSA, Ed25519 or oct private key")
	}
}

func ecTokenKey(jwk *privateJWK) (*TokenKey, error) {
	curve, ok := ecCurveByName(jwk.Crv)
	if !ok {
		return nil, errors.New("jose: unsupported EC curve")
	}
	raw, err := decodeMember(jwk.D)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(raw)
	// The private scalar at the curve's fixed width, whatever width it was
	// written at.
	size := (curve.Params().N.BitLen() + 7) / 8
	scalar := bytes.TrimLeft(raw, "\x00")
	if len(scalar) > size {
		return nil, errors.New("jose: the EC private key does not fit its curve")
	}
	fixed := make([]byte, size)
	defer secret.Wipe(fixed)
	copy(fixed[size-len(scalar):], scalar)
	private, err := ecdsa.ParseRawPrivateKey(curve, fixed)
	if err != nil {
		return nil, errors.New("jose: the EC private key is not valid for its curve")
	}
	return lockTokenKey(private, jwk.Kid)
}

func rsaTokenKey(jwk *privateJWK) (*TokenKey, error) {
	values := make([]*big.Int, 0, 5)
	for _, member := range [][]byte{[]byte(jwk.N), []byte(jwk.E), jwk.D, jwk.P, jwk.Q} {
		value, err := decodeInt(member)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if !values[1].IsInt64() || values[1].Int64() > 1<<31 {
		return nil, errors.New("jose: unsupported RSA exponent")
	}
	private := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: values[0], E: int(values[1].Int64())},
		D:         values[2], Primes: []*big.Int{values[3], values[4]},
	}
	if err := private.Validate(); err != nil {
		return nil, errors.New("jose: the RSA private key is inconsistent")
	}
	private.Precompute()
	return lockTokenKey(private, jwk.Kid)
}

func tokenKeyFromJWEDocument(data, password []byte) (*TokenKey, error) {
	var doc struct {
		Protected    string `json:"protected"`
		EncryptedKey string `json:"encrypted_key"`
		IV           string `json:"iv"`
		Ciphertext   string `json:"ciphertext"`
		Tag          string `json:"tag"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("jose: the encrypted key is not a JWE")
	}
	return tokenKeyFromJWE([][]byte{[]byte(doc.Protected), []byte(doc.EncryptedKey), []byte(doc.IV),
		[]byte(doc.Ciphertext), []byte(doc.Tag)}, password)
}

// tokenKeyFromJWE opens an RFC 7516 JWE whose content key is wrapped under a
// password (RFC 7518 §4.8) and reads the JWK inside it.
func tokenKeyFromJWE(parts [][]byte, password []byte) (*TokenKey, error) {
	if len(password) == 0 {
		return nil, errors.New("jose: the key is encrypted; give its password as a second reference")
	}
	decoded := make([][]byte, len(parts))
	for i := range parts {
		raw, err := decodeMember(parts[i])
		if err != nil {
			return nil, errors.New("jose: the encrypted key is not a well-formed JWE")
		}
		decoded[i] = raw
	}
	var header struct {
		Alg string `json:"alg"`
		Enc string `json:"enc"`
		P2S string `json:"p2s"`
		P2C int    `json:"p2c"`
	}
	if err := json.Unmarshal(decoded[0], &header); err != nil {
		return nil, errors.New("jose: the encrypted key has an unreadable header")
	}
	var (
		newHash func() hash.Hash
		kekLen  int
	)
	switch header.Alg {
	case "PBES2-HS256+A128KW":
		newHash, kekLen = sha256.New, 16
	case "PBES2-HS384+A192KW":
		newHash, kekLen = sha512.New384, 24
	case "PBES2-HS512+A256KW":
		newHash, kekLen = sha512.New, 32
	default:
		return nil, fmt.Errorf("jose: unsupported key encryption %q (want PBES2)", header.Alg)
	}
	if header.Enc != "A128GCM" && header.Enc != "A192GCM" && header.Enc != "A256GCM" {
		return nil, fmt.Errorf("jose: unsupported content encryption %q (want AES-GCM)", header.Enc)
	}
	salt, err := b64.DecodeString(header.P2S)
	if err != nil || len(salt) < 8 || header.P2C < 1 || header.P2C > maxPBES2Iterations {
		return nil, errors.New("jose: the encrypted key has unusable PBES2 parameters")
	}
	salted := append(append([]byte(header.Alg), 0), salt...)
	kek := pbkdf2.Key(password, salted, header.P2C, kekLen, newHash)
	defer secret.Wipe(kek)
	cek, err := aesKeyUnwrap(kek, decoded[1])
	if err != nil {
		return nil, errors.New("jose: the password does not open the encrypted key")
	}
	defer secret.Wipe(cek)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, errors.New("jose: the encrypted key has a malformed content key")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(decoded[2]) != aead.NonceSize() {
		return nil, errors.New("jose: the encrypted key has a malformed nonce")
	}
	plain, err := aead.Open(nil, decoded[2], append(decoded[3], decoded[4]...), parts[0])
	if err != nil {
		return nil, errors.New("jose: the encrypted key does not authenticate")
	}
	defer secret.Wipe(plain)
	return tokenKeyFromJWK(plain)
}

// aesKeyUnwrap is RFC 3394.
func aesKeyUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, errors.New("jose: wrapped key has the wrong length")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(wrapped)/8 - 1
	var a [8]byte
	copy(a[:], wrapped[:8])
	out := append([]byte(nil), wrapped[8:]...)
	var buf [16]byte
	defer secret.Wipe(buf[:])
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			var t [8]byte
			binary.BigEndian.PutUint64(t[:], uint64(n*j+i)) // #nosec G115 -- n counts the eight-byte blocks of one key and j is at most 5 (CWE-190)
			for x := range a {
				buf[x] = a[x] ^ t[x]
			}
			copy(buf[8:], out[(i-1)*8:i*8])
			block.Decrypt(buf[:], buf[:])
			copy(a[:], buf[:8])
			copy(out[(i-1)*8:i*8], buf[8:])
		}
	}
	for _, b := range a {
		if b != 0xA6 {
			secret.Wipe(out)
			return nil, errors.New("jose: key unwrap failed its integrity check")
		}
	}
	return out, nil
}
