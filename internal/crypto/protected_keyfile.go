// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A private key that travels to a device in a file is protected by a passphrase
// that exists for that one transfer (PKCS #8 EncryptedPrivateKeyInfo with
// PBES2, PBKDF2-HMAC-SHA256 and AES-256-CBC, which OpenSSL and network devices
// read).

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

const (
	pemEncryptedPrivateKey = "ENCRYPTED PRIVATE KEY"
	// The passphrase carries about 178 bits of chance, so the derivation does
	// not have to slow a guess down.
	keyFileIterations = 10000
	maxKeyIterations  = 1 << 20
	// Thirty characters stays under the length limits that devices put on a
	// passphrase field.
	transferPassphraseLength = 30
	transferAlphabet         = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	PRF        pkix.AlgorithmIdentifier
}

type pbes2Params struct {
	KDF    pbkdf2Algorithm
	Scheme cbcAlgorithm
}

type pbkdf2Algorithm struct {
	Algorithm asn1.ObjectIdentifier
	Params    pbkdf2Params
}

type cbcAlgorithm struct {
	Algorithm asn1.ObjectIdentifier
	IV        []byte
}

type encryptedPrivateKeyInfo struct {
	Algorithm struct {
		Algorithm asn1.ObjectIdentifier
		Params    pbes2Params
	}
	Data []byte
}

// NewTransferPassphrase returns a passphrase for one transfer of a key file.
// The caller wipes it.
func NewTransferPassphrase() ([]byte, error) {
	out := make([]byte, 0, transferPassphraseLength)
	var random [64]byte
	defer secret.Wipe(random[:])
	// Bytes above the largest multiple of the alphabet are drawn again, so that
	// every character is as likely as every other.
	limit := byte(256 - 256%len(transferAlphabet))
	for len(out) < transferPassphraseLength {
		if _, err := rand.Read(random[:]); err != nil {
			secret.Wipe(out)
			return nil, fmt.Errorf("crypto: random passphrase: %w", err)
		}
		for _, b := range random {
			if b < limit && len(out) < transferPassphraseLength {
				out = append(out, transferAlphabet[int(b)%len(transferAlphabet)])
			}
		}
	}
	return out, nil
}

// EncryptPrivateKeyPEM returns keyPEM (one unencrypted private key) as an
// "ENCRYPTED PRIVATE KEY" block that passphrase opens.
func EncryptPrivateKeyPEM(keyPEM, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("crypto: a key file needs a passphrase")
	}
	der, err := pkcs8FromKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(der)
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("crypto: random salt: %w", err)
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("crypto: random initialization vector: %w", err)
	}
	key := pbkdf2.Key(passphrase, salt, keyFileIterations, 32, sha256.New)
	defer secret.Wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: cipher: %w", err)
	}
	pad := aes.BlockSize - len(der)%aes.BlockSize
	plain := make([]byte, len(der)+pad)
	defer secret.Wipe(plain)
	copy(plain, der)
	for i := len(der); i < len(plain); i++ {
		plain[i] = byte(pad)
	}
	info := encryptedPrivateKeyInfo{Data: make([]byte, len(plain))}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(info.Data, plain)
	info.Algorithm.Algorithm = oidPBES2
	info.Algorithm.Params = pbes2Params{
		KDF: pbkdf2Algorithm{Algorithm: oidPBKDF2, Params: pbkdf2Params{
			Salt: salt, Iterations: keyFileIterations,
			PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue},
		}},
		Scheme: cbcAlgorithm{Algorithm: oidAES256CBC, IV: iv},
	}
	encoded, err := asn1.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("crypto: encode the protected key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemEncryptedPrivateKey, Bytes: encoded}), nil
}

// DecryptPrivateKeyPEM opens an "ENCRYPTED PRIVATE KEY" block of the form
// EncryptPrivateKeyPEM writes. The caller wipes the result. Device doubles use
// it to take a key file the way a device does.
func DecryptPrivateKeyPEM(data, passphrase []byte) ([]byte, error) {
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != pemEncryptedPrivateKey || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("crypto: not one protected private key")
	}
	var info encryptedPrivateKeyInfo
	if tail, err := asn1.Unmarshal(block.Bytes, &info); err != nil || len(tail) != 0 {
		return nil, errors.New("crypto: the protected key does not parse")
	}
	params := info.Algorithm.Params
	if !info.Algorithm.Algorithm.Equal(oidPBES2) || !params.KDF.Algorithm.Equal(oidPBKDF2) ||
		!params.KDF.Params.PRF.Algorithm.Equal(oidHMACWithSHA256) || !params.Scheme.Algorithm.Equal(oidAES256CBC) ||
		params.KDF.Params.Iterations < 1 || params.KDF.Params.Iterations > maxKeyIterations ||
		len(params.Scheme.IV) != aes.BlockSize || len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, errors.New("crypto: the protected key uses a form that is not read here")
	}
	key := pbkdf2.Key(passphrase, params.KDF.Params.Salt, params.KDF.Params.Iterations, 32, sha256.New)
	defer secret.Wipe(key)
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: cipher: %w", err)
	}
	plain := make([]byte, len(info.Data))
	defer secret.Wipe(plain)
	cipher.NewCBCDecrypter(c, params.Scheme.IV).CryptBlocks(plain, info.Data)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize || !bytes.Equal(plain[len(plain)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("crypto: the passphrase does not open this key")
	}
	der := plain[:len(plain)-pad]
	if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
		return nil, errors.New("crypto: the passphrase does not open this key")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PrivateKeyMatchesCertificate reports whether the key in keyPEM is the one the
// first certificate in certPEM certifies.
func PrivateKeyMatchesCertificate(keyPEM, certPEM []byte) error {
	leaf, _ := pem.Decode(certPEM)
	if leaf == nil || leaf.Type != "CERTIFICATE" {
		return errors.New("crypto: no certificate to match the key with")
	}
	cert, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		return errors.New("crypto: the certificate does not parse")
	}
	der, err := pkcs8FromKeyPEM(keyPEM)
	if err != nil {
		return err
	}
	defer secret.Wipe(der)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return errors.New("crypto: the private key does not parse")
	}
	defer wipeStdlibKey(parsed)
	signer, ok := parsed.(interface{ Public() stdcrypto.PublicKey })
	if !ok {
		return errors.New("crypto: the private key cannot sign")
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, cert.RawSubjectPublicKeyInfo) {
		return errors.New("crypto: the private key does not belong to the certificate")
	}
	return nil
}

// pkcs8FromKeyPEM returns the PKCS #8 form of one unencrypted private key. The
// caller wipes it.
func pkcs8FromKeyPEM(keyPEM []byte) ([]byte, error) {
	block, rest := pem.Decode(bytes.TrimSpace(keyPEM))
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("crypto: the private key is not one unencrypted PEM block")
	}
	var parsed any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		return block.Bytes, nil
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		err = errors.New("unsupported")
	}
	defer secret.Wipe(block.Bytes)
	if err != nil {
		return nil, errors.New("crypto: the private key does not parse")
	}
	defer wipeStdlibKey(parsed)
	der, err := x509.MarshalPKCS8PrivateKey(parsed)
	if err != nil {
		return nil, errors.New("crypto: the private key does not encode")
	}
	return der, nil
}
