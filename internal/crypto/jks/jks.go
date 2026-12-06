// SPDX-License-Identifier: BUSL-1.1

// Package jks encodes a private key together with its certificate chain as a
// Java KeyStore (the legacy JKS format, magic 0xFEEDFEED) under a named alias.
// It complements internal/crypto/pfx (PKCS#12), giving the Java keystore
// connector both of the formats Java applications use.
//
// It is part of the crypto boundary (AN-3): the JKS format and its SHA-1-based
// key protection are handled by a vendored library (keystore-go); this package
// is the only place outside the rest of internal/crypto that imports it, and it
// is not linked into the signing service. Key material is handled as []byte /
// DER, never as a string (AN-8).
package jks

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"

	"trstctl.com/trstctl/internal/crypto/detrand"
)

// epoch is the fixed entry creation time used by EncodeDeterministic so the
// timestamp does not vary between encodes.
var epoch = time.Unix(0, 0).UTC()

// EncodeDeterministic packages a PEM private key and PEM certificate chain (leaf
// first) into a JKS keystore stored under alias and protected by password. All
// randomness (the key-protection salt) and the entry timestamp are derived
// deterministically from the credential, so the same input always encodes to
// byte-identical output — making a keystore deployment idempotent (AN-5/AN-6).
// The salt is not secret (it is stored in the keystore in the clear) and remains
// unique per distinct credential, so the protection is unchanged.
func EncodeDeterministic(keyPEM, certChainPEM []byte, password, alias string) ([]byte, error) {
	return EncodeDeterministicBytes(keyPEM, certChainPEM, []byte(password), alias)
}

// EncodeDeterministicBytes confines the legacy JKS password-string conversion
// to the cryptographic boundary while production callers retain []byte.
func EncodeDeterministicBytes(keyPEM, certChainPEM, password []byte, alias string) ([]byte, error) {
	keyDER, err := pkcs8DER(keyPEM)
	if err != nil {
		return nil, err
	}
	chain, err := certChain(certChainPEM)
	if err != nil {
		return nil, err
	}

	ks := keystore.New(
		keystore.WithCustomRandomNumberGenerator(
			detrand.New([]byte("trstctl/jks/v1"), password, []byte(alias), keyPEM, certChainPEM),
		),
		keystore.WithOrderedAliases(),
	)
	entry := keystore.PrivateKeyEntry{
		CreationTime:     epoch,
		PrivateKey:       keyDER,
		CertificateChain: chain,
	}
	if err := ks.SetPrivateKeyEntry(alias, entry, password); err != nil {
		return nil, fmt.Errorf("jks: set entry: %w", err)
	}
	var buf bytes.Buffer
	if err := ks.Store(&buf, password); err != nil {
		return nil, fmt.Errorf("jks: store: %w", err)
	}
	return buf.Bytes(), nil
}

// Decode loads a JKS keystore with password and returns the private key and
// certificate chain (leaf first) under alias as PEM. It is the inverse of
// EncodeDeterministic, used to verify a written keystore.
func Decode(jksData []byte, password, alias string) (keyPEM, certChainPEM []byte, err error) {
	// The library allocates from every length the file declares; walk the
	// structure first so a few bytes cannot ask for gigabytes.
	if err := checkJKSBounds(jksData); err != nil {
		return nil, nil, err
	}
	ks := keystore.New()
	if err := ks.Load(bytes.NewReader(jksData), []byte(password)); err != nil {
		return nil, nil, fmt.Errorf("jks: load: %w", err)
	}
	entry, err := ks.GetPrivateKeyEntry(alias, []byte(password))
	if err != nil {
		return nil, nil, fmt.Errorf("jks: get entry %q: %w", alias, err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: entry.PrivateKey})
	for _, c := range entry.CertificateChain {
		certChainPEM = append(certChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Content})...)
	}
	return keyPEM, certChainPEM, nil
}

// EncodeTrustStoreDeterministic packages public trusted certificates into a JKS
// trust store. It stores certificate-only entries: no private key material is
// accepted or written. The entry timestamp is fixed and aliases are ordered, so the
// same input produces byte-identical output.
func EncodeTrustStoreDeterministic(certs map[string][]byte, password string) ([]byte, error) {
	ks := keystore.New(keystore.WithOrderedAliases())
	for alias, cert := range certs {
		der, err := certDER(cert)
		if err != nil {
			return nil, fmt.Errorf("jks: trust entry %q: %w", alias, err)
		}
		if err := ks.SetTrustedCertificateEntry(alias, keystore.TrustedCertificateEntry{
			CreationTime: epoch,
			Certificate:  keystore.Certificate{Type: "X509", Content: der},
		}); err != nil {
			return nil, fmt.Errorf("jks: set trust entry %q: %w", alias, err)
		}
	}
	var buf bytes.Buffer
	if err := ks.Store(&buf, []byte(password)); err != nil {
		return nil, fmt.Errorf("jks: store trust: %w", err)
	}
	return buf.Bytes(), nil
}

// DecodeTrustedCertificates loads certificate-only entries from a JKS trust store,
// keyed by alias, and returns each certificate as PEM. Private-key entries are
// deliberately ignored because trust-store discovery inventories public trust
// anchors only.
func DecodeTrustedCertificates(jksData []byte, password string) (map[string][]byte, error) {
	if err := checkJKSBounds(jksData); err != nil {
		return nil, err
	}
	ks := keystore.New(keystore.WithOrderedAliases())
	if err := ks.Load(bytes.NewReader(jksData), []byte(password)); err != nil {
		return nil, fmt.Errorf("jks: load trust: %w", err)
	}
	out := make(map[string][]byte)
	for _, alias := range ks.Aliases() {
		if !ks.IsTrustedCertificateEntry(alias) {
			continue
		}
		entry, err := ks.GetTrustedCertificateEntry(alias)
		if err != nil {
			return nil, fmt.Errorf("jks: get trust entry %q: %w", alias, err)
		}
		if len(entry.Certificate.Content) == 0 {
			continue
		}
		out[alias] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: entry.Certificate.Content})
	}
	return out, nil
}

// pkcs8DER returns the private key as PKCS#8 DER (the form a JKS key entry
// stores), converting from PKCS#1 or SEC1 if necessary.
func pkcs8DER(keyPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("jks: no PEM private-key block")
	}
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return block.Bytes, nil // already PKCS#8
	}
	var key any
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		key = k
	} else {
		return nil, errors.New("jks: unrecognized private-key format")
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

func certDER(cert []byte) ([]byte, error) {
	block, _ := pem.Decode(cert)
	if block == nil {
		if len(cert) == 0 {
			return nil, errors.New("empty certificate")
		}
		out := make([]byte, len(cert))
		copy(out, cert)
		return out, nil
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("first PEM block is %s, not CERTIFICATE", block.Type)
	}
	out := make([]byte, len(block.Bytes))
	copy(out, block.Bytes)
	return out, nil
}

func certChain(certChainPEM []byte) ([]keystore.Certificate, error) {
	var chain []keystore.Certificate
	rest := certChainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		chain = append(chain, keystore.Certificate{Type: "X509", Content: block.Bytes})
	}
	if len(chain) == 0 {
		return nil, errors.New("jks: no certificate in chain")
	}
	return chain, nil
}
