// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func hugeRSACertificate(t *testing.T, bits int) []byte {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := make([]byte, bits/8)
	_, _ = rand.Read(n)
	n[0] |= 0x80
	n[len(n)-1] |= 1
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 1<<31 - 1}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hostile"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "hostile ca"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func hostileRSAServer(t *testing.T, c net.Conn, cert []byte, keyBytes int) {
	defer func() { _ = c.Close() }()
	_, body, err := readTestRecord(c)
	if err != nil {
		return
	}
	hello := parseTestClientHello(t, body)
	if !slices.Contains(hello.sigAlgs, sigMLDSA65) { // the first, ordinary handshake
		_, _ = c.Write([]byte{recAlert, 3, 3, 0, 2, 2, 40})
		return
	}
	sp, _ := suiteFor(tls.TLS_AES_128_GCM_SHA256)
	serverX, _ := ecdh.X25519().GenerateKey(rand.Reader)
	clientX, _ := ecdh.X25519().NewPublicKey(hello.shares[groupX25519])
	shared, _ := serverX.ECDH(clientX)
	sh := testServerHello(bytes.Repeat([]byte{9}, 32), hello.sessionID, tls.TLS_AES_128_GCM_SHA256, groupX25519, serverX.PublicKey().Bytes(), nil, false)
	_ = writeRecord(c, recHandshake, sh)
	secret, _ := serverHandshakeSecret(sp.hash, shared, append(slices.Clone(body), sh...))
	key, _ := expandLabel(sp.hash, secret, "key", nil, sp.keyLen)
	iv, _ := expandLabel(sp.hash, secret, "iv", nil, 12)
	aead, _ := sp.aead(key)
	seq := uint64(0)
	send := func(msg []byte) {
		for len(msg) > 0 {
			part := msg[:min(len(msg), 16000)]
			msg = msg[len(part):]
			nonce := slices.Clone(iv)
			for i, b := range binary.BigEndian.AppendUint64(nil, seq) {
				nonce[4+i] ^= b
			}
			seq++
			plain := append(slices.Clone(part), recHandshake)
			header := []byte{recApplicationData, 3, 3, low8((len(plain) + aead.Overhead()) >> 8), low8(len(plain) + aead.Overhead())}
			_, _ = c.Write(append(header, aead.Seal(nil, nonce, plain, header)...))
		}
	}
	send(handshakeMessage(hsEncryptedExtensions, []byte{0, 0}))
	var msg wireBuilder
	msg.u8(0)
	msg.u24(len(cert) + 5)
	msg.u24(len(cert))
	msg.raw(cert)
	msg.u16(0)
	send(handshakeMessage(hsCertificate, msg.b))
	junk := bytes.Repeat([]byte{0x5a}, keyBytes) // below the modulus, wrong on purpose
	var cv wireBuilder
	cv.u16(sigPSS256)
	cv.vec16(func(w *wireBuilder) { w.raw(junk) })
	send(handshakeMessage(hsCertificateVerify, cv.b))
	_, _, _ = readTestRecord(c)
}

// A server that shows an RSA key of half a million bits costs the reader nothing: Go's own TLS
// client refuses keys above 8192 bits, and so does this one. The refusal comes with the
// certificate, before the signature that would have to be computed with the key.
func TestAHugeRSAKeyDoesNotKeepTheReaderBusy(t *testing.T) {
	const bits = 520000 // the certificate stays below the reader's 64 KiB
	cert := hugeRSACertificate(t, bits)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go hostileRSAServer(t, c, cert, bits/8)
		}
	}()
	if _, err := Probe(context.Background(), ln.Addr().String(), WithTimeout(20*time.Second)); err == nil {
		t.Fatal("the probe took a certificate with a key of half a million bits")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := probeTLS13(ctx, &net.Dialer{}, ln.Addr().String(), "hostile", nil); err == nil || !strings.Contains(err.Error(), "RSA key of 520000 bits") {
		t.Fatalf("the reader answered %v, want its refusal of the key", err)
	}
}

// The limit holds for every certificate that the server shows, and a key of an ordinary size passes.
func TestTheRSALimitHoldsForTheWholeChain(t *testing.T) {
	ordinary, huge := hugeRSACertificate(t, 4096), hugeRSACertificate(t, 16384)
	if err := refuseHugeRSAKeys([][]byte{ordinary, ordinary}); err != nil {
		t.Fatalf("a chain of ordinary keys: %v", err)
	}
	if err := refuseHugeRSAKeys([][]byte{ordinary, huge}); err == nil {
		t.Fatal("an issuer with a key of 16384 bits passed")
	}
}
