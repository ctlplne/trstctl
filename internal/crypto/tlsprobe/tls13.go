// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

// A small TLS 1.3 reader for servers whose certificate Go's TLS client cannot
// be offered: it advertises the ML-DSA signature algorithms (draft-ietf-tls-mldsa)
// that crypto/tls does not. It reads the server's first flight (ServerHello,
// EncryptedExtensions, Certificate, CertificateVerify), checks that the server
// holds the key its certificate shows, and closes. It sends no Finished and no
// application data, and it decides nothing about trust, as with Probe.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"

	trcrypto "trstctl.com/trstctl/internal/crypto"
)

const (
	tls13MaxPlainRecord  = 1 << 14
	tls13MaxCipherRecord = tls13MaxPlainRecord + 256
	tls13MaxRecords      = 96
	tls13MaxMessage      = 1 << 18
	tls13MaxMessages     = 8
	tls13MaxChain        = 16
	tls13MaxCertBytes    = 1 << 16
	// tls13MaxRSABits is the largest RSA key that the reader works with, the limit of crypto/tls.
	// A check with a larger one takes seconds of processor time, and no deadline stops it.
	tls13MaxRSABits = 8192

	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recApplicationData  = 23

	hsClientHello         = 1
	hsServerHello         = 2
	hsEncryptedExtensions = 8
	hsCertificate         = 11
	hsCertificateRequest  = 13
	hsCertificateVerify   = 15
	hsMessageHash         = 254

	extServerName          = 0
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extALPN                = 16
	extSupportedVersions   = 43
	extCookie              = 44
	extKeyShare            = 51

	groupX25519         uint16 = 0x001d
	groupX25519MLKEM768 uint16 = 0x11ec

	sigECDSAP256 uint16 = 0x0403
	sigECDSAP384 uint16 = 0x0503
	sigPSS256    uint16 = 0x0804
	sigPSS384    uint16 = 0x0805
	sigPSS512    uint16 = 0x0806
	sigEd25519   uint16 = 0x0807
	sigMLDSA44   uint16 = 0x0904
	sigMLDSA65   uint16 = 0x0905
	sigMLDSA87   uint16 = 0x0906
)

var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// offeredSuites and offeredSchemes are what the client hello names. Functions, not
// variables: nothing at run time may change what the reader accepts.
func offeredSuites() []uint16 {
	return []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
}

func offeredSchemes() []uint16 {
	return []uint16{
		sigMLDSA65, sigMLDSA44, sigMLDSA87,
		sigECDSAP256, sigECDSAP384, sigEd25519, sigPSS256, sigPSS384, sigPSS512,
	}
}

// isMissingSignatureAlgorithm reports whether a failed ordinary handshake looks
// like a server that could not pick a signature algorithm Go offers.
func isMissingSignatureAlgorithm(err error) bool {
	// crypto/tls reports a received alert as a net.OpError with an unexported
	// alert type, so the alert is recognized by its standard description.
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" || opErr.Err == nil {
		return false
	}
	switch opErr.Err.Error() {
	case "tls: handshake failure", "tls: insufficient security":
		return true
	}
	return false
}

// ---- wire helpers ----

// low8 and low16 take the low bits of a length. Every block that this file writes is
// far shorter than the field of its length.
func low8(v int) byte    { return byte(v & 0xff) }
func low16(v int) uint16 { return uint16(v & 0xffff) }

type wireBuilder struct{ b []byte }

func (w *wireBuilder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *wireBuilder) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *wireBuilder) u24(v int)    { w.b = append(w.b, low8(v>>16), low8(v>>8), low8(v)) }
func (w *wireBuilder) raw(p []byte) { w.b = append(w.b, p...) }

// vec16 appends a block with a two byte length prefix filled in by fn.
func (w *wireBuilder) vec16(fn func(*wireBuilder)) {
	at := len(w.b)
	w.b = append(w.b, 0, 0)
	fn(w)
	binary.BigEndian.PutUint16(w.b[at:], low16(len(w.b)-at-2))
}

func (w *wireBuilder) vec8(fn func(*wireBuilder)) {
	at := len(w.b)
	w.b = append(w.b, 0)
	fn(w)
	w.b[at] = low8(len(w.b) - at - 1)
}

func (w *wireBuilder) extension(typ uint16, fn func(*wireBuilder)) {
	w.u16(typ)
	w.vec16(fn)
}

type wireReader struct {
	b   []byte
	bad bool
}

func (r *wireReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *wireReader) u8() uint8 {
	if p := r.take(1); p != nil {
		return p[0]
	}
	return 0
}

func (r *wireReader) u16() uint16 {
	if p := r.take(2); p != nil {
		return binary.BigEndian.Uint16(p)
	}
	return 0
}

func (r *wireReader) u24() int {
	if p := r.take(3); p != nil {
		return int(p[0])<<16 | int(p[1])<<8 | int(p[2])
	}
	return 0
}

func (r *wireReader) vec8() []byte  { return r.take(int(r.u8())) }
func (r *wireReader) vec16() []byte { return r.take(int(r.u16())) }
func (r *wireReader) vec24() []byte { return r.take(r.u24()) }

var errTLS13Malformed = errors.New("tlsprobe: malformed TLS 1.3 message")

// ---- ClientHello ----

type clientShares struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

func newClientShares() (*clientShares, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	m, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &clientShares{x25519: x, mlkem: m}, nil
}

func (s *clientShares) share(group uint16) []byte {
	switch group {
	case groupX25519MLKEM768:
		return append(s.mlkem.EncapsulationKey().Bytes(), s.x25519.PublicKey().Bytes()...)
	case groupX25519:
		return s.x25519.PublicKey().Bytes()
	}
	return nil
}

type helloParams struct {
	random    []byte
	sessionID []byte
	host      string
	alpn      []string
	groups    []uint16 // key shares to send
	cookie    []byte
}

func buildClientHello(p helloParams, shares *clientShares) []byte {
	var body wireBuilder
	body.u16(0x0303)
	body.raw(p.random)
	body.vec8(func(w *wireBuilder) { w.raw(p.sessionID) })
	body.vec16(func(w *wireBuilder) {
		for _, s := range offeredSuites() {
			w.u16(s)
		}
	})
	body.vec8(func(w *wireBuilder) { w.u8(0) })
	body.vec16(func(w *wireBuilder) {
		if p.host != "" && net.ParseIP(p.host) == nil {
			w.extension(extServerName, func(w *wireBuilder) {
				w.vec16(func(w *wireBuilder) {
					w.u8(0)
					w.vec16(func(w *wireBuilder) { w.raw([]byte(p.host)) })
				})
			})
		}
		w.extension(extSupportedGroups, func(w *wireBuilder) {
			w.vec16(func(w *wireBuilder) { w.u16(groupX25519MLKEM768); w.u16(groupX25519) })
		})
		w.extension(extSignatureAlgorithms, func(w *wireBuilder) {
			w.vec16(func(w *wireBuilder) {
				for _, s := range offeredSchemes() {
					w.u16(s)
				}
			})
		})
		if len(p.alpn) > 0 {
			w.extension(extALPN, func(w *wireBuilder) {
				w.vec16(func(w *wireBuilder) {
					for _, proto := range p.alpn {
						w.vec8(func(w *wireBuilder) { w.raw([]byte(proto)) })
					}
				})
			})
		}
		w.extension(extSupportedVersions, func(w *wireBuilder) {
			w.vec8(func(w *wireBuilder) { w.u16(tls.VersionTLS13) })
		})
		if len(p.cookie) > 0 {
			w.extension(extCookie, func(w *wireBuilder) { w.vec16(func(w *wireBuilder) { w.raw(p.cookie) }) })
		}
		w.extension(extKeyShare, func(w *wireBuilder) {
			w.vec16(func(w *wireBuilder) {
				for _, g := range p.groups {
					w.u16(g)
					w.vec16(func(w *wireBuilder) { w.raw(shares.share(g)) })
				}
			})
		})
	})
	var msg wireBuilder
	msg.u8(hsClientHello)
	msg.u24(len(body.b))
	msg.raw(body.b)
	return msg.b
}

// ---- ServerHello ----

type serverHello struct {
	random    []byte
	sessionID []byte
	suite     uint16
	version   uint16
	group     uint16 // selected group (HelloRetryRequest) or the share's group
	keyShare  []byte
	cookie    []byte
}

func (s *serverHello) isRetry() bool { return bytes.Equal(s.random, helloRetryRequestRandom) }

func parseServerHello(body []byte, retryAllowed bool) (*serverHello, error) {
	r := wireReader{b: body}
	if r.u16() != 0x0303 {
		return nil, errTLS13Malformed
	}
	sh := &serverHello{random: r.take(32), sessionID: r.vec8(), suite: r.u16()}
	if r.u8() != 0 {
		return nil, errTLS13Malformed
	}
	exts := wireReader{b: r.vec16()}
	if r.bad || len(r.b) != 0 {
		return nil, errTLS13Malformed
	}
	seen := map[uint16]bool{}
	for len(exts.b) > 0 {
		typ, data := exts.u16(), wireReader{b: exts.vec16()}
		if exts.bad || seen[typ] {
			return nil, errTLS13Malformed
		}
		seen[typ] = true
		switch typ {
		case extSupportedVersions:
			sh.version = data.u16()
		case extKeyShare:
			sh.group = data.u16()
			if !sh.isRetry() {
				sh.keyShare = data.vec16()
			}
		case extCookie:
			sh.cookie = data.vec16()
		}
		if data.bad || len(data.b) != 0 {
			return nil, errTLS13Malformed
		}
	}
	if sh.version != tls.VersionTLS13 {
		return nil, errors.New("tlsprobe: server did not select TLS 1.3")
	}
	if !slices.Contains(offeredSuites(), sh.suite) {
		return nil, errors.New("tlsprobe: server selected a cipher suite that was not offered")
	}
	if sh.isRetry() && !retryAllowed {
		return nil, errors.New("tlsprobe: server sent a second HelloRetryRequest")
	}
	return sh, nil
}

// ---- key schedule ----

type suiteParams struct {
	hash   func() hash.Hash
	keyLen int
	aead   func(key []byte) (cipher.AEAD, error)
}

func suiteFor(id uint16) (suiteParams, error) {
	gcm := func(key []byte) (cipher.AEAD, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	switch id {
	case tls.TLS_AES_128_GCM_SHA256:
		return suiteParams{sha256.New, 16, gcm}, nil
	case tls.TLS_AES_256_GCM_SHA384:
		return suiteParams{sha512.New384, 32, gcm}, nil
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return suiteParams{sha256.New, 32, chacha20poly1305.New}, nil
	}
	return suiteParams{}, errors.New("tlsprobe: unsupported TLS 1.3 cipher suite")
}

func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	var info wireBuilder
	info.u16(low16(length))
	info.vec8(func(w *wireBuilder) { w.raw([]byte("tls13 " + label)) })
	info.vec8(func(w *wireBuilder) { w.raw(context) })
	return hkdf.Expand(h, secret, string(info.b), length)
}

func transcriptHash(h func() hash.Hash, transcript []byte) []byte {
	d := h()
	d.Write(transcript)
	return d.Sum(nil)
}

// serverHandshakeSecret derives the server's handshake traffic secret from the
// key exchange result and the transcript up to and including the ServerHello.
func serverHandshakeSecret(h func() hash.Hash, shared, transcript []byte) ([]byte, error) {
	handshake, err := handshakeSecret(h, shared)
	if err != nil {
		return nil, err
	}
	defer clear(handshake)
	return expandLabel(h, handshake, "s hs traffic", transcriptHash(h, transcript), h().Size())
}

// handshakeSecret is the RFC 8446 section 7.1 handshake secret for a key
// exchange result.
func handshakeSecret(h func() hash.Hash, shared []byte) ([]byte, error) {
	early, err := hkdf.Extract(h, make([]byte, h().Size()), nil)
	if err != nil {
		return nil, err
	}
	defer clear(early)
	salt, err := expandLabel(h, early, "derived", transcriptHash(h, nil), h().Size())
	if err != nil {
		return nil, err
	}
	return hkdf.Extract(h, shared, salt)
}

type recordOpener struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordOpener(sp suiteParams, secret []byte) (*recordOpener, error) {
	key, err := expandLabel(sp.hash, secret, "key", nil, sp.keyLen)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	iv, err := expandLabel(sp.hash, secret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}
	aead, err := sp.aead(key)
	if err != nil {
		return nil, err
	}
	return &recordOpener{aead: aead, iv: iv}, nil
}

// open decrypts one application_data record and returns its inner content and
// content type.
func (o *recordOpener) open(header, ciphertext []byte) ([]byte, uint8, error) {
	nonce := slices.Clone(o.iv)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], o.seq)
	for i := range seq {
		nonce[4+i] ^= seq[i]
	}
	o.seq++
	plain, err := o.aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, 0, errors.New("tlsprobe: cannot decrypt the server's handshake record")
	}
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	if end == 0 {
		return nil, 0, errTLS13Malformed
	}
	return plain[:end-1], plain[end-1], nil
}

// ---- server flight ----

type serverFlight struct {
	chain    [][]byte
	scheme   uint16
	protocol string
}

// parseEncryptedExtensions returns the negotiated ALPN protocol, if any.
func parseEncryptedExtensions(body []byte, offered []string) (string, error) {
	r := wireReader{b: body}
	exts := wireReader{b: r.vec16()}
	if r.bad || len(r.b) != 0 {
		return "", errTLS13Malformed
	}
	proto, seen := "", map[uint16]bool{}
	for len(exts.b) > 0 {
		typ, data := exts.u16(), wireReader{b: exts.vec16()}
		if exts.bad || seen[typ] {
			return "", errTLS13Malformed
		}
		seen[typ] = true
		if typ != extALPN {
			continue
		}
		list := wireReader{b: data.vec16()}
		name := list.vec8()
		if data.bad || list.bad || len(list.b) != 0 || len(data.b) != 0 || !slices.Contains(offered, string(name)) {
			return "", errTLS13Malformed
		}
		proto = string(name)
	}
	return proto, nil
}

func parseCertificateMessage(body []byte) ([][]byte, error) {
	r := wireReader{b: body}
	if len(r.vec8()) != 0 {
		return nil, errTLS13Malformed
	}
	list := wireReader{b: r.vec24()}
	if r.bad || len(r.b) != 0 {
		return nil, errTLS13Malformed
	}
	var chain [][]byte
	for len(list.b) > 0 {
		der := list.vec24()
		_ = list.vec16() // per-certificate extensions are not read
		if list.bad || len(der) == 0 || len(der) > tls13MaxCertBytes || len(chain) >= tls13MaxChain {
			return nil, errTLS13Malformed
		}
		chain = append(chain, slices.Clone(der))
	}
	if len(chain) == 0 {
		return nil, errors.New("tlsprobe: server presented no certificate")
	}
	return chain, nil
}

// refuseHugeRSAKeys refuses a chain with a larger RSA key than the reader works with, before
// anything is computed with one. A certificate that does not parse is refused where it is used.
func refuseHugeRSAKeys(chain [][]byte) error {
	for _, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > tls13MaxRSABits {
			return fmt.Errorf("tlsprobe: the server shows an RSA key of %d bits, and keys above %d bits are not checked", key.N.BitLen(), tls13MaxRSABits)
		}
	}
	return nil
}

func parseCertificateVerify(body []byte) (uint16, []byte, error) {
	r := wireReader{b: body}
	scheme, sig := r.u16(), r.vec16()
	if r.bad || len(r.b) != 0 || len(sig) == 0 {
		return 0, nil, errTLS13Malformed
	}
	return scheme, sig, nil
}

// verifyCertificateVerify checks that the server holds the private key of the
// leaf certificate it showed: the signature covers the transcript up to the
// Certificate message. It says nothing about whether the certificate is trusted.
func verifyCertificateVerify(leafDER []byte, scheme uint16, sig, transcriptHash []byte) error {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("tlsprobe: parse server certificate: %w", err)
	}
	signed := slices.Concat(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00"), transcriptHash)
	if alg, ok := mldsaScheme(scheme); ok {
		pub, pure, err := trcrypto.CertificateMLDSAPublicKey(leaf)
		if err != nil || !pure || pub.Algorithm != alg {
			return errors.New("tlsprobe: server certificate key does not match its signature algorithm")
		}
		return trcrypto.VerifyPureSignature(pub, signed, sig)
	}
	mismatch := errors.New("tlsprobe: server certificate key does not match its signature algorithm")
	sum := func(h crypto.Hash) []byte { d := h.New(); d.Write(signed); return d.Sum(nil) }
	switch pub := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if (scheme == sigECDSAP256 && pub.Curve == elliptic.P256()) || (scheme == sigECDSAP384 && pub.Curve == elliptic.P384()) {
			h := crypto.SHA256
			if scheme == sigECDSAP384 {
				h = crypto.SHA384
			}
			if !ecdsa.VerifyASN1(pub, sum(h), sig) {
				return errors.New("tlsprobe: server proof of key possession failed")
			}
			return nil
		}
	case ed25519.PublicKey:
		if scheme == sigEd25519 {
			if !ed25519.Verify(pub, signed, sig) {
				return errors.New("tlsprobe: server proof of key possession failed")
			}
			return nil
		}
	case *rsa.PublicKey:
		hashes := map[uint16]crypto.Hash{sigPSS256: crypto.SHA256, sigPSS384: crypto.SHA384, sigPSS512: crypto.SHA512}
		if h, ok := hashes[scheme]; ok {
			if rsa.VerifyPSS(pub, h, sum(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
				return errors.New("tlsprobe: server proof of key possession failed")
			}
			return nil
		}
	}
	return mismatch
}

func mldsaScheme(scheme uint16) (trcrypto.Algorithm, bool) {
	switch scheme {
	case sigMLDSA44:
		return "ML-DSA-44", true
	case sigMLDSA65:
		return "ML-DSA-65", true
	case sigMLDSA87:
		return "ML-DSA-87", true
	}
	return "", false
}

func schemeName(scheme uint16) string {
	if alg, ok := mldsaScheme(scheme); ok {
		return string(alg)
	}
	switch scheme {
	case sigECDSAP256:
		return "ecdsa_secp256r1_sha256"
	case sigECDSAP384:
		return "ecdsa_secp384r1_sha384"
	case sigEd25519:
		return "ed25519"
	case sigPSS256:
		return "rsa_pss_rsae_sha256"
	case sigPSS384:
		return "rsa_pss_rsae_sha384"
	case sigPSS512:
		return "rsa_pss_rsae_sha512"
	}
	return fmt.Sprintf("0x%04x", scheme)
}

// ---- record layer ----

type recordReader struct {
	conn  io.Reader
	count int
}

// next reads one record, returning its type, header and body. The record
// count and every length are bounded.
func (rr *recordReader) next() (uint8, []byte, []byte, error) {
	if rr.count++; rr.count > tls13MaxRecords {
		return 0, nil, nil, errors.New("tlsprobe: too many TLS records")
	}
	header := make([]byte, 5)
	if _, err := io.ReadFull(rr.conn, header); err != nil {
		return 0, nil, nil, err
	}
	n := int(binary.BigEndian.Uint16(header[3:]))
	if n > tls13MaxCipherRecord || header[1] != 3 {
		return 0, nil, nil, errTLS13Malformed
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(rr.conn, body); err != nil {
		return 0, nil, nil, err
	}
	return header[0], header, body, nil
}

// handshakeStream reassembles handshake messages from plaintext or decrypted
// records.
type handshakeStream struct {
	buf []byte
}

func (h *handshakeStream) add(p []byte) error {
	h.buf = append(h.buf, p...)
	if len(h.buf) > tls13MaxMessage+4 {
		return errors.New("tlsprobe: TLS handshake message too large")
	}
	return nil
}

// pop returns the next complete message (with its four byte header).
func (h *handshakeStream) pop() ([]byte, bool, error) {
	if len(h.buf) < 4 {
		return nil, false, nil
	}
	n := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
	if n > tls13MaxMessage {
		return nil, false, errors.New("tlsprobe: TLS handshake message too large")
	}
	if len(h.buf) < 4+n {
		return nil, false, nil
	}
	msg := h.buf[:4+n]
	h.buf = h.buf[4+n:]
	return msg, true, nil
}

func alertError(body []byte) error {
	if len(body) == 2 {
		return fmt.Errorf("tlsprobe: server sent TLS alert %d", body[1])
	}
	return errTLS13Malformed
}

// ---- the probe ----

type tls13Params struct {
	host string
	alpn []string
}

// readTLS13 performs the reader's exchange on an open connection. The caller
// owns the connection and its deadline.
func readTLS13(conn io.ReadWriter, p tls13Params) (Result, error) {
	shares, err := newClientShares()
	if err != nil {
		return Result{}, err
	}
	hello := helloParams{random: make([]byte, 32), sessionID: make([]byte, 32), host: p.host, alpn: p.alpn,
		groups: []uint16{groupX25519MLKEM768, groupX25519}}
	if _, err := rand.Read(hello.random); err != nil {
		return Result{}, err
	}
	if _, err := rand.Read(hello.sessionID); err != nil {
		return Result{}, err
	}
	ch := buildClientHello(hello, shares)
	if err := writeRecord(conn, recHandshake, ch); err != nil {
		return Result{}, err
	}
	transcript := slices.Clone(ch)
	rr := &recordReader{conn: conn}
	var stream handshakeStream

	sh, shMsg, err := readServerHello(rr, &stream, true)
	if err != nil {
		return Result{}, err
	}
	if sh.isRetry() {
		sp, err := suiteFor(sh.suite)
		if err != nil {
			return Result{}, err
		}
		// A server may ask for a cookie only, and then the shares stay as they were.
		switch {
		case sh.group == groupX25519MLKEM768 || sh.group == groupX25519:
			hello.groups = []uint16{sh.group}
		case sh.group != 0 || len(sh.cookie) == 0:
			return Result{}, errors.New("tlsprobe: server asked for a key exchange group that was not offered")
		}
		if !bytes.Equal(sh.sessionID, hello.sessionID) {
			return Result{}, errTLS13Malformed
		}
		transcript = slices.Concat([]byte{hsMessageHash, 0, 0, low8(sp.hash().Size())}, transcriptHash(sp.hash, transcript), shMsg)
		hello.cookie = sh.cookie
		ch = buildClientHello(hello, shares)
		if err := writeRecord(conn, recChangeCipherSpec, []byte{1}); err != nil {
			return Result{}, err
		}
		if err := writeRecord(conn, recHandshake, ch); err != nil {
			return Result{}, err
		}
		transcript = append(transcript, ch...)
		if sh, shMsg, err = readServerHello(rr, &stream, false); err != nil {
			return Result{}, err
		}
	}
	if !bytes.Equal(sh.sessionID, hello.sessionID) {
		return Result{}, errTLS13Malformed
	}
	transcript = append(transcript, shMsg...)
	sp, err := suiteFor(sh.suite)
	if err != nil {
		return Result{}, err
	}
	shared, err := sharedSecret(shares, sh.group, sh.keyShare, hello.groups)
	if err != nil {
		return Result{}, err
	}
	defer clear(shared)
	secret, err := serverHandshakeSecret(sp.hash, shared, transcript)
	if err != nil {
		return Result{}, err
	}
	defer clear(secret)
	opener, err := newRecordOpener(sp, secret)
	if err != nil {
		return Result{}, err
	}
	flight, err := readServerFlight(rr, &stream, opener, sp, transcript, p.alpn)
	if err != nil {
		return Result{}, err
	}
	res := Result{
		PeerCertificates:   flight.chain,
		TLSVersion:         tls.VersionTLS13,
		CipherSuite:        sh.suite,
		NegotiatedProtocol: flight.protocol,
		SignatureScheme:    schemeName(flight.scheme),
	}
	if sh.group == groupX25519MLKEM768 {
		res.KeyExchangeGroup = "X25519MLKEM768"
	}
	if leaf, err := x509.ParseCertificate(flight.chain[0]); err == nil {
		res.ACMEIdentifier = acmeIdentifierFromCert(leaf)
	}
	return res, nil
}

func writeRecord(w io.Writer, typ uint8, body []byte) error {
	rec := append([]byte{typ, 3, 3, low8(len(body) >> 8), low8(len(body))}, body...)
	if typ == recHandshake {
		rec[1], rec[2] = 3, 1
	}
	_, err := w.Write(rec)
	return err
}

// readServerHello reads plaintext records until one ServerHello (or
// HelloRetryRequest) is complete.
func readServerHello(rr *recordReader, stream *handshakeStream, retryAllowed bool) (*serverHello, []byte, error) {
	for {
		typ, _, body, err := rr.next()
		if err != nil {
			return nil, nil, err
		}
		switch typ {
		case recAlert:
			return nil, nil, alertError(body)
		case recChangeCipherSpec:
			continue
		case recHandshake:
			if err := stream.add(body); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, errTLS13Malformed
		}
		msg, ok, err := stream.pop()
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		if msg[0] != hsServerHello {
			return nil, nil, errors.New("tlsprobe: server did not answer with a ServerHello")
		}
		sh, err := parseServerHello(msg[4:], retryAllowed)
		if err != nil {
			return nil, nil, err
		}
		if len(stream.buf) != 0 {
			return nil, nil, errTLS13Malformed
		}
		return sh, slices.Clone(msg), nil
	}
}

func sharedSecret(shares *clientShares, group uint16, share []byte, sent []uint16) ([]byte, error) {
	if !slices.Contains(sent, group) {
		return nil, errors.New("tlsprobe: server chose a key exchange group that was not offered")
	}
	switch group {
	case groupX25519:
		pub, err := ecdh.X25519().NewPublicKey(share)
		if err != nil {
			return nil, errTLS13Malformed
		}
		return shares.x25519.ECDH(pub)
	case groupX25519MLKEM768:
		if len(share) != mlkem.CiphertextSize768+32 {
			return nil, errTLS13Malformed
		}
		pub, err := ecdh.X25519().NewPublicKey(share[mlkem.CiphertextSize768:])
		if err != nil {
			return nil, errTLS13Malformed
		}
		classical, err := shares.x25519.ECDH(pub)
		if err != nil {
			return nil, err
		}
		pq, err := shares.mlkem.Decapsulate(share[:mlkem.CiphertextSize768])
		if err != nil {
			return nil, errTLS13Malformed
		}
		return append(pq, classical...), nil
	}
	return nil, errors.New("tlsprobe: server chose a key exchange group that was not offered")
}

// readServerFlight decrypts EncryptedExtensions, Certificate and
// CertificateVerify, checks the proof of key possession, and stops there.
func readServerFlight(rr *recordReader, stream *handshakeStream, opener *recordOpener, sp suiteParams, transcript []byte, offered []string) (serverFlight, error) {
	var out serverFlight
	step, messages := 0, 0 // 0 EE, 1 Certificate (CertificateRequest allowed), 2 CertificateVerify
	for {
		msg, ok, err := stream.pop()
		if err != nil {
			return out, err
		}
		if ok {
			if messages++; messages > tls13MaxMessages {
				return out, errors.New("tlsprobe: too many TLS handshake messages")
			}
			done, err := flightStep(&out, &step, msg, sp, transcript, offered)
			if err != nil {
				return out, err
			}
			transcript = append(transcript, msg...)
			if done {
				return out, nil
			}
			continue
		}
		typ, header, body, err := rr.next()
		if err != nil {
			return out, err
		}
		switch typ {
		case recChangeCipherSpec:
			continue
		case recApplicationData:
			plain, inner, err := opener.open(header, body)
			if err != nil {
				return out, err
			}
			if inner == recAlert {
				return out, alertError(plain)
			}
			if inner != recHandshake {
				return out, errTLS13Malformed
			}
			if err := stream.add(plain); err != nil {
				return out, err
			}
		case recAlert:
			return out, alertError(body)
		default:
			return out, errTLS13Malformed
		}
	}
}

// flightStep handles one server message. The transcript passed in does not
// yet include msg.
func flightStep(out *serverFlight, step *int, msg []byte, sp suiteParams, transcript []byte, offered []string) (bool, error) {
	typ, body := msg[0], msg[4:]
	switch {
	case *step == 0 && typ == hsEncryptedExtensions:
		proto, err := parseEncryptedExtensions(body, offered)
		out.protocol = proto
		*step = 1
		return false, err
	case *step == 1 && typ == hsCertificateRequest:
		return false, nil
	case *step == 1 && typ == hsCertificate:
		chain, err := parseCertificateMessage(body)
		if err == nil {
			err = refuseHugeRSAKeys(chain)
		}
		out.chain = chain
		*step = 2
		return false, err
	case *step == 2 && typ == hsCertificateVerify:
		// The signature covers the transcript through the Certificate message,
		// which is the whole transcript before this message.
		scheme, sig, err := parseCertificateVerify(body)
		if err != nil {
			return false, err
		}
		if !slices.Contains(offeredSchemes(), scheme) {
			return false, errors.New("tlsprobe: server used a signature algorithm that was not offered")
		}
		out.scheme = scheme
		if err := verifyCertificateVerify(out.chain[0], scheme, sig, transcriptHash(sp.hash, transcript)); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, errors.New("tlsprobe: unexpected TLS handshake message from the server")
}

// probeTLS13 dials the address the failed handshake used, under the same dial
// control and deadline, and reads the server's flight.
func probeTLS13(ctx context.Context, dialer *net.Dialer, remote, host string, alpn []string) (Result, error) {
	conn, err := dialer.DialContext(ctx, "tcp", remote)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	res, err := readTLS13(conn, tls13Params{host: host, alpn: alpn})
	res.LocalAddress = conn.LocalAddr().String()
	return res, err
}
