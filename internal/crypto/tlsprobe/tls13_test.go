// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8448 section 3 gives the bytes of a complete 1-RTT exchange.
func TestTLS13KeyScheduleMatchesRFC8448(t *testing.T) {
	clientPriv, err := ecdh.X25519().NewPrivateKey(mustHex(t, "49 af 42 ba 7f 79 94 85 2d 71 3e f2 78 4b cb ca a7 91 1d e2 6a dc 56 42 cb 63 45 40 e7 ea 50 05"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(clientPriv.PublicKey().Bytes()); got != "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c" {
		t.Fatalf("client public key %s", got)
	}
	serverPub, err := ecdh.X25519().NewPublicKey(mustHex(t, "c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6 72 e1 56 d6 cc 25 3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f"))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d 35 e6 d6 3f 53 75 63 ef d4 62 72 90 0f 89 49 2d"); !bytes.Equal(shared, want) {
		t.Fatalf("shared secret %x", shared)
	}
	early, err := hkdf.Extract(sha256.New, make([]byte, 32), nil)
	if err != nil || !bytes.Equal(early, mustHex(t, "33 ad 0a 1c 60 7e c0 3b 09 e6 cd 98 93 68 0c e2 10 ad f3 00 aa 1f 26 60 e1 b2 2e 10 f1 70 f9 2a")) {
		t.Fatalf("early secret %x (%v)", early, err)
	}
	hs, err := handshakeSecret(sha256.New, shared)
	if err != nil || !bytes.Equal(hs, mustHex(t, "1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b 01 04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac")) {
		t.Fatalf("handshake secret %x (%v)", hs, err)
	}
	trafficSecret := mustHex(t, "b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38")
	key, err := expandLabel(sha256.New, trafficSecret, "key", nil, 16)
	if err != nil || !bytes.Equal(key, mustHex(t, "3f ce 51 60 09 c2 17 27 d0 f2 e4 e8 6e e4 03 bc")) {
		t.Fatalf("server handshake key %x (%v)", key, err)
	}
	iv, err := expandLabel(sha256.New, trafficSecret, "iv", nil, 12)
	if err != nil || !bytes.Equal(iv, mustHex(t, "5d 31 3e b2 67 12 76 ee 13 00 0b 30")) {
		t.Fatalf("server handshake iv %x (%v)", iv, err)
	}
}

// ---- a small TLS 1.3 server that proves possession of an ECDSA key ----

type testServerOptions struct {
	suite      uint16
	retry      bool // answer the first ClientHello with a HelloRetryRequest that carries a cookie
	cookieOnly bool // that request names no group, so the client repeats both shares
	x25519Only bool // pick the X25519 share even when a hybrid one was offered
	alpn       string
	badSig     bool // corrupt the CertificateVerify signature
	otherKey   bool // sign with a key other than the certificate's
	cert       []byte
	key        *ecdsa.PrivateKey
}

func newTestServerIdentity(t testing.TB) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "reader.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"reader.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

type testClientHello struct {
	sessionID []byte
	shares    map[uint16][]byte
	sigAlgs   []uint16
	alpn      []string
	cookie    []byte
	host      string
}

func parseTestClientHello(t testing.TB, msg []byte) testClientHello {
	t.Helper()
	r := wireReader{b: msg[4:]}
	r.u16()
	r.take(32)
	out := testClientHello{sessionID: slices.Clone(r.vec8()), shares: map[uint16][]byte{}}
	r.vec16()
	r.vec8()
	exts := wireReader{b: r.vec16()}
	for len(exts.b) > 0 {
		typ, data := exts.u16(), wireReader{b: exts.vec16()}
		switch typ {
		case extKeyShare:
			list := wireReader{b: data.vec16()}
			for len(list.b) > 0 {
				g := list.u16()
				out.shares[g] = slices.Clone(list.vec16())
			}
		case extSignatureAlgorithms:
			list := wireReader{b: data.vec16()}
			for len(list.b) > 0 {
				out.sigAlgs = append(out.sigAlgs, list.u16())
			}
		case extALPN:
			list := wireReader{b: data.vec16()}
			for len(list.b) > 0 {
				out.alpn = append(out.alpn, string(list.vec8()))
			}
		case extCookie:
			out.cookie = slices.Clone(data.vec16())
		case extServerName:
			list := wireReader{b: data.vec16()}
			list.u8()
			out.host = string(list.vec16())
		}
	}
	if r.bad || exts.bad {
		t.Error("test server could not parse the ClientHello")
	}
	return out
}

func readTestRecord(c net.Conn) (uint8, []byte, error) {
	h := make([]byte, 5)
	if _, err := c.Read(h); err != nil {
		return 0, nil, err
	}
	body := make([]byte, int(h[3])<<8|int(h[4]))
	for n := 0; n < len(body); {
		m, err := c.Read(body[n:])
		if err != nil {
			return 0, nil, err
		}
		n += m
	}
	return h[0], body, nil
}

func testServerHello(random, sessionID []byte, suite, group uint16, share, cookie []byte, retry bool) []byte {
	var b wireBuilder
	b.u16(0x0303)
	b.raw(random)
	b.vec8(func(w *wireBuilder) { w.raw(sessionID) })
	b.u16(suite)
	b.u8(0)
	b.vec16(func(w *wireBuilder) {
		w.extension(extSupportedVersions, func(w *wireBuilder) { w.u16(tls.VersionTLS13) })
		if group != 0 {
			w.extension(extKeyShare, func(w *wireBuilder) {
				w.u16(group)
				if !retry {
					w.vec16(func(w *wireBuilder) { w.raw(share) })
				}
			})
		}
		if len(cookie) > 0 {
			w.extension(extCookie, func(w *wireBuilder) { w.vec16(func(w *wireBuilder) { w.raw(cookie) }) })
		}
	})
	return append([]byte{hsServerHello, 0, low8(len(b.b) >> 8), low8(len(b.b))}, b.b...)
}

func handshakeMessage(typ uint8, body []byte) []byte {
	return append([]byte{typ, low8(len(body) >> 16), low8(len(body) >> 8), low8(len(body))}, body...)
}

// serveTLS13 answers one connection. wantMLDSA, when true, makes it refuse a
// ClientHello that does not offer an ML-DSA signature algorithm, the way a
// server that holds only an ML-DSA certificate does.
func serveTLS13(t testing.TB, c net.Conn, o testServerOptions, wantMLDSA bool) {
	defer func() { _ = c.Close() }()
	typ, body, err := readTestRecord(c)
	if err != nil || typ != recHandshake {
		return
	}
	hello := parseTestClientHello(t, body)
	if wantMLDSA && !slices.Contains(hello.sigAlgs, sigMLDSA65) {
		_, _ = c.Write([]byte{recAlert, 3, 3, 0, 2, 2, 40})
		return
	}
	suite := o.suite
	if suite == 0 {
		suite = tls.TLS_AES_128_GCM_SHA256
	}
	sp, _ := suiteFor(suite)
	transcript := slices.Clone(body)
	if o.retry {
		cookie := []byte("cookie-from-server")
		asked, shares := groupX25519MLKEM768, 1
		if o.cookieOnly {
			asked, shares = 0, 2
		}
		hrr := testServerHello(helloRetryRequestRandom, hello.sessionID, suite, asked, nil, cookie, true)
		transcript = slices.Concat([]byte{hsMessageHash, 0, 0, low8(sp.hash().Size())}, transcriptHash(sp.hash, transcript), hrr)
		_ = writeRecord(c, recHandshake, hrr)
		var second []byte
		for {
			typ, second, err = readTestRecord(c)
			if err != nil {
				return
			}
			if typ == recHandshake {
				break
			}
		}
		hello = parseTestClientHello(t, second)
		if !bytes.Equal(hello.cookie, cookie) || len(hello.shares) != shares {
			t.Errorf("client answered the HelloRetryRequest with cookie %q and %d shares, want %d", hello.cookie, len(hello.shares), shares)
			return
		}
		transcript = append(transcript, second...)
	}
	var group uint16
	var share, shared []byte
	if hybrid, ok := hello.shares[groupX25519MLKEM768]; ok && !o.x25519Only {
		ek, err := mlkem.NewEncapsulationKey768(hybrid[:mlkem.EncapsulationKeySize768])
		if err != nil {
			t.Error(err)
			return
		}
		pqShared, ct := ek.Encapsulate()
		serverX, _ := ecdh.X25519().GenerateKey(rand.Reader)
		clientX, _ := ecdh.X25519().NewPublicKey(hybrid[mlkem.EncapsulationKeySize768:])
		xShared, _ := serverX.ECDH(clientX)
		group, share, shared = groupX25519MLKEM768, append(ct, serverX.PublicKey().Bytes()...), append(pqShared, xShared...)
	} else {
		serverX, _ := ecdh.X25519().GenerateKey(rand.Reader)
		clientX, _ := ecdh.X25519().NewPublicKey(hello.shares[groupX25519])
		xShared, _ := serverX.ECDH(clientX)
		group, share, shared = groupX25519, serverX.PublicKey().Bytes(), xShared
	}
	sh := testServerHello(bytes.Repeat([]byte{9}, 32), hello.sessionID, suite, group, share, nil, false)
	_ = writeRecord(c, recHandshake, sh)
	transcript = append(transcript, sh...)
	secret, _ := serverHandshakeSecret(sp.hash, shared, transcript)
	key, _ := expandLabel(sp.hash, secret, "key", nil, sp.keyLen)
	iv, _ := expandLabel(sp.hash, secret, "iv", nil, 12)
	aead, _ := sp.aead(key)
	seq := uint64(0)
	send := func(msg []byte) {
		nonce := slices.Clone(iv)
		for i, b := range binary.BigEndian.AppendUint64(nil, seq) {
			nonce[4+i] ^= b
		}
		seq++
		plain := append(slices.Clone(msg), recHandshake)
		header := []byte{recApplicationData, 3, 3, low8((len(plain) + aead.Overhead()) >> 8), low8(len(plain) + aead.Overhead())}
		_, _ = c.Write(append(header, aead.Seal(nil, nonce, plain, header)...))
		transcript = append(transcript, msg...)
	}
	var ee wireBuilder
	ee.vec16(func(w *wireBuilder) {
		if o.alpn != "" {
			w.extension(extALPN, func(w *wireBuilder) {
				w.vec16(func(w *wireBuilder) { w.vec8(func(w *wireBuilder) { w.raw([]byte(o.alpn)) }) })
			})
		}
	})
	send(handshakeMessage(hsEncryptedExtensions, ee.b))
	var cert wireBuilder
	cert.u8(0)
	cert.u24(len(o.cert) + 5)
	cert.u24(len(o.cert))
	cert.raw(o.cert)
	cert.u16(0)
	send(handshakeMessage(hsCertificate, cert.b))
	signed := slices.Concat(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00"), transcriptHash(sp.hash, transcript))
	signKey := o.key
	if o.otherKey {
		signKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	digest := sha256.Sum256(signed)
	sig, _ := ecdsa.SignASN1(rand.Reader, signKey, digest[:])
	if o.badSig {
		sig[len(sig)-1] ^= 1
	}
	var cv wireBuilder
	cv.u16(sigECDSAP256)
	cv.vec16(func(w *wireBuilder) { w.raw(sig) })
	send(handshakeMessage(hsCertificateVerify, cv.b))
	// A real server now sends Finished; this one waits for the client to hang up.
	_, _, _ = readTestRecord(c)
}

func startTestServer(t testing.TB, o testServerOptions, wantMLDSA bool) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	conns := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns++
			mu.Unlock()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			go serveTLS13(t, c, o, wantMLDSA)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return conns }
}

func TestTLS13ReaderReadsOwnServer(t *testing.T) {
	cert, key := newTestServerIdentity(t)
	cases := []struct {
		name  string
		opts  testServerOptions
		group string
	}{
		{"aes128 hybrid", testServerOptions{}, "X25519MLKEM768"},
		{"aes256 hybrid", testServerOptions{suite: tls.TLS_AES_256_GCM_SHA384}, "X25519MLKEM768"},
		{"chacha20 hybrid", testServerOptions{suite: tls.TLS_CHACHA20_POLY1305_SHA256}, "X25519MLKEM768"},
		{"x25519 only", testServerOptions{x25519Only: true}, ""},
		{"retry request", testServerOptions{retry: true}, "X25519MLKEM768"},
		{"retry request for a cookie only", testServerOptions{retry: true, cookieOnly: true}, "X25519MLKEM768"},
		{"alpn", testServerOptions{alpn: "h2"}, "X25519MLKEM768"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.cert, tc.opts.key = cert, key
			addr, _ := startTestServer(t, tc.opts, false)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			res, err := readTLS13(conn, tls13Params{host: "reader.test", alpn: []string{"h2", "http/1.1"}})
			if err != nil {
				t.Fatal(err)
			}
			wantSuite := tc.opts.suite
			if wantSuite == 0 {
				wantSuite = tls.TLS_AES_128_GCM_SHA256
			}
			if len(res.PeerCertificates) != 1 || !bytes.Equal(res.PeerCertificates[0], cert) || res.KeyExchangeGroup != tc.group ||
				res.CipherSuite != wantSuite || res.TLSVersion != tls.VersionTLS13 || res.NegotiatedProtocol != tc.opts.alpn ||
				res.SignatureScheme != "ecdsa_secp256r1_sha256" {
				t.Fatalf("unexpected result %+v", res)
			}
		})
	}
}

func TestTLS13ReaderRequiresProofOfKey(t *testing.T) {
	cert, key := newTestServerIdentity(t)
	for name, o := range map[string]testServerOptions{
		"corrupt signature": {badSig: true},
		"another key":       {otherKey: true},
	} {
		t.Run(name, func(t *testing.T) {
			o.cert, o.key = cert, key
			addr, _ := startTestServer(t, o, false)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if res, err := readTLS13(conn, tls13Params{host: "reader.test"}); err == nil || len(res.PeerCertificates) != 0 {
				t.Fatalf("a server that cannot prove its key was accepted: %+v", res)
			}
		})
	}
}

// A server that refuses Go's ClientHello (no ML-DSA offered) is read by the
// built-in reader, on the address the first attempt connected to.
func TestProbeFallsBackToTLS13Reader(t *testing.T) {
	cert, key := newTestServerIdentity(t)
	// The server wants ML-DSA, but holds an ECDSA key here, so it accepts the
	// reader's ClientHello by the ML-DSA offer alone.
	addr, conns := startTestServerWithMLDSA(t, testServerOptions{cert: cert, key: key})
	var dialed []string
	var mu sync.Mutex
	control := func(network, address string, _ syscall.RawConn) error {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		return nil
	}
	res, err := Probe(context.Background(), addr, WithDialControl(control), WithServerName("reader.test"), WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(res.PeerCertificates) != 1 || !bytes.Equal(res.PeerCertificates[0], cert) || res.KeyExchangeGroup != "X25519MLKEM768" || res.SignatureScheme == "" {
		t.Fatalf("unexpected result %+v", res)
	}
	if conns() != 2 || len(dialed) != 2 || dialed[0] != addr || dialed[1] != addr {
		t.Fatalf("connections %d, dial control saw %v", conns(), dialed)
	}
}

func TestProbeDoesNotUseReaderAfterApplicationUpgrade(t *testing.T) {
	cert, key := newTestServerIdentity(t)
	for name, opts := range map[string][]Option{
		"pre-handshake upgrade": {WithPreHandshake(func(context.Context, net.Conn) error { return nil })},
		"capped at TLS 1.2":     {WithMaxVersion(TLSVersion12)},
	} {
		t.Run(name, func(t *testing.T) {
			addr, _ := startTestServerWithMLDSA(t, testServerOptions{cert: cert, key: key})
			if _, err := Probe(context.Background(), addr, append(opts, WithTimeout(3*time.Second))...); err == nil {
				t.Fatal("the reader answered where it must not be used")
			}
		})
	}
}

func TestIsMissingSignatureAlgorithm(t *testing.T) {
	if isMissingSignatureAlgorithm(errors.New("remote error: tls: handshake failure")) {
		t.Fatal("a plain error with that text matched")
	}
	if isMissingSignatureAlgorithm(nil) {
		t.Fatal("nil matched")
	}
}

// A real ML-DSA server: OpenSSL 3.5 or newer.
func TestTLS13ReaderReadsOpenSSLMLDSAServer(t *testing.T) {
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	if out, err := exec.Command(path, "list", "-signature-algorithms").CombinedOutput(); err != nil || !bytes.Contains(out, []byte("ML-DSA-65")) { // #nosec G204 -- LookPath-resolved OpenSSL, fixed arguments
		t.Skip("openssl cannot do ML-DSA")
	}
	dir := t.TempDir()
	keyPath, certPath := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	if out, err := exec.Command(path, "req", "-x509", "-newkey", "ML-DSA-65", "-keyout", keyPath, "-out", certPath, "-nodes", // #nosec G204 -- the installed OpenSSL with fixed arguments and files in the directory of the test (CWE-78)
		"-subj", "/CN=pq.test", "-days", "2", "-addext", "subjectAltName=DNS:pq.test").CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	server := exec.CommandContext(ctx, path, "s_server", "-accept", itoa(port), "-cert", certPath, "-key", keyPath, "-tls1_3", "-www") // #nosec G204 -- the installed OpenSSL with fixed arguments and files in the directory of the test (CWE-78)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = server.Wait() })
	addr := "127.0.0.1:" + itoa(port)
	var res Result
	for i := 0; i < 50; i++ {
		if res, err = Probe(context.Background(), addr, WithServerName("pq.test"), WithTimeout(3*time.Second)); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("probe of an ML-DSA server: %v", err)
	}
	leaf, err := x509.ParseCertificate(res.PeerCertificates[0])
	if err != nil || leaf.Subject.CommonName != "pq.test" || res.SignatureScheme != "ML-DSA-65" || res.KeyExchangeGroup != "X25519MLKEM768" || res.TLSVersion != tls.VersionTLS13 {
		t.Fatalf("unexpected result %+v (%v)", res, err)
	}
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

// ---- bounds ----

func TestHandshakeStreamBoundsMessages(t *testing.T) {
	var s handshakeStream
	if err := s.add(bytes.Repeat([]byte{0}, tls13MaxMessage+5)); err == nil {
		t.Fatal("an oversized buffer was accepted")
	}
	s = handshakeStream{}
	_ = s.add([]byte{hsCertificate, 0xff, 0xff, 0xff})
	if _, _, err := s.pop(); err == nil {
		t.Fatal("a message longer than the bound was accepted")
	}
}

func TestParseCertificateMessageBounds(t *testing.T) {
	var b wireBuilder
	b.u8(0)
	b.u24(tls13MaxChain + 1)
	_ = b
	var list wireBuilder
	for i := 0; i < tls13MaxChain+1; i++ {
		list.u24(1)
		list.u8(1)
		list.u16(0)
	}
	var body wireBuilder
	body.u8(0)
	body.u24(len(list.b))
	body.raw(list.b)
	if _, err := parseCertificateMessage(body.b); err == nil {
		t.Fatal("a chain longer than the bound was accepted")
	}
	if _, err := parseCertificateMessage([]byte{0, 0, 0, 5, 1}); err == nil {
		t.Fatal("a truncated message was accepted")
	}
}

func FuzzTLS13ServerMessages(f *testing.F) {
	f.Add([]byte{0, 0})
	f.Add(testServerHello(bytes.Repeat([]byte{1}, 32), nil, tls.TLS_AES_128_GCM_SHA256, groupX25519, make([]byte, 32), nil, false)[4:])
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = parseServerHello(data, true)
		_, _ = parseEncryptedExtensions(data, []string{"h2"})
		_, _ = parseCertificateMessage(data)
		_, _, _ = parseCertificateVerify(data)
		var s handshakeStream
		if s.add(data) == nil {
			for {
				if _, ok, err := s.pop(); !ok || err != nil {
					break
				}
			}
		}
	})
}

// FuzzTLS13ServerStream feeds arbitrary bytes to the reader as the server's
// side of the connection.
func FuzzTLS13ServerStream(f *testing.F) {
	f.Add([]byte{recHandshake, 3, 3, 0, 4, hsServerHello, 0, 0, 0})
	f.Add([]byte{recAlert, 3, 3, 0, 2, 2, 40})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = readTLS13(&scriptedConn{r: bytes.NewReader(data)}, tls13Params{host: "fuzz.test"})
	})
}

type scriptedConn struct{ r *bytes.Reader }

func (c *scriptedConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *scriptedConn) Write(p []byte) (int, error) { return len(p), nil }

// startTestServerWithMLDSA starts a server that, like one holding only an
// ML-DSA certificate, answers a ClientHello without ML-DSA with an alert.
func startTestServerWithMLDSA(t testing.TB, o testServerOptions) (string, func() int) {
	return startTestServer(t, o, true)
}
