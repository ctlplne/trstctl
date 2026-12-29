// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/kek"
)

// raTestBed is an issuing CA and a stand-in for the signer's key store.
type raTestBed struct {
	t         *testing.T
	wrapper   sealKeyWrapper
	keyFile   string
	caCertDER []byte
	caKey     *crypto.LockedSigner

	mu      sync.Mutex
	keys    map[string]*crypto.LockedSigner
	revoked map[string]bool // by certificate fingerprint
	records [][]byte
	now     time.Time
}

func newRATestBed(t *testing.T) *raTestBed {
	t.Helper()
	dir := t.TempDir()
	wrapper, err := kek.LoadOrCreate(filepath.Join(dir, "kek.bin"))
	if err != nil {
		t.Fatalf("kek: %v", err)
	}
	t.Cleanup(wrapper.Destroy)
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caCert, err := crypto.SelfSignedCACert(caKey, "RA test issuing CA", 5*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &raTestBed{t: t, wrapper: wrapper, keyFile: filepath.Join(dir, "protocol-ra.key"),
		caCertDER: caCert, caKey: caKey, keys: map[string]*crypto.LockedSigner{}, revoked: map[string]bool{}}
}

// state builds one replica's view of the identity.
func (b *raTestBed) state() *protocolRAState {
	return &protocolRAState{keyFile: b.keyFile, wrapper: b.wrapper, deps: protocolRADeps{
		caCertDER: b.caCertDER, caSigner: b.caKey,
		replySigner: func(_ context.Context, handle string, algorithm crypto.Algorithm, create bool) (crypto.DigestSigner, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if key, ok := b.keys[handle]; ok {
				return key, nil
			}
			if !create {
				return nil, errors.New("no such signer key")
			}
			key, err := crypto.GenerateLockedKey(algorithm)
			if err != nil {
				return nil, err
			}
			b.t.Cleanup(key.Destroy)
			b.keys[handle] = key
			return key, nil
		},
		revoked: func(_ context.Context, id *protocolRAIdentity) bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, der := range id.certificates() {
				if b.revoked[raFingerprint(b.t, der)] {
					return true
				}
			}
			return false
		},
		record: func(_ context.Context, id *protocolRAIdentity) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.records = append(b.records, id.certificates()...)
			return nil
		},
		now: func() time.Time {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.now.IsZero() {
				return time.Now()
			}
			return b.now
		},
	}}
}

func raFingerprint(t *testing.T, der []byte) string {
	t.Helper()
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	return info.SHA256Fingerprint
}

// C0153/C0156: the RA identity is three CA-issued end-entity certificates, one
// job each; the reply-signing keys are the signer's; and a SCEP exchange runs
// with the encryption key opening the request and the signing key signing the
// reply.
func TestC0153ProtocolRAIsCAIssuedWithOneJobPerKey(t *testing.T) {
	bed := newRATestBed(t)
	id, err := bed.state().ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(bed.keyFile)
	if err != nil {
		t.Fatalf("sealed RA identity was not written: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("sealed RA identity mode = %o, want 0600", got)
	}
	for _, tc := range []struct {
		name       string
		der        []byte
		enc, sign  bool
		wantKeyAlg string
	}{
		{"SCEP encryption", id.EncCertDER, true, false, "RSA"},
		{"SCEP reply signing", id.SCEPSignCertDER, false, true, "RSA"},
		{"CMP response signing", id.CMPSignCertDER, false, true, "ECDSA"},
	} {
		c, err := certinfo.Inspect(tc.der)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := crypto.VerifyLeafSignedByCA(tc.der, bed.caCertDER); err != nil {
			t.Errorf("%s certificate is not issued by the CA: %v", tc.name, err)
		}
		if c.IsCA || c.KeyUsageCertSign {
			t.Errorf("%s certificate can issue", tc.name)
		}
		if !c.KeyUsageSet || c.KeyUsageEncipher != tc.enc || c.KeyUsageDigitalSig != tc.sign {
			t.Errorf("%s key usage: encipherment=%v signature=%v, want %v/%v", tc.name, c.KeyUsageEncipher, c.KeyUsageDigitalSig, tc.enc, tc.sign)
		}
		if !strings.HasPrefix(c.KeyAlgorithm, tc.wantKeyAlg) {
			t.Errorf("%s key algorithm = %s, want %s", tc.name, c.KeyAlgorithm, tc.wantKeyAlg)
		}
	}
	// The signing keys never reach the sealed file: it holds one private key.
	encPub, err := crypto.PublicKeyDERFromCert(id.EncCertDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, signCert := range [][]byte{id.SCEPSignCertDER, id.CMPSignCertDER} {
		pub, err := crypto.PublicKeyDERFromCert(signCert)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(pub, encPub) {
			t.Fatal("a reply-signing certificate shares the encryption key")
		}
	}
	if len(bed.records) != 3 {
		t.Fatalf("recorded %d certificates, want 3", len(bed.records))
	}

	// A SCEP exchange: encrypt to the encryption certificate, sign the reply
	// with the signer-held key, and verify it as a client.
	clientCert, clientKey, csrDER := newSCEPClient(t, "split-ra-client")
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, id.EncCertDER, "split-ra-txn")
	if err != nil {
		t.Fatal(err)
	}
	req, err := crypto.ParseSCEPRequest(reqDER, id.EncCertDER, id.EncKeyPKCS8)
	if err != nil {
		t.Fatalf("the encryption key did not open the request: %v", err)
	}
	reply, err := crypto.BuildSCEPSuccessWithSigner(clientCert, id.SCEPSignCertDER, id.scepSigner, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.ParseSCEPResponse(reply, clientCert, clientKey); err != nil {
		t.Fatalf("the reply signed by the signer-held key did not verify: %v", err)
	}
	// A request encrypted to the signing certificate is not opened.
	wrong, err := crypto.BuildSCEPRequest(csrDER, clientCert, clientKey, id.SCEPSignCertDER, "split-ra-wrong")
	if err == nil {
		if _, err := crypto.ParseSCEPRequest(wrong, id.EncCertDER, id.EncKeyPKCS8); err == nil {
			t.Fatal("a request encrypted to the signing certificate was opened")
		}
	}
}

// A restart, and a second replica, load the same identity.
func TestC0153ProtocolRAPersistsAndIsSharedByReplicas(t *testing.T) {
	bed := newRATestBed(t)
	first, err := bed.state().ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := bed.state().ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.EncCertDER, second.EncCertDER) || !bytes.Equal(first.EncKeyPKCS8, second.EncKeyPKCS8) ||
		!bytes.Equal(first.SCEPSignCertDER, second.SCEPSignCertDER) || !bytes.Equal(first.CMPSignCertDER, second.CMPSignCertDER) {
		t.Fatal("a restart loaded a different RA identity; cached GetCACert material would stop working")
	}
	// Every replica records what it serves; recording is idempotent, so the
	// inventory still holds three certificates.
	unique := map[string]bool{}
	for _, der := range bed.records {
		unique[raFingerprint(t, der)] = true
	}
	if len(unique) != 3 {
		t.Fatalf("the inventory holds %d RA certificates, want 3", len(unique))
	}

	// Replicas that start together on an empty file settle on one identity.
	race := newRATestBed(t)
	const replicas = 6
	got := make([]*protocolRAIdentity, replicas)
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = race.state().ensure(context.Background())
		}()
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil {
			t.Fatalf("replica %d: %v", i, errs[i])
		}
		if !bytes.Equal(got[i].EncCertDER, got[0].EncCertDER) || !bytes.Equal(got[i].SCEPSignCertDER, got[0].SCEPSignCertDER) {
			t.Fatalf("replica %d settled on a different identity", i)
		}
	}
	if _, err := os.Lstat(race.keyFile + ".rotating"); !os.IsNotExist(err) {
		t.Fatalf("the rotation claim was left behind: %v", err)
	}
}

// A replica can read the old generation, then pause until another replica
// has finished replacing it and released the claim. Reproduce that ordering
// without relying on goroutine scheduling.
func TestProtocolRAStaleClaimDoesNotOverwriteWinner(t *testing.T) {
	bed := newRATestBed(t)
	ctx := context.Background()
	first, err := bed.state().ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stale := bed.state()
	check := func(previous, winner *protocolRAIdentity, revoked bool) {
		t.Helper()
		before, err := os.ReadFile(bed.keyFile)
		if err != nil {
			t.Fatal(err)
		}
		if id, done, err := stale.replace(ctx, previous, revoked); err != nil || done || id != nil {
			t.Fatalf("late replica replaced a newer generation: done=%t err=%v", done, err)
		}
		after, err := os.ReadFile(bed.keyFile)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("winner's sealed file changed: %v", err)
		}
		got, err := stale.ensure(ctx)
		if err != nil || !bytes.Equal(got.EncCertDER, winner.EncCertDER) ||
			!bytes.Equal(got.SCEPSignCertDER, winner.SCEPSignCertDER) || !bytes.Equal(got.CMPSignCertDER, winner.CMPSignCertDER) {
			t.Fatalf("late replica did not adopt the winner: %v", err)
		}
	}
	// The loser saw no file when it started.
	check(nil, first, false)
	// Both replicas then saw the same revoked certificate. Only the first
	// may issue a replacement and change the signer handles.
	bed.revoked[raFingerprint(t, first.SCEPSignCertDER)] = true
	second, err := bed.state().ensure(ctx)
	if err != nil || bytes.Equal(second.SCEPSignCertDER, first.SCEPSignCertDER) {
		t.Fatalf("failed to replace revoked generation: %v", err)
	}
	check(first, second, true)
}

func TestProtocolRARequiresSealedStoreAndIssuingCA(t *testing.T) {
	bed := newRATestBed(t)
	st := bed.state()
	st.wrapper = nil
	if _, err := st.ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "KEK") {
		t.Fatalf("an RA identity without a KEK must fail closed and say so, got %v", err)
	}
	st = bed.state()
	st.deps.caSigner = nil
	if _, err := st.ensure(context.Background()); err == nil {
		t.Fatal("an RA identity without the issuing CA must fail closed")
	}
}

// C0153/C0156: the old single self-signed identity is replaced; a running
// server renews before expiry, keeps the signer keys, and picks the new
// identity up on every replica; a revoked certificate brings new keys.
func TestC0156ProtocolRARotatesWhileRunning(t *testing.T) {
	bed := newRATestBed(t)

	// A file from before the fix: one self-signed certificate, one key.
	legacyCert, legacyKey, err := newProtocolTransportIdentity("trstctl Protocol RA")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveSealedTransportIdentity(bed.keyFile, bed.wrapper, protocolRAAAD, legacyCert, legacyKey, os.Link); err != nil {
		t.Fatal(err)
	}
	running := bed.state()
	first, err := running.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.EncCertDER, legacyCert) || bytes.Equal(first.EncKeyPKCS8, legacyKey) {
		t.Fatal("the self-signed RA identity was kept")
	}
	other := bed.state()
	if _, err := other.ensure(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Nothing is due: a check changes nothing.
	again, err := running.ensure(context.Background())
	if err != nil || again != first {
		t.Fatalf("a check with nothing due replaced the identity: %v", err)
	}

	// Inside the renewal window the running server replaces the certificates
	// and the encryption key, and keeps the keys the signer holds.
	bed.mu.Lock()
	bed.now = time.Now().Add(protocolRACertTTL - protocolRARenewBefore + time.Hour)
	bed.mu.Unlock()
	renewed, err := running.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(renewed.EncCertDER, first.EncCertDER) || bytes.Equal(renewed.EncKeyPKCS8, first.EncKeyPKCS8) {
		t.Fatal("the encryption key was not replaced at renewal")
	}
	if bytes.Equal(renewed.SCEPSignCertDER, first.SCEPSignCertDER) || bytes.Equal(renewed.CMPSignCertDER, first.CMPSignCertDER) {
		t.Fatal("the signing certificates were not reissued at renewal")
	}
	if renewed.SCEPHandle != first.SCEPHandle || renewed.CMPHandle != first.CMPHandle {
		t.Fatal("an ordinary renewal replaced the signer-held keys")
	}
	if running.Identity() != renewed {
		t.Fatal("the running server does not serve the renewed identity")
	}
	bed.mu.Lock()
	bed.now = time.Time{}
	bed.mu.Unlock()
	// The other replica picks it up at its next check.
	if picked, err := other.ensure(context.Background()); err != nil || !bytes.Equal(picked.EncCertDER, renewed.EncCertDER) {
		t.Fatalf("the other replica did not pick up the renewed identity: %v", err)
	}

	// An operator revokes the reply-signing certificate: new keys everywhere.
	bed.mu.Lock()
	bed.revoked[raFingerprint(t, renewed.SCEPSignCertDER)] = true
	bed.mu.Unlock()
	replaced, err := running.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if replaced.SCEPHandle == renewed.SCEPHandle || replaced.CMPHandle == renewed.CMPHandle {
		t.Fatal("a revoked identity kept its signer keys")
	}
	oldPub, _ := crypto.PublicKeyDERFromCert(renewed.SCEPSignCertDER)
	newPub, _ := crypto.PublicKeyDERFromCert(replaced.SCEPSignCertDER)
	if bytes.Equal(oldPub, newPub) || bytes.Equal(replaced.EncKeyPKCS8, renewed.EncKeyPKCS8) {
		t.Fatal("a revoked identity kept a key")
	}
	if _, err := os.Lstat(bed.keyFile + ".rotating"); !os.IsNotExist(err) {
		t.Fatalf("the rotation claim was left behind: %v", err)
	}
}
