// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// managedRAIssuer is a stand-in for the managed CA of the default profile.
func (b *raTestBed) managedIssuer(life time.Duration) protocolRAIssuer {
	b.t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "RA test managed CA", life)
	if err != nil {
		b.t.Fatal(err)
	}
	return protocolRAIssuer{CAID: "managed-ca", CertDER: der, ChainDER: [][]byte{der}, Signer: key, Managed: true}
}

func signedBy(t *testing.T, leaf []byte, ca protocolRAIssuer) bool {
	t.Helper()
	return crypto.VerifyLeafSignedByCA(leaf, ca.CertDER) == nil
}

// The RA certificates come from the CA that signs the devices, so a client that
// trusts only that CA can check the replies.
func TestProtocolRACertificatesComeFromTheManagedCA(t *testing.T) {
	bed := newRATestBed(t)
	managed := bed.managedIssuer(5 * 365 * 24 * time.Hour)
	st := bed.state()
	st.deps.issuers = func(context.Context) (protocolRAIssuer, protocolRAIssuer) { return managed, managed }
	id, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"SCEP encryption": id.EncCertDER, "SCEP signing": id.SCEPSignCertDER, "CMP signing": id.CMPSignCertDER} {
		if !signedBy(t, der, managed) {
			t.Errorf("%s certificate is not signed by the managed CA", name)
		}
		if err := crypto.VerifyProtocolRAChain(der, managed.ChainDER, time.Now()); err != nil {
			t.Errorf("%s certificate does not verify under the managed chain: %v", name, err)
		}
	}
	scep, cmp := st.Status()
	if !scep.Managed || !cmp.Managed || scep.CAID != "managed-ca" || scep.Fallback != "" {
		t.Fatalf("status = %+v %+v", scep, cmp)
	}
}

// A CA that cannot vouch for the certificates for a full renewal period is
// not used. The platform CA signs, the reason is kept, and the next check does
// not replace the identity again.
func TestProtocolRAFallsBackWhenTheManagedCARefusesAndRemembers(t *testing.T) {
	bed := newRATestBed(t)
	short := bed.managedIssuer(10 * 24 * time.Hour)
	st := bed.state()
	st.deps.issuers = func(context.Context) (protocolRAIssuer, protocolRAIssuer) { return short, short }
	first, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyLeafSignedByCA(first.CMPSignCertDER, bed.caCertDER); err != nil {
		t.Fatalf("fallback certificate is not from the platform CA: %v", err)
	}
	scep, cmp := st.Status()
	if scep.Managed || cmp.Managed || scep.Fallback != protocolRAFallbackConstraints || cmp.Fallback != protocolRAFallbackConstraints {
		t.Fatalf("status = %+v %+v", scep, cmp)
	}
	second, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.CMPSignCertDER, second.CMPSignCertDER) || !bytes.Equal(first.EncCertDER, second.EncCertDER) {
		t.Fatal("the identity was replaced although the managed CA still refuses")
	}
}

// When the default profile starts to bind a managed CA, the next check issues
// the certificates again from it, for the same keys.
func TestProtocolRAMovesToTheManagedCAKeepingItsKeys(t *testing.T) {
	bed := newRATestBed(t)
	st := bed.state()
	before, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !signedBy(t, before.CMPSignCertDER, st.platformIssuer()) {
		t.Fatal("the first identity should come from the platform CA")
	}
	managed := bed.managedIssuer(5 * 365 * 24 * time.Hour)
	st.deps.issuers = func(context.Context) (protocolRAIssuer, protocolRAIssuer) { return managed, managed }
	after, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !signedBy(t, after.CMPSignCertDER, managed) || !signedBy(t, after.SCEPSignCertDER, managed) {
		t.Fatal("the identity did not move to the managed CA")
	}
	if after.CMPHandle != before.CMPHandle || after.SCEPHandle != before.SCEPHandle {
		t.Fatal("the signer keys changed; only their issuer should")
	}
	b, err := crypto.PublicKeyDERFromCert(before.CMPSignCertDER)
	if err != nil {
		t.Fatal(err)
	}
	a, err := crypto.PublicKeyDERFromCert(after.CMPSignCertDER)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the CMP response key changed")
	}
}

// A database or signer that is away for one check is no verdict: the identity
// in use stays.
func TestProtocolRAKeepsItsIssuerWhenTheAnswerIsUnknown(t *testing.T) {
	bed := newRATestBed(t)
	managed := bed.managedIssuer(5 * 365 * 24 * time.Hour)
	st := bed.state()
	st.deps.issuers = func(context.Context) (protocolRAIssuer, protocolRAIssuer) { return managed, managed }
	before, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.deps.issuers = func(context.Context) (protocolRAIssuer, protocolRAIssuer) {
		return protocolRAIssuer{Unknown: true}, protocolRAIssuer{Unknown: true}
	}
	after, err := st.ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before.CMPSignCertDER, after.CMPSignCertDER) {
		t.Fatal("the identity was replaced while the profile could not be read")
	}
	if scep, _ := st.Status(); !scep.Managed {
		t.Fatal("the status lost the managed CA")
	}
}
