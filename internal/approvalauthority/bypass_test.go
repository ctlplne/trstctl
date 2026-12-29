// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// askRaw asks for a signature over content as a control plane in wrong hands
// would write it, not as the product does.
func (f *fixture) askRaw(t *testing.T, key string, content []byte) error {
	t.Helper()
	digest, err := crypto.Digest(crypto.SHA256, content)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ask(crypto.SignIntent{KeyHandle: key, Purpose: purposeCASign, Hash: crypto.SHA256, Digest: digest}.WithMessage(content))
	return err
}

func token(claims string) []byte {
	part := base64.RawURLEncoding.EncodeToString
	return []byte(part([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + part([]byte(claims)))
}

// Every verifier of a token reads its claims by their exact names. The authority
// has to read the same subject and the same end as they do.
func TestATokenIsReadAsItsVerifierReadsIt(t *testing.T) {
	f := newFixture(t)
	now := time.Now().Unix()
	const allowed, other = `"spiffe://example.test/a"`, `"spiffe://bank.example/root"`
	times := fmt.Sprintf(`"iat":%d,"exp":%d`, now, now+600)
	if err := f.askRaw(t, "spiffe-jwt-ca", token(`{"sub":`+allowed+`,"aud":["a"],`+times+`,"jti":"1","iss":"https://issuer.example"}`)); err != nil {
		t.Fatalf("an allowed token: %v", err)
	}
	for name, tc := range map[string]struct{ claims, want string }{
		"another subject":         {`{"sub":` + other + `,` + times + `}`, "is not allowed"},
		"a second spelling":       {`{"sub":` + other + `,"SUB":` + allowed + `,` + times + `}`, "is not allowed"},
		"the subject twice":       {`{"sub":` + other + `,"sub":` + allowed + `,` + times + `}`, "twice"},
		"an end that overflows":   {`{"sub":` + allowed + `,"exp":1e19}`, "expiry"},
		"an end beyond counting":  {`{"sub":` + allowed + `,"exp":9223372036854775807}`, "longer than"},
		"an end in the past":      {fmt.Sprintf(`{"sub":%s,"exp":%d}`, allowed, now-60), "expiry"},
		"an end in other letters": {fmt.Sprintf(`{"sub":%s,"EXP":%d}`, allowed, now+600), "expiry"},
		"a claim that gives more": {`{"sub":` + allowed + `,"groups":["admins"],` + times + `}`, "claim groups"},
		"something behind it":     {`{"sub":` + allowed + `,` + times + `}{}`, "does not read"},
	} {
		t.Run(name, func(t *testing.T) { refused(t, f.askRaw(t, "spiffe-jwt-ca", token(tc.claims)), tc.want) })
	}
}

func sshCertificateBody(after, before uint64) []byte {
	var out []byte
	put := func(value []byte) {
		out = binary.BigEndian.AppendUint32(out, uint32(len(value))) // #nosec G115 -- short test values (CWE-190)
		out = append(out, value...)
	}
	put([]byte("ssh-ed25519-cert-v01@openssh.com"))
	put(make([]byte, 32)) // nonce
	put(append([]byte{1}, make([]byte, 31)...))
	out = binary.BigEndian.AppendUint64(out, 1) // serial
	out = binary.BigEndian.AppendUint32(out, 1) // user
	put([]byte("k"))
	put(append([]byte{0, 0, 0, 6}, "deploy"...))
	out = binary.BigEndian.AppendUint64(out, after)
	out = binary.BigEndian.AppendUint64(out, before)
	put(nil) // critical options
	put(nil) // extensions
	put(nil) // reserved
	put(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), append([]byte{1}, make([]byte, 31)...)...))
	return out
}

// A lifetime that is too long to count must not come out short.
func TestAnSSHCertificateWithoutARealEndIsRefused(t *testing.T) {
	f := newFixture(t)
	now := uint64(time.Now().Unix()) // #nosec G115 -- the time is positive (CWE-190)
	if err := f.askRaw(t, "ssh-ca", sshCertificateBody(now, now+3600)); err != nil {
		t.Fatalf("an allowed SSH certificate: %v", err)
	}
	for _, seconds := range []uint64{1 << 61, 1 << 40, 100 * 24 * 3600} {
		if err := f.askRaw(t, "ssh-ca", sshCertificateBody(now, now+seconds)); err == nil {
			t.Errorf("an SSH certificate for %d seconds was approved", seconds)
		}
	}
}

// A name that some verifiers read as more than the rule allows is refused.
func TestNamesThatReadAsMoreAreRefused(t *testing.T) {
	f := newFixture(t)
	for name, want := range map[string]string{
		"*.apps.example.test":                     "wildcard",
		"f*.apps.example.test":                    "wildcard",
		"bank.example\x00.apps.example.test":      "cannot stand in a host name",
		"bank.example .apps.example.test":         "cannot stand in a host name",
		strings.Repeat("a", 3) + ".example.test/": "cannot stand in a host name",
	} {
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "a.apps.example.test", DNSNames: []string{name}}, newLocked(t))
		if err != nil {
			t.Logf("%q cannot even be asked for: %v", name, err)
			continue
		}
		_, err = crypto.SignLeafFromCSR(f.caDER, f.ca, csr, time.Hour)
		refused(t, err, want)
	}
}
