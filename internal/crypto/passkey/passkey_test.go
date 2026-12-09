// SPDX-License-Identifier: BUSL-1.1

package passkey

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
)

//go:embed testdata/*.json
var transcripts embed.FS

type publicTranscript struct {
	Registration           json.RawMessage
	Assertion              json.RawMessage
	AssertionAuthenticator struct {
		RPID      string `json:"rpId"`
		Flags     byte   `json:"flags"`
		SignCount uint32 `json:"signCount"`
	}
}

func sequence(from byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

func loadTranscript(name string) (publicTranscript, error) {
	data, err := transcripts.ReadFile("testdata/" + name)
	if err != nil {
		return publicTranscript{}, err
	}
	var v publicTranscript
	if err := json.Unmarshal(data, &v); err != nil {
		return publicTranscript{}, err
	}
	if len(v.Assertion) > 0 {
		// Chromium signs the SHA-256 of the relying party name, one flag byte
		// and a four-byte counter. Keep those public fields readable in the
		// captures. The original signatures verify the reconstructed wire bytes.
		fields := v.AssertionAuthenticator
		rp := sha256.Sum256([]byte(fields.RPID))
		wire := append(rp[:], fields.Flags)
		wire = binary.BigEndian.AppendUint32(wire, fields.SignCount)
		var assertion map[string]any
		if err := json.Unmarshal(v.Assertion, &assertion); err != nil {
			return publicTranscript{}, err
		}
		response, ok := assertion["response"].(map[string]any)
		if !ok || fields.RPID == "" {
			return publicTranscript{}, errors.New("missing public authenticator fields in captured assertion")
		}
		response["authenticatorData"] = base64.RawURLEncoding.EncodeToString(wire)
		v.Assertion, err = json.Marshal(assertion)
		if err != nil {
			return publicTranscript{}, err
		}
	}
	return v, nil
}

func readTranscript(t *testing.T, name string) publicTranscript {
	t.Helper()
	v, err := loadTranscript(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The fixture contains only the browser's public responses. The authenticator
// created its credential and then signed a different challenge in the same tab.
func TestKnownAnswer(t *testing.T) {
	party, err := PartyForOrigin("http://localhost:18765")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"chromium-es256.json", "rs256.json"} {
		t.Run(file, func(t *testing.T) {
			v := readTranscript(t, file)
			key, err := party.VerifyRegistration(sequence(1), v.Registration)
			if err != nil {
				t.Fatal(err)
			}
			assertion, err := party.VerifyAssertion(sequence(33), sequence(65), key, v.Assertion)
			if err != nil || assertion.Counter != 2 {
				t.Fatalf("signed assertion: %+v %v", assertion, err)
			}
			if _, err := party.VerifyRegistration(sequence(2), v.Registration); err == nil {
				t.Fatal("accepted a different registration challenge")
			}
			if _, err := party.VerifyAssertion(sequence(34), sequence(65), key, v.Assertion); err == nil {
				t.Fatal("accepted a different login challenge")
			}
			if _, err := party.VerifyAssertion(sequence(33), sequence(66), key, v.Assertion); err == nil {
				t.Fatal("accepted a different account")
			}
			other, _ := PartyForOrigin("http://localhost:18766")
			if _, err := other.VerifyAssertion(sequence(33), sequence(65), key, v.Assertion); err == nil {
				t.Fatal("accepted a different port")
			}
		})
	}
}

func TestRegistrationRequiresUserVerificationAndExactRelyingPartyHash(t *testing.T) {
	party, err := PartyForOrigin("http://localhost:18765")
	if err != nil {
		t.Fatal(err)
	}
	// Chromium formed this real CTAP2 response with a touch-only USB
	// authenticator. It has the UP flag and no UV flag.
	presence := readTranscript(t, "chromium-presence-only.json")
	if _, err := party.VerifyRegistration(sequence(1), presence.Registration); err == nil {
		t.Fatal("accepted a touch without user verification")
	}
	browser := readTranscript(t, "chromium-es256.json")
	party.id = "other.example.org"
	if _, err := party.VerifyRegistration(sequence(1), browser.Registration); err == nil {
		t.Fatal("accepted authenticator data for a different relying party")
	}
}

func TestRegistrationRequiresDiscoverabilityWhenReported(t *testing.T) {
	party, err := PartyForOrigin("http://localhost:18765")
	if err != nil {
		t.Fatal(err)
	}
	v := readTranscript(t, "chromium-es256.json")
	var registration map[string]json.RawMessage
	if err := json.Unmarshal(v.Registration, &registration); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		extensions string
		accepted   bool
	}{
		{`{}`, true}, {`{"credProps":{}}`, true}, {`{"credProps":{"rk":true}}`, true},
		{`{"credProps":{"rk":false}}`, false}, {`{"credProps":{"rk":"true"}}`, false}, {`{"credProps":null}`, false},
	} {
		registration["clientExtensionResults"] = json.RawMessage(tc.extensions)
		response, err := json.Marshal(registration)
		if err != nil {
			t.Fatal(err)
		}
		_, err = party.VerifyRegistration(sequence(1), response)
		if tc.accepted != (err == nil) {
			t.Errorf("reported properties %s, accepted=%t: %v", tc.extensions, err == nil, err)
		}
	}
}

func TestRelyingParty(t *testing.T) {
	for _, input := range []string{"https://127.0.0.1", "https://[::1]:8443", "http://console.example.org", "https://co.uk", "https://github.io", "https://console.test/path", "https://user@console.test", "http://localhost?x=1"} {
		if _, err := PartyForOrigin(input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	for input, want := range map[string]string{"https://Console.Example.org:443": "https://console.example.org", "http://localhost:80": "http://localhost", "https://admin.corp:8443": "https://admin.corp:8443"} {
		got, err := PartyForOrigin(input)
		if err != nil || got.Origin() != want {
			t.Errorf("origin for %q = %v, %v", input, got, err)
		}
	}
}

func TestCounterHighWater(t *testing.T) {
	for _, c := range []struct {
		old, observed, want uint32
		warn                bool
	}{
		{0, 0, 0, false}, {0, 2, 2, false}, {2, 3, 3, false}, {3, 2, 3, true}, {3, 0, 3, false},
	} {
		high, warn := AdvanceCounter(c.old, c.observed)
		if high != c.want || warn != c.warn {
			t.Errorf("%d -> %d: high=%d warn=%v", c.old, c.observed, high, warn)
		}
	}
}

func FuzzWebAuthnCeremonies(f *testing.F) {
	var registration json.RawMessage
	for _, name := range []string{"chromium-es256.json", "rs256.json", "chromium-presence-only.json"} {
		seed, err := loadTranscript(name)
		if err != nil {
			f.Fatal(err)
			return
		}
		if name == "chromium-es256.json" {
			registration = seed.Registration
		}
		f.Add([]byte(seed.Registration))
		if len(seed.Assertion) > 0 {
			f.Add([]byte(seed.Assertion))
		}
	}
	party, err := PartyForOrigin("http://localhost:18765")
	if err != nil {
		f.Fatal(err)
		return
	}
	key, err := party.VerifyRegistration(sequence(1), registration)
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = party.VerifyRegistration(sequence(1), raw)
		_, _ = AssertionID(raw)
		_, _ = party.VerifyAssertion(sequence(33), sequence(65), key, raw)
	})
}
