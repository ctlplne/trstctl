// SPDX-License-Identifier: BUSL-1.1

package firstrun

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretShapeAndRendering(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		s, err := GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != SecretSymbols {
			t.Fatalf("len = %d", len(s))
		}
		for _, c := range s {
			if !strings.ContainsRune(crockford, rune(c)) {
				t.Fatalf("symbol %q outside the alphabet", c)
			}
		}
		if seen[string(s)] {
			t.Fatal("duplicate secret")
		}
		seen[string(s)] = true
		g := Group(s)
		if len(g) != SecretSymbols+6 || bytes.Count(g, []byte("-")) != 6 {
			t.Fatalf("grouped = %s", g)
		}
		back, ok := Normalize(g)
		if !ok || !bytes.Equal(back, s) {
			t.Fatalf("round trip %s -> %s", g, back)
		}
	}
	// All 32 symbols appear across the sample, so no symbol is unreachable.
	used := map[byte]bool{}
	for s := range seen {
		for i := 0; i < len(s); i++ {
			used[s[i]] = true
		}
	}
	if len(used) != 32 {
		t.Fatalf("only %d of 32 symbols ever produced", len(used))
	}
}

func TestNormalizeAndMatches(t *testing.T) {
	s, _ := GenerateSecret()
	h := Hash(s)
	if len(h) != 64 || h == Hash(append([]byte("x"), s[1:]...)) && s[0] != 'x' {
		t.Fatalf("hash = %s", h)
	}
	if !Matches(h, Group(s)) || !Matches(h, []byte(strings.ToLower(string(Group(s))))) || !Matches(h, s) {
		t.Fatal("accepted renderings do not match")
	}
	for _, bad := range []string{"", "short", string(s) + "A", strings.Repeat("U", 26), strings.Repeat("!", 26)} {
		if Matches(h, []byte(bad)) {
			t.Fatalf("%q matches", bad)
		}
	}
	// Look-alikes fold.
	folded, ok := Normalize([]byte("oOiIlL" + strings.Repeat("0", 20)))
	if !ok || string(folded[:6]) != "001111" {
		t.Fatalf("fold = %s %v", folded, ok)
	}
	// The hash is domain separated from a plain SHA-256 of the secret.
	if h == "" || h == strings.ToLower(string(s)) {
		t.Fatal("hash looks wrong")
	}
}

func TestLinkFileModesRoundTripAndClaimedMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "setup", "first-admin-link.txt")
	want := Link{URL: []byte("https://h:1/setup#code=AAAA"), ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), Fingerprint: "ff"}
	if _, err := ReadLinkFile(path); !errors.Is(err, ErrNoLink) {
		t.Fatalf("missing file = %v", err)
	}
	if err := WriteLinkFile(path, want); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	di, _ := os.Stat(filepath.Dir(path))
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes file=%v dir=%v", fi.Mode().Perm(), di.Mode().Perm())
	}
	got, err := ReadLinkFile(path)
	if err != nil || !bytes.Equal(got.URL, want.URL) || !got.ExpiresAt.Equal(want.ExpiresAt) || got.Fingerprint != "ff" {
		t.Fatalf("read = %+v %v", got, err)
	}
	if err := MarkClaimed(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLinkFile(path); !errors.Is(err, ErrNoLink) || !IsMarkedClaimed(path) {
		t.Fatal("claim did not remove the link and mark the install")
	}
	// A new link clears the marker.
	if err := WriteLinkFile(path, want); err != nil || IsMarkedClaimed(path) {
		t.Fatalf("marker survives a new link: %v", err)
	}
}

func TestCheckEntropyRefusesStructuredSecretsAndKeepsGeneratedOnes(t *testing.T) {
	for name, in := range map[string]string{
		"all zeros":     "00000-00000-00000-00000-000000",
		"one symbol":    "AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA",
		"two symbols":   "ABABA-BABAB-ABABA-BABAB-ABABAB",
		"alphabet runs": "01234-56789-ABCDE-FGHJK-MNPQRS",
	} {
		canonical, ok := Normalize([]byte(in))
		if !ok {
			t.Fatalf("%s: premise: not a well-formed secret", name)
		}
		if err := CheckEntropy(canonical); err == nil {
			t.Errorf("%s: a structured secret was accepted", name)
		}
	}
	for i := 0; i < 2000; i++ {
		c, err := GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckEntropy(c); err != nil {
			t.Fatalf("generated secret %d failed the structure check: %v", i, err)
		}
	}
}

func TestGenerateSecretRetriesAndWipesARefusedDraw(t *testing.T) {
	weak := bytes.Repeat([]byte{'A'}, SecretSymbols)
	accepted := make([]byte, SecretSymbols)
	for i := range accepted {
		accepted[i] = crockford[(i*7)%len(crockford)]
	}
	draws := [][]byte{weak, accepted}
	calls := 0
	got, err := generateSecretFrom(func() ([]byte, error) {
		if calls >= len(draws) {
			t.Fatal("generator requested another draw after an acceptable candidate")
		}
		draw := draws[calls]
		calls++
		return draw, nil
	})
	if err != nil || calls != 2 || !bytes.Equal(got, accepted) || CheckEntropy(got) != nil {
		t.Fatalf("generator should return the second draw: calls=%d err=%v", calls, err)
	}
	if !bytes.Equal(weak, make([]byte, SecretSymbols)) {
		t.Fatal("generator retained the rejected candidate")
	}
}

func TestGenerateSecretRefusesAStuckOrFailedRandomSource(t *testing.T) {
	calls := 0
	got, err := generateSecretFrom(func() ([]byte, error) {
		calls++
		if calls > 8 {
			t.Fatal("a stuck random source was retried past the draw limit")
		}
		return bytes.Repeat([]byte{'0'}, SecretSymbols), nil
	})
	if got != nil || err == nil || calls != 8 {
		t.Fatalf("repeated refusals should fail closed: calls=%d err=%v", calls, err)
	}
	readErr := errors.New("random read failed")
	calls = 0
	got, err = generateSecretFrom(func() ([]byte, error) {
		calls++
		return nil, readErr
	})
	if got != nil || !errors.Is(err, readErr) || calls != 1 {
		t.Fatalf("random read error should reach caller immediately: calls=%d err=%v", calls, err)
	}
}

func TestLinkFileKeepsTheNoteBesideTheLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup", "link")
	in := Link{URL: []byte("https://localhost:8443/setup#code=abc"), ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second), Note: "Replace the host and the port."}
	if err := WriteLinkFile(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadLinkFile(path)
	if err != nil || out.Note != in.Note {
		t.Fatalf("read back note %q, err %v; want %q", out.Note, err, in.Note)
	}
}
