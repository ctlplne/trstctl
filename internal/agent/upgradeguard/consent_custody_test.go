// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package upgradeguard

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// The owner withdrew the consent on Windows with `upgrade-setup --off`. The MSI
// remembers ALLOWUPGRADES=1 in the registry, so its next repair or update runs
// the component AgentUpgradeConsent again: Windows Installer looks for the key
// "allow" in the section [upgrade], does not find it (Write leaves no section)
// and adds both at the end of the file.
func TestAWithdrawnConsentStaysWithdrawnThroughTheInstaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.conf")
	if err := (Consent{Allow: false}).Write(path); err != nil { // upgrade-setup --off
		t.Fatal(err)
	}
	if c, err := ReadConsent(path); err != nil || c.Allow {
		t.Fatalf("after --off: %+v %v", c, err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- a file of this test (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("[upgrade]\r\nallow=yes\r\n"); err != nil { // WriteIniValues, action createLine
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path) // #nosec G304 -- a file of this test (CWE-22)
	c, err := ReadConsent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Allow {
		t.Fatalf("the withdrawn consent counts as given again; the file says:\n%s", raw)
	}
}

// The key file is judged by one look at its name and read by another. Whoever
// may rename in its folder shows the guard a good file and has it read theirs.
func TestThePublisherKeyIsReadFromTheFileThatWasJudged(t *testing.T) {
	dir := t.TempDir()
	_, good, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	_, foreign, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	named, theirs, spare := filepath.Join(dir, "publisher.pub"), filepath.Join(dir, "theirs.pub"), filepath.Join(dir, "spare")
	if err := os.WriteFile(named, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	// 0666 stands in for "belongs to another account": this test has only one.
	if err := os.Chmod(theirs, 0o666); err != nil { // #nosec G302 -- the file that another account may write is what the test is about (CWE-276)
		t.Fatal(err)
	}
	if _, err := (Consent{Allow: true, PublisherKeyFile: theirs}).Keys(); err == nil {
		t.Fatal("control: their file is refused when it is named itself")
	}
	key, err := crypto.ParsePublicKeyPEM(foreign)
	if err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	stopped := make(chan struct{})
	defer func() { stop.Store(true); <-stopped }() // before the folder is removed
	go func() {
		defer close(stopped)
		for !stop.Load() {
			_ = os.Rename(named, spare)
			_ = os.Rename(theirs, named)
			_ = os.Rename(named, theirs)
			_ = os.Rename(spare, named)
		}
	}()
	begun := time.Now()
	for tries := 1; time.Since(begun) < 3*time.Second; tries++ {
		keys, err := (Consent{Allow: true, PublisherKeyFile: named}).Keys()
		if err == nil && bytes.Equal(keys[0], key.DER) {
			t.Fatalf("try %d, after %v: the guard trusts the key of the file that it refuses", tries, time.Since(begun).Round(time.Microsecond))
		}
	}
}

// Whoever may change a folder above a file can put another file in its place.
func TestAKeyInAFolderThatOthersMayChangeIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	consent := Consent{Allow: true, PublisherKeyFile: filepath.Join(dir, "publisher.pub")}
	if err := os.WriteFile(consent.PublisherKeyFile, public, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := consent.Keys(); err != nil {
		t.Fatal(err)
	}
	// 0777 stands in for "belongs to another account": this test has only one.
	if err := os.Chmod(dir, 0o777); err != nil { // #nosec G302 -- the unsafe folder that the test is about (CWE-276)
		t.Fatal(err)
	}
	if _, err := consent.Keys(); err == nil {
		t.Fatal("a key in a folder that every account may change is trusted")
	}
	if err := consent.CheckKeyForService(); err == nil {
		t.Fatal("setup accepts a key in a folder that every account may change")
	}
}
