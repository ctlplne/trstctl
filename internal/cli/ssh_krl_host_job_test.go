// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/ssh"
)

// The timer job for hosts without an agent installs a revocation list only
// when the pinned SSH CA key signed it and it is not older than the file in
// place, and a list that fails a check leaves that file as it was.
func TestSSHKRLSyncInstallsOnlyASignedListThatIsNotOlder(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "openssl", "od", "dd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not available", tool)
		}
	}
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	otherKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer otherKey.Destroy()
	caPublic, err := crypto.SSHPublicKeyFromSigner(caKey)
	if err != nil {
		t.Fatal(err)
	}
	list := func(version uint64, serials ...uint64) []byte {
		krl := ssh.NewKRL()
		for _, serial := range serials {
			krl.RevokeSerial(serial)
		}
		return krl.DistributeKRLAt(version, time.Unix(1_800_000_000+int64(version), 0)) // #nosec G115 -- this test uses small version numbers only (CWE-190)
	}
	sign := func(signer crypto.DigestSigner, raw []byte) []byte {
		signed, err := crypto.SignSSHKRL(signer, raw)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	var served atomic.Value
	served.Store(sign(caKey, list(5, 11, 12)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ssh/krl/signed" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(served.Load().([]byte))
	}))
	defer server.Close()

	dir := t.TempDir()
	krlPath := filepath.Join(dir, "revoked_keys")
	caPath := filepath.Join(dir, "ca.pub")
	conf := filepath.Join(dir, "ssh-krl.conf")
	if err := os.WriteFile(caPath, caPublic, 0o600); err != nil {
		t.Fatal(err)
	}
	settings := "TRSTCTL_URL=" + server.URL + "\nTRSTCTL_SSH_CA_PUB=" + caPath + "\nKRL_PATH=" + krlPath + "\n"
	if err := os.WriteFile(conf, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	job := filepath.Join(dir, "job")
	var stdout, stderr bytes.Buffer
	if code := cli.Run(t.Context(), []string{"--server", "https://cp.example.test", "ssh", "krl", "host-job", "--out", job}, cli.Env{ConfigDir: dir}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("write the job: %d %s", code, stderr.String())
	}
	if shipped, err := os.ReadFile(filepath.Join(job, "ssh-krl.conf")); err != nil || !strings.Contains(string(shipped), "TRSTCTL_URL=https://cp.example.test\n") { // #nosec G304 -- test-only path under t.TempDir (CWE-22)
		t.Fatalf("the settings do not name the server: %v %s", err, shipped)
	}
	if code := cli.Run(t.Context(), []string{"ssh", "krl", "host-job", "--out", job}, cli.Env{ConfigDir: dir}, nil, &stdout, &stderr); code == 0 {
		t.Fatal("the second run replaced files that somebody may have edited")
	}
	run := func() (string, error) {
		cmd := exec.Command("sh", filepath.Join(job, "trstctl-ssh-krl-sync")) // #nosec G204 -- the repository's own script, with settings in a test directory
		cmd.Env = append(os.Environ(), "TRSTCTL_KRL_CONF="+conf)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	installed := func() []byte {
		data, _ := os.ReadFile(krlPath) // #nosec G304 -- the test's own temporary file, read back for comparison (CWE-22)
		return data
	}
	expectRefused := func(name, wantText string) {
		t.Helper()
		before := installed()
		out, err := run()
		if err == nil || !strings.Contains(out, wantText) {
			t.Fatalf("%s: want a refusal naming %q, got %v: %s", name, wantText, err, out)
		}
		if !bytes.Equal(before, installed()) {
			t.Fatalf("%s: the file in place changed", name)
		}
		leftovers, _ := filepath.Glob(filepath.Join(dir, ".trstctl-krl.*"))
		if len(leftovers) != 0 {
			t.Fatalf("%s: working files stay behind: %v", name, leftovers)
		}
	}

	if out, err := run(); err != nil {
		t.Fatalf("first install: %v: %s", err, out)
	}
	first := installed()
	if !bytes.Equal(first, list(5, 11, 12)) {
		t.Fatal("the installed file is not the list that was signed, without the signature")
	}
	if info, err := os.Stat(krlPath); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("the installed file has mode %v", info)
	}
	if out, err := run(); err != nil || !strings.Contains(out, "current at version 5") {
		t.Fatalf("a list that is current changes nothing: %v %s", err, out)
	}

	served.Store(list(6, 11, 12, 13))
	expectRefused("a list without a signature", "not signed")
	served.Store(sign(otherKey, list(6, 11, 12, 13)))
	expectRefused("a list signed by another key", "other than the SSH CA keys pinned")
	tampered := sign(caKey, list(6, 11, 12, 13))
	tampered[40] ^= 1
	served.Store(tampered)
	expectRefused("a changed list", "signature does not match")
	served.Store(sign(caKey, list(4, 11)))
	expectRefused("an older list", "older than the installed 5")
	served.Store([]byte("not a list"))
	expectRefused("an answer that is no list", "not an OpenSSH revocation list")

	served.Store(sign(caKey, list(6, 11, 12, 13)))
	if out, err := run(); err != nil || !bytes.Equal(installed(), list(6, 11, 12, 13)) {
		t.Fatalf("a newer signed list is installed: %v %s", err, out)
	}
}

// A host's TrustedUserCAKeys file holds more than one CA while the CA changes, so the list may
// be signed by any ECDSA P-256 key of the pinned file, in whatever order, and by no key outside it.
func TestSSHKRLSyncTrustsEveryECDSAKeyOfThePinnedFile(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "openssl", "od", "dd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not available", tool)
		}
	}
	var keys [3]crypto.DigestSigner
	var public [3][]byte
	for i := range keys {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		keys[i] = key
		if public[i], err = crypto.SSHPublicKeyFromSigner(key); err != nil {
			t.Fatal(err)
		}
	}
	raw := ssh.NewKRL()
	raw.RevokeSerial(7)
	signed, err := crypto.SignSSHKRL(keys[1], raw.DistributeKRLAt(3, time.Unix(1_800_000_003, 0)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(signed) }))
	defer server.Close()

	sync := func(pinned ...[]byte) (string, error) {
		dir := t.TempDir()
		caPath, conf := filepath.Join(dir, "ca.pub"), filepath.Join(dir, "ssh-krl.conf")
		if err := os.WriteFile(caPath, bytes.Join(pinned, nil), 0o600); err != nil {
			t.Fatal(err)
		}
		settings := "TRSTCTL_URL=" + server.URL + "\nTRSTCTL_SSH_CA_PUB=" + caPath + "\nKRL_PATH=" + filepath.Join(dir, "revoked_keys") + "\n"
		if err := os.WriteFile(conf, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", filepath.Join("sshkrljob", "trstctl-ssh-krl-sync")) // #nosec G204 -- the repository's own script, with settings in a test directory
		cmd.Env = append(os.Environ(), "TRSTCTL_KRL_CONF="+conf)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	for name, pinned := range map[string][][]byte{
		"the signer first":  {public[1], public[0]},
		"the signer second": {public[0], public[1]},
		"the signer last":   {public[0], public[2], public[1]},
	} {
		if out, err := sync(pinned...); err != nil {
			t.Errorf("%s: %v: %s", name, err, out)
		}
	}
	if out, err := sync(public[0], public[2]); err == nil || !strings.Contains(out, "other than the SSH CA keys pinned") {
		t.Errorf("a signer outside the pinned file: want a refusal, got %v: %s", err, out)
	}
}
