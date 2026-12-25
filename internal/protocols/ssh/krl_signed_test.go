// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func requireOpenSSH(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("TRSTCTL_REQUIRE_OPENSSH") != "" {
				t.Fatalf("TRSTCTL_REQUIRE_OPENSSH is set but %s is unavailable", tool)
			}
			t.Skipf("%s not available; the signed list is checked against OpenSSH on the CI backstop", tool)
		}
	}
}

// A list signed with the CA key is still a list OpenSSH reads: ssh-keygen -Q
// answers as it does for the unsigned list, and the signature is the CA's.
func TestSignedKRLIsReadByOpenSSHAndVerifiesAgainstTheCA(t *testing.T) {
	requireOpenSSH(t, "ssh-keygen")
	ca, _ := newCA(t, nil)
	profile := Profile{Name: "user", MaxTTL: time.Hour, AllowUserCerts: true}
	dir := t.TempDir()
	var serials []uint64
	var paths []string
	for i := 0; i < 2; i++ {
		issued, err := ca.IssueUserCert(context.Background(), profile, IssueRequest{
			SubjectPublicKey: subjectKey(t), KeyID: "signed-list", Principals: []string{"deploy"}, TTL: 30 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "cert-"+strconv.Itoa(i)+".pub")
		if err := os.WriteFile(path, issued.Certificate, 0o600); err != nil {
			t.Fatal(err)
		}
		serials, paths = append(serials, issued.Serial), append(paths, path)
	}
	krl := NewKRL()
	krl.RevokeSerial(serials[0])
	signed, err := ca.SignKRL(krl.DistributeKRLAt(12, time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.AuthorityKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.VerifySSHKRL(signed, authority); err != nil {
		t.Fatalf("the CA's own list does not verify: %v", err)
	}
	krlPath := filepath.Join(dir, "signed.krl")
	if err := os.WriteFile(krlPath, signed, 0o600); err != nil {
		t.Fatal(err)
	}
	for i, path := range paths {
		out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-Q", "-f", krlPath, path).CombinedOutput() // #nosec G204 -- fixed reference tool and task-owned test files (CWE-78)
		var exit *exec.ExitError
		if i == 0 && (!errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.HasSuffix(bytes.TrimSpace(out), []byte(": REVOKED"))) {
			t.Fatalf("ssh-keygen does not report the revoked certificate of a signed list: %v %s", err, out)
		}
		if i == 1 && (err != nil || !bytes.HasSuffix(bytes.TrimSpace(out), []byte(": ok"))) {
			t.Fatalf("ssh-keygen refuses the other certificate of a signed list: %v %s", err, out)
		}
	}
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	for port := 61500; port < 61550; port++ {
		listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = listener.Close()
			return port
		}
	}
	t.Skip("no free port in the test range")
	return 0
}

// A running sshd takes a signed list as its RevokedKeys file: it refuses the
// revoked certificate and accepts another.
func TestSSHDHonorsASignedKRL(t *testing.T) {
	requireOpenSSH(t, "ssh")
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
		if _, statErr := os.Stat(sshd); statErr != nil {
			t.Skip("sshd not found")
		}
	}
	if sshd, err = filepath.Abs(sshd); err != nil {
		t.Fatal(err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := newCA(t, nil)
	profile := Profile{Name: "user", MaxTTL: time.Hour, AllowUserCerts: true}
	dir := t.TempDir()
	private, public, err := crypto.GenerateSSHClientKey("test")
	if err != nil {
		t.Fatal(err)
	}
	hostPrivate, _, err := crypto.GenerateSSHClientKey("host")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyPath, hostKey := write("client", private), write("host", hostPrivate)
	var certPaths []string
	var serials []uint64
	for i := 0; i < 2; i++ {
		issued, err := ca.IssueUserCert(context.Background(), profile, IssueRequest{
			SubjectPublicKey: public, KeyID: "sshd-list", Principals: []string{me.Username}, TTL: 30 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		certPaths, serials = append(certPaths, write("cert-"+strconv.Itoa(i)+".pub", issued.Certificate)), append(serials, issued.Serial)
	}
	krl := NewKRL()
	krl.RevokeSerial(serials[0])
	signed, err := ca.SignKRL(krl.DistributeKRLAt(3, time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.AuthorityKey()
	if err != nil {
		t.Fatal(err)
	}
	port := freeLocalPort(t)
	config := "Port " + strconv.Itoa(port) + "\nListenAddress 127.0.0.1\nHostKey " + hostKey +
		"\nPidFile " + filepath.Join(dir, "sshd.pid") + "\nTrustedUserCAKeys " + write("ca.pub", authority) +
		"\nRevokedKeys " + write("signed.krl", signed) +
		"\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthorizedKeysFile none\nLogLevel VERBOSE\n"
	logPath := write("sshd.log", nil)
	daemonLog := func() string {
		raw, _ := os.ReadFile(logPath) // #nosec G304 -- the test's own temp file (CWE-22)
		return string(raw)
	}
	daemon := exec.CommandContext(t.Context(), sshd, "-D", "-E", logPath, "-f", write("sshd_config", []byte(config))) // #nosec G204 -- fixed reference daemon on a loopback test port
	if err := daemon.Start(); err != nil {
		t.Skipf("sshd cannot start here: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("sshd did not listen: %s", daemonLog())
		}
		time.Sleep(50 * time.Millisecond)
	}
	login := func(cert string) error {
		return exec.CommandContext(t.Context(), "ssh", "-p", strconv.Itoa(port), "-i", keyPath, "-o", "CertificateFile="+cert, // #nosec G204 -- fixed reference client on a loopback test port
			"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", me.Username+"@127.0.0.1", "true").Run()
	}
	if err := login(certPaths[1]); err != nil {
		t.Fatalf("sshd refused a certificate the signed list does not revoke: %v\n%s", err, daemonLog())
	}
	if err := login(certPaths[0]); err == nil {
		t.Fatalf("sshd accepted a certificate the signed list revokes\n%s", daemonLog())
	}
	if !strings.Contains(daemonLog(), "revoked by file") {
		t.Fatalf("sshd did not name the revocation:\n%s", daemonLog())
	}
}
