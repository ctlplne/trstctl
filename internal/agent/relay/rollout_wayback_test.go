// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"bytes"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orderedrollout"
)

func allowRollbackProfileOwner(t *testing.T) {
	t.Helper()
	uid := int64(os.Getuid())
	if uid < 0 || uid > math.MaxUint32 {
		t.Fatalf("invalid test user ID %d", uid)
		return
	}
	t.Cleanup(relay.AllowProfileOwnerForTest(uint32(uid)))
}

func rollbackRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func readRollbackFile(t *testing.T, root *os.Root, name string) []byte {
	t.Helper()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(b) })
	return b
}

func writeRollbackPair(t *testing.T, root *os.Root, cert, key []byte) {
	t.Helper()
	if err := root.WriteFile("tls.crt", cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("tls.key", key, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The agent of web2 was killed after it had written the
// new files and before its server read them, and then the run was taken back.
// The way back does not call the server done while its files hold the new certificate.
func TestTheWayBackLooksAtTheFilesOfAServer(t *testing.T) {
	allowRollbackProfileOwner(t)
	ca := newRolloutCA(t)
	web1 := newSite(t, ca, "web1", "target-web1", nil)
	web2 := newSite(t, ca, "web2", "target-web2", web1)
	web1.allow(allowCopy("web2", web2.device(), receiverPin(t, web2)))
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web1}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web1.targetID, ""), Recipients: []orderedrollout.Recipient{offerFrom(t, run, web2, web2.target())}}
	web1.channel.held = true
	if reports := web1.run(run.renewJob(1, "")); len(reports) != 0 {
		t.Fatalf("key step = %+v", reports)
	}
	issued := *web1.channel.issued
	web1.channel.held = false
	if reports := web1.run(run.renewJob(2, "")); len(reports) != 1 {
		t.Fatalf("switch of web1 = %+v", reports)
	}
	first := rollbackRoot(t, filepath.Dir(web1.keyPath))
	second := rollbackRoot(t, filepath.Dir(web2.keyPath))
	newKey, oldKey := readRollbackFile(t, first, "tls.key"), readRollbackFile(t, second, "tls.key")
	// The server of web2 has the old pair in its memory, and reads its files at its next start.
	memory := t.TempDir()
	heldCert, heldKey := filepath.Join(memory, "tls.crt"), filepath.Join(memory, "tls.key")
	writeRollbackPair(t, rollbackRoot(t, memory), readRollbackFile(t, second, "tls.crt"), oldKey)
	held, err := mtls.ServerCertFromFiles(heldCert, heldKey)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := held.Listener(inner)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }(conn)
		}
	}()
	writeRollbackPair(t, second, issued.ChainPEM, newKey)
	web2.restart()
	target := web2.target()
	target.VerifyAddress = listener.Addr().String()
	got := web2.answer(orderedrollout.JobStep, orderedrollout.StepPayload{Ref: run.refAt(web2.targetID, orderedrollout.PhaseUndo), Target: target,
		Request: orderedrollout.Request{Phase: orderedrollout.PhaseUndo, New: &issued, Old: &web2.old, Units: []string{web2.targetID}}})
	stillNew := bytes.Equal(readRollbackFile(t, second, "tls.key"), newKey)
	if stillNew && got.Answer != nil && got.Answer.Units[0].State == orderedrollout.UnitDone {
		t.Errorf("web2 says that it is back on the old certificate; its files hold the new one, which its next start serves")
	}
}

// A server got the new certificate, and its administrator then put a certificate of their own there by
// hand. The way back changes nothing there and says so.
func TestTheWayBackLeavesACertificateOfSomebodyElse(t *testing.T) {
	allowRollbackProfileOwner(t)
	ca := newRolloutCA(t)
	web1 := newSite(t, ca, "web1", "target-web1", nil)
	web2 := newSite(t, ca, "web2", "target-web2", web1)
	web1.allow(allowCopy("web2", web2.device(), receiverPin(t, web2)))
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web1}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web1.targetID, ""), Recipients: []orderedrollout.Recipient{offerFrom(t, run, web2, web2.target())}}
	web1.channel.held = true
	if reports := web1.run(run.renewJob(1, "")); len(reports) != 0 {
		t.Fatalf("key step = %+v", reports)
	}
	issued := *web1.channel.issued
	step := func(phase orderedrollout.Phase, sealed bool) orderedrollout.Report {
		payload := orderedrollout.StepPayload{Ref: run.refAt(web2.targetID, phase), Target: web2.target(),
			Request: orderedrollout.Request{Phase: phase, New: &issued, Old: &web2.old, Units: []string{web2.targetID}}}
		if sealed {
			payload.SealedKey = sealedFor(t, web1, web2.targetID)
		}
		return web2.answer(orderedrollout.JobStep, payload)
	}
	if got := step(orderedrollout.PhaseSwitch, true); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone || web2.served() != issued.Fingerprint {
		t.Fatalf("switch of web2 = %+v", got)
	}
	// By hand, from another site of the same test: a pair that this run never saw.
	other := newSite(t, ca, "other", "target-other", nil)
	source := rollbackRoot(t, filepath.Dir(other.keyPath))
	second := rollbackRoot(t, filepath.Dir(web2.keyPath))
	theirKey := readRollbackFile(t, source, "tls.key")
	writeRollbackPair(t, second, readRollbackFile(t, source, "tls.crt"), theirKey)
	time.Sleep(50 * time.Millisecond)
	if web2.served() != other.old.Fingerprint {
		t.Fatalf("web2 serves %s, want the certificate that was put there by hand", web2.served())
	}
	got := step(orderedrollout.PhaseUndo, false)
	left := readRollbackFile(t, second, "tls.key")
	if !bytes.Equal(left, theirKey) {
		kept := false
		for _, folder := range []string{web2.dir, web2.storeDir} {
			root := rollbackRoot(t, folder)
			_ = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					if b, readErr := root.ReadFile(path); readErr == nil {
						kept = kept || bytes.Contains(b, bytes.TrimSpace(theirKey))
						clear(b)
					}
				}
				return nil
			})
		}
		t.Errorf("the certificate and key that an administrator had put on web2 were overwritten; a readable copy of their key is left on the host: %t", kept)
	}
	if got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitRefused || !strings.Contains(got.Answer.Units[0].Why, "neither") {
		t.Errorf("the way back says %+v %q", got.Answer, got.Error)
	}
}
