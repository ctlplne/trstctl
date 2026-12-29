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
	uid := os.Getuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		t.Fatalf("invalid test user ID %d", uid)
	}
	t.Cleanup(relay.AllowProfileOwnerForTest(uint32(uid)))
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
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	newKey, oldKey := read(web1.keyPath), read(web2.keyPath)
	// The server of web2 has the old pair in its memory, and reads its files at its next start.
	memory := t.TempDir()
	heldCert, heldKey := filepath.Join(memory, "tls.crt"), filepath.Join(memory, "tls.key")
	for path, content := range map[string][]byte{heldCert: read(web2.certPath), heldKey: oldKey} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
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
	for path, content := range map[string][]byte{web2.certPath: issued.ChainPEM, web2.keyPath: newKey} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	web2.restart()
	target := web2.target()
	target.VerifyAddress = listener.Addr().String()
	got := web2.answer(orderedrollout.JobStep, orderedrollout.StepPayload{Ref: run.refAt(web2.targetID, orderedrollout.PhaseUndo), Target: target,
		Request: orderedrollout.Request{Phase: orderedrollout.PhaseUndo, New: &issued, Old: &web2.old, Units: []string{web2.targetID}}})
	stillNew := bytes.Equal(read(web2.keyPath), newKey)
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
	theirCert, err := os.ReadFile(other.certPath)
	if err != nil {
		t.Fatal(err)
	}
	theirKey, err := os.ReadFile(other.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(web2.certPath, theirCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(web2.keyPath, theirKey, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if web2.served() != other.old.Fingerprint {
		t.Fatalf("web2 serves %s, want the certificate that was put there by hand", web2.served())
	}
	got := step(orderedrollout.PhaseUndo, false)
	left, err := os.ReadFile(web2.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, theirKey) {
		kept := false
		for _, folder := range []string{web2.dir, web2.storeDir} {
			_ = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					if b, readErr := os.ReadFile(path); readErr == nil && bytes.Contains(b, bytes.TrimSpace(theirKey)) {
						kept = true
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
