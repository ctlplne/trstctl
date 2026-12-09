// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
)

type fakeUploader struct {
	mu     sync.Mutex
	chunks [][]byte
	finals []bool
}

func (f *fakeUploader) UploadSessionRecording(_ context.Context, _ int64, _, seq int, chunk []byte, final bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if seq != len(f.chunks) {
		return relay.ErrJobClaimLost
	}
	f.chunks = append(f.chunks, append([]byte(nil), chunk...))
	f.finals = append(f.finals, final)
	return nil
}

// A short session can finish before its first periodic flush. Its activity
// must already have an independent upload receipt when the gateway sends final.
func TestShortRecordingAcknowledgesContentBeforeClosure(t *testing.T) {
	var chunks [][]byte
	var finals []bool
	rec := &sessionRecorder{done: make(chan struct{}), closing: true}
	rec.cond = sync.NewCond(&rec.mu)
	data := []byte("{\"event\":\"connect\"}\n")
	rec.spool.Write(data)
	rec.upload = func(_ context.Context, seq int, chunk []byte, final bool) error {
		if seq != len(chunks) {
			t.Fatalf("upload sequence %d, want %d", seq, len(chunks))
		}
		chunks = append(chunks, append([]byte(nil), chunk...))
		finals = append(finals, final)
		return nil
	}
	rec.run(context.Background())
	if len(chunks) != 2 || !bytes.Equal(chunks[0], data) || finals[0] || len(chunks[1]) != 0 || !finals[1] {
		t.Fatalf("short recording uploaded %d chunks with final flags %v", len(chunks), finals)
	}
}

func TestRecorderUploadsMaskedFramesInOrderA255(t *testing.T) {
	up := &fakeUploader{}
	rec := newSessionRecorder(context.Background(), up, relay.Job{JobID: 7, Attempt: 1}, time.Now, []byte("injected-Pa55word"))
	c := rec.connection()
	exec := binary.BigEndian.AppendUint32(nil, uint32(len("echo injected-Pa55word")))
	c.Request(1, "client", "exec", append(exec, "echo injected-Pa55word"...))
	c.Data(1, "out", []byte("injected-Pa"))
	c.Data(1, "out", []byte("55word\n"))
	c.Data(1, "out", []byte("token AKIA"+"IOSFODNN7EXAMPLE end\n"))
	c.Request(1, "target", "exit-status", []byte{0, 0, 0, 0})
	c.close()
	rec.close()

	if len(up.chunks) == 0 || !up.finals[len(up.finals)-1] {
		t.Fatalf("chunks %d finals %v: the recording was not closed", len(up.chunks), up.finals)
	}
	all := bytes.Join(up.chunks, nil)
	if bytes.Contains(all, []byte("Pa55word")) || bytes.Contains(all, []byte("IOSFODNN7EXAMPLE")) {
		t.Fatalf("a secret reached the recording: %s", all)
	}
	var out strings.Builder
	var kinds []string
	lines := bufio.NewScanner(bytes.NewReader(all))
	for lines.Scan() {
		var f frame
		if err := json.Unmarshal(lines.Bytes(), &f); err != nil {
			t.Fatalf("frame %q: %v", lines.Bytes(), err)
		}
		if f.Event != "" {
			kinds = append(kinds, f.Event+":"+f.Kind+":"+f.Text)
		}
		if f.Stream == "out" {
			b, _ := base64.StdEncoding.DecodeString(f.Data)
			out.Write(b)
		}
	}
	if got := out.String(); got != "[masked:session-credential]\ntoken [masked:aws-access-key-id] end\n" {
		t.Fatalf("recorded output %q", got)
	}
	want := []string{"connect::", "request:exec:echo [masked:session-credential]", "request:exit-status:0", "close::"}
	if strings.Join(kinds, "|") != strings.Join(want, "|") {
		t.Fatalf("events %v, want %v", kinds, want)
	}
}

func TestRecorderKeepsMaskedDataUntilSubsystemAccepted(t *testing.T) {
	up := &fakeUploader{}
	rec := newSessionRecorder(context.Background(), up, relay.Job{JobID: 8, Attempt: 1}, time.Now, []byte("owned-secret"))
	c := rec.connection()
	name := binary.BigEndian.AppendUint32(nil, 4)
	c.Request(1, "client", "subsystem", append(name, "sftp"...))
	c.Data(1, "out", []byte("before owned-secret\n"))
	c.RequestResult(1, "client", "subsystem", false)
	c.Data(1, "in", []byte("after owned-secret\n"))
	c.close()
	rec.close()
	frames := recordedFrames(t, up)
	var got strings.Builder
	for _, f := range frames {
		if f.Stream == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(f.Data)
		if err != nil {
			t.Fatal(err)
		}
		got.Write(b)
	}
	if text := got.String(); !strings.Contains(text, "before [masked:session-credential]") || !strings.Contains(text, "after [masked:session-credential]") {
		t.Fatalf("recorded data = %q", text)
	}
}

func TestRecorderUsesOperationsAfterSubsystemAccepted(t *testing.T) {
	up := &fakeUploader{}
	rec := newSessionRecorder(context.Background(), up, relay.Job{JobID: 9, Attempt: 1}, time.Now)
	c := rec.connection()
	name := binary.BigEndian.AppendUint32(nil, 4)
	c.Request(1, "client", "subsystem", append(name, "sftp"...))
	c.Data(1, "in", sftpPacket(sftpRemove, 1, sftpStr("/tmp/one")))
	c.RequestResult(1, "client", "subsystem", true)
	c.Data(1, "out", sftpPacket(sftpStatus, 1, u32(0)))
	c.Data(1, "err", []byte("diagnostic\n"))
	c.close()
	rec.close()
	frames := recordedFrames(t, up)
	var sawOp, sawErr bool
	for _, f := range frames {
		if f.SFTP != nil && f.SFTP.Op == "remove" && f.SFTP.Path == "/tmp/one" {
			sawOp = true
		}
		if f.Stream == "in" || f.Stream == "out" {
			t.Fatalf("SFTP data was recorded as raw bytes: %+v", f)
		}
		if f.Stream == "err" {
			sawErr = true
		}
	}
	if !sawOp || !sawErr {
		t.Fatalf("operation=%v stderr=%v", sawOp, sawErr)
	}
}

func TestRecorderFallsBackToMaskedDataOnInvalidSFTPFrame(t *testing.T) {
	up := &fakeUploader{}
	rec := newSessionRecorder(context.Background(), up, relay.Job{JobID: 10, Attempt: 1}, time.Now, []byte("owned-secret"))
	c := rec.connection()
	name := binary.BigEndian.AppendUint32(nil, 4)
	c.Request(1, "client", "subsystem", append(name, "sftp"...))
	c.RequestResult(1, "client", "subsystem", true)
	c.Data(1, "out", []byte{0xff, 0xff, 0xff, 0xff, 'o', 'w', 'n', 'e', 'd', '-', 's', 'e', 'c', 'r', 'e', 't', '\n'})
	c.Data(1, "in", []byte("subsequent\n"))
	c.close()
	rec.close()
	frames := recordedFrames(t, up)
	var marker, raw, later bool
	for _, f := range frames {
		if f.Event == "recording-mode" && f.Kind == "raw" {
			marker = true
		}
		if f.Stream != "" {
			b, err := base64.StdEncoding.DecodeString(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			raw = raw || bytes.Contains(b, []byte("[masked:session-credential]"))
			later = later || bytes.Contains(b, []byte("subsequent"))
		}
	}
	if !marker || !raw || !later {
		t.Fatalf("marker=%v masked=%v later=%v", marker, raw, later)
	}
}

func TestRecorderFlushesUnresolvedSubsystemDataOnClose(t *testing.T) {
	up := &fakeUploader{}
	rec := newSessionRecorder(context.Background(), up, relay.Job{JobID: 11, Attempt: 1}, time.Now, []byte("owned-secret"))
	c := rec.connection()
	name := binary.BigEndian.AppendUint32(nil, 4)
	c.Request(1, "client", "subsystem", append(name, "sftp"...))
	c.Data(1, "out", []byte("owned-secret\n"))
	c.close()
	rec.close()
	var marker, masked bool
	for _, f := range recordedFrames(t, up) {
		if f.Event == "recording-mode" && f.Kind == "raw" {
			marker = true
		}
		if f.Stream == "out" {
			b, err := base64.StdEncoding.DecodeString(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			masked = bytes.Contains(b, []byte("[masked:session-credential]"))
		}
	}
	if !marker || !masked {
		t.Fatalf("marker=%v masked=%v", marker, masked)
	}
}

func recordedFrames(t *testing.T, up *fakeUploader) []frame {
	t.Helper()
	var frames []frame
	for _, line := range bytes.Split(bytes.TrimSpace(bytes.Join(up.chunks, nil)), []byte{'\n'}) {
		var f frame
		if err := json.Unmarshal(line, &f); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
	return frames
}

func TestRecorderStopsWhenTheControlPlaneStopsTakingItA255(t *testing.T) {
	stopped := uploaderFunc(func(context.Context, int64, int, int, []byte, bool) error { return relay.ErrJobClaimLost })
	rec := newSessionRecorder(context.Background(), stopped, relay.Job{JobID: 7, Attempt: 1}, time.Now)
	c := rec.connection()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 40; i++ {
			c.Data(1, "out", bytes.Repeat([]byte("x"), 64<<10))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a stopped recording blocked the session")
	}
	rec.close()
}

type uploaderFunc func(context.Context, int64, int, int, []byte, bool) error

func (f uploaderFunc) UploadSessionRecording(ctx context.Context, job int64, attempt, seq int, chunk []byte, final bool) error {
	return f(ctx, job, attempt, seq, chunk, final)
}

// C0473: a recorded session ends when its recorder stops for good.
func TestC0473SessionEndsWhenItsRecorderStops(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	g, err := New(Config{Channel: &fakeChannel{}, Listener: ln, ExtendInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	stopped := uploaderFunc(func(context.Context, int64, int, int, []byte, bool) error { return ErrRecordingStopped })
	job := relay.Job{JobID: 9, Attempt: 1}
	rec := newSessionRecorder(context.Background(), stopped, job, time.Now)
	s := &session{intent: SessionIntent{SessionID: "c0473", ExpiresAt: time.Now().Add(time.Hour)}, job: job, recorder: rec,
		conns: map[net.Conn]struct{}{}, ended: make(chan struct{}), destroy: func() {}}
	g.holdSession(t.Context(), s)
	c := rec.connection()
	for i := 0; i < 64; i++ {
		c.Data(1, "out", bytes.Repeat([]byte("x"), 64<<10))
	}
	select {
	case <-s.ended:
	case <-time.After(10 * time.Second):
		t.Fatal("session kept running after its recording stopped")
	}
	if s.reason != "recording lost" {
		t.Fatalf("reason = %q", s.reason)
	}
}
