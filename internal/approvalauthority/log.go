// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The decisions a log entry records.
const (
	DecisionApproved    = "approved"
	DecisionRefused     = "refused"
	DecisionHeld        = "held"
	DecisionWouldRefuse = "would_refuse"
	DecisionGranted     = "granted_by_person"
)

// Entry is one line of the decision log. Hash covers every other field except
// Signature, and Previous chains the line to the one before it.
type Entry struct {
	Sequence  uint64    `json:"sequence"`
	Time      time.Time `json:"time"`
	Decision  string    `json:"decision"`
	Kind      string    `json:"kind,omitempty"`
	Key       string    `json:"key,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	Names     []string  `json:"names,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Request   string    `json:"request,omitempty"`
	Person    string    `json:"person,omitempty"`
	Digest    string    `json:"signature_of,omitempty"`
	Tenant    string    `json:"asserted_tenant,omitempty"`
	Principal string    `json:"asserted_principal,omitempty"`
	Operation string    `json:"asserted_operation,omitempty"`
	Previous  string    `json:"previous"`
	Hash      string    `json:"hash,omitempty"`
	Signature []byte    `json:"signature,omitempty"`
}

// Head names the newest entry of a log.
type Head struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Sequence, h.Hash) }

const (
	logName       = "decisions.log"
	logKeyName    = "log-key.pem"
	LogPublicName = "log-key.pub"
	logRotateAt   = 256 << 20
	// maxLogLine is the longest line that the log's reader takes. Writing one
	// longer would leave a log that does not read and an authority that does not
	// start.
	maxLogLine = 4 << 20

	// What one entry keeps of each text. The control plane chooses most of them,
	// so these bounds are also what keeps a line far below maxLogLine.
	maxStated = 256
	maxName   = 2048
	maxReason = 4096
	maxNames  = 64 << 10
)

// decisionLog appends entries. Appends that arrive together share one sync to
// disk, and none returns before its entry is on disk.
type decisionLog struct {
	dir    string
	key    *crypto.LockedSigner
	mirror io.Writer

	mu      sync.Mutex
	file    *os.File
	size    int64
	head    Head
	pending []byte
	waiting []chan error
	writing bool
	failed  error
}

// createLogKey writes the log's signing key pair into dir unless one is there.
func createLogKey(dir string) error {
	path := filepath.Join(dir, logKeyName)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return err
	}
	defer key.Destroy()
	private, err := key.PrivateKeyPEM()
	if err != nil {
		return err
	}
	defer secret.Wipe(private)
	if err := os.WriteFile(path, private, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, LogPublicName), crypto.MarshalPublicKeyPEM(key.Public().DER), 0o644) // #nosec G306 -- public key (CWE-276)
}

// openLog verifies the existing log, gives each entry to replay, and opens it
// for appending. A last line that was cut off by a crash is removed: its answer
// never left, because no answer leaves before its line is on disk.
func openLog(dir string, mirror io.Writer, replay func(Entry)) (*decisionLog, error) {
	raw, err := os.ReadFile(filepath.Join(dir, logKeyName)) // #nosec G304 -- the authority's own state directory (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("decision log key: %w", err)
	}
	defer secret.Wipe(raw)
	key, err := crypto.LockedKeyFromPKCS8PEM(raw)
	if err != nil {
		return nil, fmt.Errorf("decision log key: %w", err)
	}
	path := filepath.Join(dir, logName)
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 && data[len(data)-1] != '\n' { // #nosec G304 -- the authority's own state directory (CWE-22)
		if err := os.Truncate(path, int64(bytes.LastIndexByte(data, '\n')+1)); err != nil {
			return nil, err
		}
	}
	head, err := verifyEntries(dir, key.Public(), replay)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- the authority's own state directory (CWE-22)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		key.Destroy()
		return nil, errors.Join(err, file.Close())
	}
	return &decisionLog{dir: dir, key: key, mirror: mirror, file: file, size: info.Size(), head: head}, nil
}

func segments(dir string) ([]string, error) {
	old, err := filepath.Glob(filepath.Join(dir, "decisions-*.log"))
	if err != nil {
		return nil, err
	}
	slices.Sort(old)
	current := filepath.Join(dir, logName)
	if _, err := os.Stat(current); err == nil {
		old = append(old, current)
	}
	return old, nil
}

func verifyEntries(dir string, public crypto.PublicKey, replay func(Entry)) (Head, error) {
	files, err := segments(dir)
	if err != nil {
		return Head{}, err
	}
	var head Head
	for _, path := range files {
		file, err := os.Open(path) // #nosec G304 -- the authority's own log files (CWE-22)
		if err != nil {
			return head, err
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64<<10), maxLogLine)
		for scanner.Scan() {
			var entry Entry
			if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
				_ = file.Close()
				return head, fmt.Errorf("decision log %s: the entry after %d does not read", path, head.Sequence)
			}
			hash, _, err := entryHash(entry)
			if err != nil || entry.Sequence != head.Sequence+1 || entry.Previous != head.Hash || entry.Hash != hash ||
				crypto.Verify(public, []byte(entry.Hash), entry.Signature, crypto.SignOptions{Hash: crypto.SHA256}) != nil {
				_ = file.Close()
				return head, fmt.Errorf("decision log %s: entry %d was changed, removed or added after it was written", path, head.Sequence+1)
			}
			head = Head{Sequence: entry.Sequence, Hash: entry.Hash}
			if replay != nil {
				replay(entry)
			}
		}
		err = errors.Join(scanner.Err(), file.Close())
		if err != nil {
			return head, err
		}
	}
	return head, nil
}

// VerifyLog checks the chain and signatures of the log in dir with its public
// key. expect, when not empty, is a head recorded earlier ("sequence:hash"):
// the log must still hold it, which finds a tail that was cut off.
func VerifyLog(dir, expect string) (Head, error) {
	raw, err := os.ReadFile(filepath.Join(dir, LogPublicName)) // #nosec G304 -- operator-named state directory (CWE-22)
	if err != nil {
		return Head{}, err
	}
	public, err := crypto.ParsePublicKeyPEM(raw)
	if err != nil {
		return Head{}, err
	}
	expect = strings.TrimSpace(expect)
	found := expect == ""
	head, err := verifyEntries(dir, public, func(entry Entry) {
		found = found || Head{Sequence: entry.Sequence, Hash: entry.Hash}.String() == expect
	})
	if err == nil && !found {
		err = fmt.Errorf("the log no longer holds the entry %s: its end was removed or rewritten", expect)
	}
	return head, err
}

func entryHash(entry Entry) (string, []byte, error) {
	entry.Hash, entry.Signature = "", nil
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", nil, err
	}
	return crypto.SHA256Hex(raw), raw, nil
}

// bounded cuts each text of an entry to its bound and says that it did.
func bounded(entry Entry) Entry {
	for _, field := range []struct {
		text  *string
		bound int
	}{
		{&entry.Tenant, maxStated}, {&entry.Principal, maxStated}, {&entry.Operation, maxStated},
		{&entry.Key, maxName}, {&entry.Subject, maxName}, {&entry.Person, maxName}, {&entry.Reason, maxReason},
	} {
		*field.text = cut(*field.text, field.bound)
	}
	var names []string
	size := 0
	for i, name := range entry.Names {
		name = cut(name, maxName)
		if size += len(name); size > maxNames {
			names = append(names, fmt.Sprintf("and %d more", len(entry.Names)-i))
			break
		}
		names = append(names, name)
	}
	entry.Names = names
	return entry
}

func cut(text string, bound int) string {
	if len(text) <= bound {
		return text
	}
	return strings.ToValidUTF8(text[:bound], "") + "… (cut)"
}

// append writes entry and returns once it is on disk.
func (l *decisionLog) append(entry Entry) error {
	l.mu.Lock()
	if l.failed != nil {
		l.mu.Unlock()
		return l.failed
	}
	entry = bounded(entry)
	entry.Sequence, entry.Previous = l.head.Sequence+1, l.head.Hash
	hash, _, err := entryHash(entry)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	entry.Hash = hash
	if entry.Signature, err = l.key.SignDigest(crypto.SHA256Sum([]byte(hash)), crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		l.mu.Unlock()
		return err
	}
	line, err := json.Marshal(entry)
	if err == nil && len(line) >= maxLogLine {
		err = errors.New("the decision is too long for the log")
	}
	if err != nil {
		l.mu.Unlock()
		return err
	}
	l.head = Head{Sequence: entry.Sequence, Hash: hash}
	l.pending = append(append(l.pending, line...), '\n')
	done := make(chan error, 1)
	l.waiting = append(l.waiting, done)
	if !l.writing {
		l.writing = true
		go l.write()
	}
	l.mu.Unlock()
	return <-done
}

func (l *decisionLog) write() {
	for {
		l.mu.Lock()
		batch, waiting := l.pending, l.waiting
		l.pending, l.waiting = nil, nil
		if len(waiting) == 0 {
			l.writing = false
			l.mu.Unlock()
			return
		}
		head, err := l.head, l.failed
		l.mu.Unlock()
		if err == nil {
			err = l.flush(batch, head)
		}
		if err != nil {
			// A log with a gap proves nothing, so nothing more is approved.
			l.mu.Lock()
			l.failed = fmt.Errorf("the decision log cannot be written: %w", err)
			err = l.failed
			l.mu.Unlock()
		}
		for _, done := range waiting {
			done <- err
		}
	}
}

func (l *decisionLog) flush(batch []byte, head Head) error {
	if _, err := l.file.Write(batch); err != nil {
		return err
	}
	if err := l.file.Sync(); err != nil {
		return err
	}
	if l.mirror != nil {
		// A second copy where the host's log collector picks it up.
		_, _ = l.mirror.Write(batch)
	}
	l.size += int64(len(batch))
	if l.size < logRotateAt {
		return nil
	}
	if err := l.file.Close(); err != nil {
		return err
	}
	old := filepath.Join(l.dir, fmt.Sprintf("decisions-%012d.log", head.Sequence))
	if err := os.Rename(filepath.Join(l.dir, logName), old); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(l.dir, logName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- the authority's own state directory (CWE-22)
	if err != nil {
		return err
	}
	l.file, l.size = file, 0
	return nil
}

func (l *decisionLog) status() (Head, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head, l.failed
}

func (l *decisionLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.key.Destroy()
	return l.file.Close()
}
