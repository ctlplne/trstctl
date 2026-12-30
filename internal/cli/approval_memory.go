// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// approvalMemoryLife is how long the CLI keeps the key of a command that waits for
// an approval. An approval cannot live longer than a day by default; an entry
// older than this is dropped instead of reused.
const approvalMemoryLife = 24 * time.Hour

const approvalMemoryFile = "approval-keys.json"

type approvalMemoryEntry struct {
	Key string    `json:"key"`
	At  time.Time `json:"at"`
}

// approvalMemory keeps the Idempotency-Key of a command that was refused because
// it waits for an approval. The key is part of what was approved: the same
// command with another key would ask for a second approval. The file holds the
// SHA-256 of server, tenant, command and body, the key and the time, and nothing
// else: no body, token or secret.
type approvalMemory struct {
	path string
	id   string
	now  func() time.Time
}

// openApprovalMemory returns the memory for one command, or nil when it is off or
// there is no configuration folder. A missing folder is not an error: the memory
// is a convenience.
func openApprovalMemory(env Env, server, tenant, method, path string, query url.Values, body []byte, contentType string) *approvalMemory {
	if env.NoKeyMemory {
		return nil
	}
	dir := env.ConfigDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil
		}
		dir = filepath.Join(base, "trstctl")
	}
	h := approvalMemoryID(server, tenant, method, path, query.Encode(), contentType, body)
	return &approvalMemory{path: filepath.Join(dir, approvalMemoryFile), id: h, now: time.Now}
}

func (m *approvalMemory) read() map[string]approvalMemoryEntry {
	entries := map[string]approvalMemoryEntry{}
	raw, err := os.ReadFile(m.path) // #nosec G304 -- the CLI's own file in the user's configuration folder (CWE-22)
	if err == nil {
		_ = json.Unmarshal(raw, &entries)
	}
	return entries
}

// approvalMemoryID keeps the v1 NUL separator after each metadata field.
// The caller still needs the original body to send the request. Feed those
// bytes straight to the hash so credentials never enter an immutable string.
func approvalMemoryID(server, tenant, method, path, query, contentType string, body []byte) string {
	h := crypto.NewSHA256()
	defer h.Reset()
	for _, field := range []string{"trstctl.cli.approval-memory.v1", server, tenant, method, path, query, contentType} {
		framed := make([]byte, len(field)+1)
		copy(framed, field)
		_, _ = h.Write(framed)
		secret.Wipe(framed)
	}
	_, _ = h.Write(body)
	sum := h.Sum(nil)
	defer secret.Wipe(sum)
	return hex.EncodeToString(sum)
}

// recall returns the remembered key of this command while the entry is young enough.
func (m *approvalMemory) recall() (string, bool) {
	if m == nil {
		return "", false
	}
	entry, ok := m.read()[m.id]
	if !ok || entry.Key == "" || m.now().Sub(entry.At) > approvalMemoryLife || entry.At.After(m.now().Add(time.Minute)) {
		return "", false
	}
	return entry.Key, true
}

func (m *approvalMemory) remember(key string, warn io.Writer) {
	if m == nil {
		return
	}
	entries := m.read()
	entries[m.id] = approvalMemoryEntry{Key: key, At: m.now().UTC()}
	m.write(entries, warn)
}

func (m *approvalMemory) forget(warn io.Writer) {
	if m == nil {
		return
	}
	entries := m.read()
	if _, ok := entries[m.id]; !ok {
		return
	}
	delete(entries, m.id)
	m.write(entries, warn)
}

func (m *approvalMemory) write(entries map[string]approvalMemoryEntry, warn io.Writer) {
	for id, entry := range entries {
		if m.now().Sub(entry.At) > approvalMemoryLife {
			delete(entries, id)
		}
	}
	if err := m.save(entries); err != nil && warn != nil {
		_, _ = fmt.Fprintf(warn, "warning: could not remember this command's Idempotency-Key (%v). After the approval, repeat the command with --idempotency-key.\n", err)
	}
}

func (m *approvalMemory) save(entries map[string]approvalMemoryEntry) error {
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".approval-keys-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path)
}

// approvalAnswer says what a refusal tells about the approval it names.
type approvalAnswer int

const (
	approvalNone     approvalAnswer = iota // not an approval problem
	approvalWaiting                        // the approval is pending or granted but unused: keep the key
	approvalFinished                       // denied, expired, superseded or consumed: the key is of no use
)

func classifyApprovalAnswer(body []byte) approvalAnswer {
	var problem struct {
		Code           string `json:"code"`
		Detail         string `json:"detail"`
		RequestID      string `json:"approval_request_id"`
		ApprovalStatus string `json:"approval_status"`
	}
	if json.Unmarshal(body, &problem) != nil {
		return approvalNone
	}
	if problem.Code == "approval_already_granted" {
		// Another key holds the approval. This attempt's key is the wrong one to keep.
		return approvalNone
	}
	switch problem.ApprovalStatus {
	case "denied", "expired", "superseded", "consumed", "drifted":
		return approvalFinished
	}
	if approvalEndedCode(problem.Code) || approvalEndedInText(problem.Detail) {
		return approvalFinished
	}
	if problem.RequestID != "" || strings.Contains(problem.Detail, "approval_required:") {
		return approvalWaiting
	}
	return approvalNone
}

// approvalEndedCode reports the codes of a request that nobody can approve any more.
func approvalEndedCode(code string) bool {
	switch code {
	case "approval_denied", "approval_withdrawn", "approval_expired", "approval_ended":
		return true
	}
	return false
}

// approvalEndedInText finds the refusals of a key-administration command, which name the end
// of its request only in words: the request was withdrawn, expired, replaced or used.
func approvalEndedInText(detail string) bool {
	for _, ended := range []string{" was withdrawn by its requester", " expired", " superseded because", " already consumed"} {
		if strings.Contains(detail, ended) {
			return true
		}
	}
	return false
}
