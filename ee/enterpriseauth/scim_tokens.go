// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// A207: tenant SCIM tokens reload without a restart. The set re-reads its
// token files when one changes (size, modification time or file identity), at
// most every scimTokenRecheck, so rotating a token is writing its file. A
// reload is per entry: a missing, empty or unreadable file revokes that entry's
// token and never blocks another entry's rotation (C0213). Tenants, names and group maps come from the configuration, so
// adding a token is still a configuration change.

// scimTokenRecheck is a variable so a test can check on every request.
var scimTokenRecheck = 2 * time.Second

type scimTokenSet struct {
	entries []config.SCIMToken
	current atomic.Pointer[map[string]scimToken]

	mu      sync.Mutex
	checked time.Time
	stats   []os.FileInfo
	byEntry []scimEntryToken
	now     func() time.Time
}

// newSCIMTokenSet reads every configured token file once; a failure here stops
// startup like before.
func newSCIMTokenSet(entries []config.SCIMToken) (*scimTokenSet, error) {
	s := &scimTokenSet{entries: entries, now: time.Now}
	stats, err := statSCIMTokenFiles(entries)
	if err != nil {
		return nil, err
	}
	tokens, err := loadSCIMTokens(entries)
	if err != nil {
		return nil, err
	}
	s.current.Store(&tokens)
	s.stats, s.checked = stats, s.now()
	s.byEntry = make([]scimEntryToken, len(entries))
	for i, entry := range entries {
		hash, tok, ok, err := loadSCIMToken(i, entry)
		if err != nil {
			return nil, err
		}
		s.byEntry[i] = scimEntryToken{hash: hash, tok: tok, ok: ok}
	}
	return s, nil
}

// lookup returns the token whose SHA-256 is hash, after refreshing the set
// when its files changed.
func (s *scimTokenSet) lookup(hash string) (scimToken, bool) {
	s.refresh()
	tokens := s.current.Load()
	if tokens == nil {
		return scimToken{}, false
	}
	tok, ok := (*tokens)[hash]
	return tok, ok
}

func (s *scimTokenSet) empty() bool {
	if len(s.entries) > 0 {
		s.refresh() // a set whose every token was revoked can be restored by writing a file
	}
	tokens := s.current.Load()
	return tokens == nil || len(*tokens) == 0
}

func (s *scimTokenSet) refresh() {
	if !s.mu.TryLock() {
		return // another request is refreshing; this one uses the current set
	}
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.checked) < scimTokenRecheck {
		return
	}
	s.checked = now
	// C0213: every entry reloads on its own. A file that is missing, empty or
	// unreadable revokes that entry's token (fail closed) and never blocks the
	// other entries; a rotation is a rewrite of the file, and revocation is
	// removing or emptying it.
	changed := false
	for i, entry := range s.entries {
		info, err := os.Stat(entry.TokenFile)
		if err != nil {
			if s.stats[i] != nil || s.byEntry[i].ok {
				slog.Default().Warn("scim token file unreadable; revoking its token", slog.Int("entry", i), slog.String("error", err.Error()))
				s.stats[i], s.byEntry[i] = nil, scimEntryToken{}
				changed = true
			}
			continue
		}
		if sameSCIMTokenFile(s.stats[i], info) {
			continue
		}
		hash, tok, ok, loadErr := loadSCIMToken(i, entry)
		s.stats[i] = info
		changed = true
		if loadErr != nil {
			slog.Default().Warn("scim token reload refused; revoking its token", slog.Int("entry", i), slog.String("error", loadErr.Error()))
			s.byEntry[i] = scimEntryToken{}
			continue
		}
		s.byEntry[i] = scimEntryToken{hash: hash, tok: tok, ok: ok}
	}
	if !changed {
		return
	}
	tokens := make(map[string]scimToken, len(s.entries))
	for i, e := range s.byEntry {
		if !e.ok {
			continue
		}
		if _, dup := tokens[e.hash]; dup {
			slog.Default().Warn("scim token duplicates another entry; ignoring it", slog.Int("entry", i))
			continue
		}
		tokens[e.hash] = e.tok
	}
	s.current.Store(&tokens)
	slog.Default().Info("scim tokens reloaded", slog.Int("tokens", len(tokens)))
}

// scimEntryToken is what one configured token file currently holds.
type scimEntryToken struct {
	hash string
	tok  scimToken
	ok   bool
}

// loadSCIMToken reads one token file: its hash, the normalized token, and
// whether the entry is usable.
func loadSCIMToken(i int, tok config.SCIMToken) (string, scimToken, bool, error) {
	raw, err := secretfile.Load(tok.TokenFile)
	if err != nil {
		return "", scimToken{}, false, fmt.Errorf("auth.scim.tokens[%d].token_file: %w", i, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		secret.Wipe(raw)
		return "", scimToken{}, false, fmt.Errorf("auth.scim.tokens[%d].token_file is empty", i)
	}
	hash := crypto.SHA256Hex(trimmed)
	secret.Wipe(raw)
	normalized, ok := normalizeSCIMToken(tok.Name, tok.TenantID, hash, tok.SubjectAttribute, tok.GroupRoles)
	return hash, normalized, ok, nil
}

func statSCIMTokenFiles(entries []config.SCIMToken) ([]os.FileInfo, error) {
	stats := make([]os.FileInfo, len(entries))
	for i, tok := range entries {
		info, err := os.Stat(tok.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("auth.scim.tokens[%d].token_file: %w", i, err)
		}
		stats[i] = info
	}
	return stats, nil
}

func sameSCIMTokenFile(before, after os.FileInfo) bool {
	return before != nil && after != nil && os.SameFile(before, after) &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

// loadSCIMTokens reads and hashes every token file, refusing an empty file and
// a token two entries share.
func loadSCIMTokens(entries []config.SCIMToken) (map[string]scimToken, error) {
	out := make(map[string]scimToken, len(entries))
	for i, tok := range entries {
		raw, err := secretfile.Load(tok.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("auth.scim.tokens[%d].token_file: %w", i, err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			secret.Wipe(raw)
			return nil, fmt.Errorf("auth.scim.tokens[%d].token_file is empty", i)
		}
		hash := crypto.SHA256Hex(trimmed)
		secret.Wipe(raw)
		if _, dup := out[hash]; dup {
			return nil, fmt.Errorf("auth.scim.tokens[%d] duplicates another SCIM token", i)
		}
		normalized, ok := normalizeSCIMToken(tok.Name, tok.TenantID, hash, tok.SubjectAttribute, tok.GroupRoles)
		if !ok {
			continue
		}
		out[hash] = normalized
	}
	return out, nil
}

// staticSCIMTokens is a set that never reloads, for a handler built from
// token hashes rather than token files.
func staticSCIMTokens(tokens map[string]scimToken) *scimTokenSet {
	s := &scimTokenSet{now: time.Now}
	s.current.Store(&tokens)
	return s
}
