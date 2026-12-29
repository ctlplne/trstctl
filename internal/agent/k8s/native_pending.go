// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	nativePendingMax = 64
	nativePendingTTL = 15 * time.Minute
)

// nativePendingIssue is a certificate the CA issued for one Certificate
// generation whose Secret write or status update has not finished. The key
// stays in a locked buffer until the issue completes, expires or is evicted.
type nativePendingIssue struct {
	key         *crypto.LockedSigner
	chain       []byte
	fingerprint string
	notBefore   time.Time
	notAfter    time.Time
	at          time.Time
}

// nativePendingStore holds at most nativePendingMax pending issues so a retry
// reuses the issued certificate instead of minting another (C0253). The zero
// value is ready to use.
type nativePendingStore struct {
	mu      sync.Mutex
	entries map[string]*nativePendingIssue
}

// nativePendingKey names one Certificate generation: namespace, name, UID and
// the spec it was issued for.
func nativePendingKey(namespace string, obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	spec, _ := obj["spec"].(map[string]any)
	return namespace + "/" + objectName(obj) + "/" + stringField(meta, "uid") + "/" + nativeSpecHash(spec)
}

func (s *nativePendingStore) get(key string, now time.Time) (*nativePendingIssue, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	e, ok := s.entries[key]
	if ok && !now.Before(e.notAfter) {
		e.key.Destroy()
		delete(s.entries, key)
		return nil, false
	}
	return e, ok
}

func (s *nativePendingStore) put(key string, e *nativePendingIssue, now time.Time) *nativePendingIssue {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.entries == nil {
		s.entries = map[string]*nativePendingIssue{}
	}
	if old, ok := s.entries[key]; ok {
		old.key.Destroy()
	}
	for len(s.entries) >= nativePendingMax {
		var oldestKey string
		var oldest *nativePendingIssue
		for k, v := range s.entries {
			if oldest == nil || v.at.Before(oldest.at) {
				oldestKey, oldest = k, v
			}
		}
		oldest.key.Destroy()
		delete(s.entries, oldestKey)
	}
	e.at = now
	s.entries[key] = e
	return e
}

func (s *nativePendingStore) drop(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[key]; ok {
		e.key.Destroy()
		delete(s.entries, key)
	}
}

func (s *nativePendingStore) expireLocked(now time.Time) {
	for k, e := range s.entries {
		if now.Sub(e.at) > nativePendingTTL {
			e.key.Destroy()
			delete(s.entries, k)
		}
	}
}
