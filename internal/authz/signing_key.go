// SPDX-License-Identifier: BUSL-1.1

package authz

import (
	"slices"
	"strings"
)

// signingKeyPrefix starts the scope that lets a token sign with one named key and no other.
const signingKeyPrefix = string(KeysSign) + ":"

// SigningKeyOf returns the key of a permission of the form keys:sign:<key id>.
func SigningKeyOf(p Permission) (string, bool) {
	key, ok := strings.CutPrefix(string(p), signingKeyPrefix)
	return key, ok && key != ""
}

// SigningKeysOf lists the keys that a token's scopes bind it to. It is nil for a token that
// no scope binds: one that names no single key, or also holds a wider right to sign.
func SigningKeysOf(scopes []Permission) []string {
	var keys []string
	for _, scope := range scopes {
		if scope == Wildcard || scope == KeysSign || scope == KeysWrite {
			return nil
		}
		if key, ok := SigningKeyOf(scope); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// MaySignWith reports whether the principal's binding lets it sign with keyID. An unbound
// principal is governed by its permissions alone; a bound one signs with its keys only, and
// never keyless, which names no key.
func (p Principal) MaySignWith(keyID string) bool {
	return p.SigningKeys == nil || slices.Contains(p.SigningKeys, keyID)
}
