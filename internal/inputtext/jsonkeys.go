// SPDX-License-Identifier: BUSL-1.1

package inputtext

import "trstctl.com/trstctl/internal/crypto/jsonkeys"

// ErrSecondSpelling means an object names one field twice, exactly or in other letter case.
var ErrSecondSpelling = jsonkeys.ErrSecondSpelling

// FoldKey is jsonkeys.FoldKey.
func FoldKey(key string) string { return jsonkeys.FoldKey(key) }

// OneSpelling is jsonkeys.OneSpelling, for a request that somebody sent.
func OneSpelling(raw []byte, freeKeys ...string) error { return jsonkeys.OneSpelling(raw, freeKeys...) }

// SavedFile is jsonkeys.SavedFile, for the file of an answer that somebody saved.
func SavedFile(raw []byte, freeKeys ...string) error { return jsonkeys.SavedFile(raw, freeKeys...) }

// OneKey is jsonkeys.OneKey.
func OneKey(raw []byte) error { return jsonkeys.OneKey(raw) }
