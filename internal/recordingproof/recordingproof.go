// SPDX-License-Identifier: BUSL-1.1

// Package recordingproof checks a saved export of a session recording: the audit key's
// signature over its manifest, and that the frames are the bytes the manifest names. It needs
// no server, so whoever receives an export can check it with keys they pinned themselves.
package recordingproof

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/inputtext"
)

// Manifest is the signed description of a sealed recording.
type Manifest struct {
	Scope          string    `json:"scope,omitempty"`
	Kind           string    `json:"kind"`
	TenantID       string    `json:"tenant_id"`
	SessionID      string    `json:"session_id"`
	GatewayAgentID string    `json:"gateway_agent_id"`
	StartedAt      time.Time `json:"started_at"`
	LastChunkAt    time.Time `json:"last_chunk_at"`
	FinalReceived  bool      `json:"final_received"`
	Chunks         []Chunk   `json:"chunks"`
	Bytes          int64     `json:"bytes"`
	ChainHead      string    `json:"chain_head"`
	SealedAt       time.Time `json:"sealed_at"`
}

// Chunk is one stored piece of a recording.
type Chunk struct {
	Ord          int    `json:"ord"`
	Attempt      int    `json:"attempt"`
	Seq          int    `json:"seq"`
	ObjectRef    string `json:"object_ref"`
	SHA256       string `json:"sha256"`
	SealedSHA256 string `json:"sealed_sha256"`
	Size         int    `json:"size"`
}

// LegacyArtifact is the signing domain of manifests made before the signer admitted the kind.
const LegacyArtifact = "pam-session-recording-manifest"

var zeroChain = make([]byte, 32)

// Chain extends a recording's chain by one chunk's digest.
func Chain(prev string, sum []byte) (string, error) {
	p := zeroChain
	if prev != "" {
		var err error
		if p, err = hex.DecodeString(prev); err != nil || len(p) != 32 {
			return "", errors.New("recording chain head is malformed")
		}
	}
	return hex.EncodeToString(crypto.SHA256Sum(append(append([]byte(nil), p...), sum...))), nil
}

// ErrChanged is a recording that does not hold what its signature covers.
var ErrChanged = errors.New("the recording does not hold what its signature covers: it was changed or cut")

// MatchFrames checks that the frames of an export are the bytes whose digests the signed
// manifest names, chunk by chunk, and that the digests reach the manifest's chain head. A
// browser that reads and writes the file again keeps the order of the names and writes <, >
// and & as they are, so the recorder's escaping of them is put back before the comparison.
func MatchFrames(m Manifest, frames []json.RawMessage) error {
	next, chain := 0, ""
	for _, chunk := range m.Chunks {
		var got []byte
		for len(got) < chunk.Size && next < len(frames) {
			var compact, line bytes.Buffer
			if err := json.Compact(&compact, frames[next]); err != nil {
				return ErrChanged
			}
			json.HTMLEscape(&line, compact.Bytes())
			got = append(append(got, line.Bytes()...), '\n')
			next++
		}
		sum := crypto.SHA256Sum(got)
		if len(got) != chunk.Size || hex.EncodeToString(sum) != chunk.SHA256 {
			return ErrChanged
		}
		var err error
		if chain, err = Chain(chain, sum); err != nil {
			return ErrChanged
		}
	}
	if next != len(frames) || (m.ChainHead != "" && chain != m.ChainHead) {
		return ErrChanged
	}
	return nil
}

// Verified is what the check of an export established.
type Verified struct {
	Manifest Manifest
	// SHA256 is the digest of the signed manifest, under which a case names the recording.
	SHA256 string
}

// Verify checks a saved export against a separately pinned JWK set.
func Verify(document []byte, keys *jose.JWKSet) (Verified, error) {
	var saved struct {
		SessionID string            `json:"session_id"`
		Manifest  json.RawMessage   `json:"manifest"`
		Signature string            `json:"manifest_signature"`
		Frames    []json.RawMessage `json:"frames"`
	}
	if err := inputtext.SavedFile(document); err != nil {
		return Verified{}, fmt.Errorf("read the export: %w", err)
	}
	strict := json.NewDecoder(bytes.NewReader(document))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&saved); err != nil || saved.Signature == "" {
		return Verified{}, errors.New("this is not a recording export; save the whole 'access sessions recording-export' answer")
	}
	if _, err := strict.Token(); !errors.Is(err, io.EOF) {
		return Verified{}, errors.New("there is something after the export: the file was changed")
	}
	signed, err := keys.VerifyArtifact(saved.Signature, jose.ArtifactPAMRecordingManifest)
	if err != nil {
		signed, err = keys.VerifyArtifact(saved.Signature, LegacyArtifact)
	}
	if err != nil {
		return Verified{}, fmt.Errorf("the signature does not verify with the pinned keys: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(signed, &manifest); err != nil || manifest.SessionID == "" {
		return Verified{}, errors.New("the signed manifest names no session")
	}
	var shown, covered any
	for data, into := range map[*[]byte]*any{(*[]byte)(&saved.Manifest): &shown, &signed: &covered} {
		decoder := json.NewDecoder(bytes.NewReader(*data))
		decoder.UseNumber()
		if err := decoder.Decode(into); err != nil {
			return Verified{}, fmt.Errorf("read the manifest: %w", err)
		}
	}
	if !reflect.DeepEqual(shown, covered) {
		return Verified{}, errors.New(`"manifest" is not what was signed: the file was changed`)
	}
	if saved.SessionID != manifest.SessionID {
		return Verified{}, errors.New(`"session_id" is not what was signed: the file was changed`)
	}
	if err := MatchFrames(manifest, saved.Frames); err != nil {
		return Verified{}, err
	}
	return Verified{Manifest: manifest, SHA256: crypto.SHA256Hex(signed)}, nil
}
