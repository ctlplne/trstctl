// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// The approver of an image signature reads which image it is, and whether that
// comes from the signed bytes or from the requester.
func TestCodeSigningReviewSaysWhichImage(t *testing.T) {
	payload := []byte(`{"critical":{"identity":{"docker-reference":"registry.example.com/app"},"image":{"docker-manifest-digest":"sha256:abc"},"type":"cosign container image signature"}}`)
	req := CodeSigningRequest{KeyID: "release-key", ArtifactType: "oci-image", Digest: crypto.SHA256Sum(payload), Payload: payload}
	facts, err := codeSigningReviewFacts(req)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(facts, "\n")
	for _, want := range []string{"read from the signed payload: registry.example.com/app", "read from the signed payload: sha256:abc", "name, in the requester's words: not stated"} {
		if !strings.Contains(text, want) {
			t.Errorf("want %q in %q", want, text)
		}
	}
	req.Payload = nil
	if facts, err = codeSigningReviewFacts(req); err != nil || !strings.Contains(strings.Join(facts, "\n"), "cannot be checked") {
		t.Errorf("without a payload: %v %v", facts, err)
	}
	req.Payload = append(payload, ' ')
	if _, err := codeSigningReviewFacts(req); err == nil {
		t.Error("a payload that is not the signed bytes was accepted")
	}
}
