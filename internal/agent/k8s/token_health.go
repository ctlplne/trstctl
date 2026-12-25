// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// tokenPoll is how often a refused token's file is compared with the one that was refused.
var tokenPoll = 30 * time.Second

// tokenRefusedReason is the reason shared by the issuer condition, the messages of waiting
// objects, and what the controller reports to the control plane.
const tokenRefusedReason = "TokenRefused"

// tokenRefusedPosture is the posture reason for an object that waits on a refused token.
const tokenRefusedPosture = "token_refused"

// tokenFingerprinter is implemented by a signer that can say which credential it sends,
// without revealing it.
type tokenFingerprinter interface {
	TokenFingerprint() string
}

// tokenHealth remembers whether the control plane refuses the issuer token. It changes
// state only on an answer: a refusal (401 or 403) sets it, and any other answer from the
// control plane, which proves that the token was accepted, clears it.
type tokenHealth struct {
	mu          sync.Mutex
	refused     bool
	status      int
	reason      string // what the control plane said with a 403
	fingerprint string
	source      string
	logf        func(format string, args ...any)
	changed     func()
}

func isTokenRefusal(err error) (int, string, bool) {
	var status *SignerStatusError
	switch {
	case !errors.As(err, &status):
		return 0, "", false
	case status.Status == http.StatusForbidden:
		return status.Status, status.Detail, true
	default:
		return status.Status, "", status.Status == http.StatusUnauthorized
	}
}

// observe records the outcome of one call to the control plane. fingerprint names the
// credential that the call sent. It logs, and calls changed, only when the state changes.
func (h *tokenHealth) observe(err error, fingerprint string) {
	status, reason, refusal := isTokenRefusal(err)
	var answered *SignerStatusError
	if !refusal && err != nil && !errors.As(err, &answered) {
		return // no answer from the control plane says nothing about the token
	}
	h.mu.Lock()
	was, wasStatus := h.refused, h.status
	if !refusal {
		status = 0
	}
	h.refused, h.status, h.reason = refusal, status, reason
	if refusal {
		h.fingerprint = fingerprint
	}
	logf, changed := h.logf, h.changed
	message := h.message(status, reason)
	h.mu.Unlock()
	if was == refusal && wasStatus == status {
		return
	}
	if logf != nil {
		if refusal {
			logf("%s", message)
		} else {
			logf("the control plane accepts the issuer token again")
		}
	}
	if changed != nil {
		changed()
	}
}

// state reports whether the token is refused, and with which HTTP status.
func (h *tokenHealth) state() (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.message(h.status, h.reason), h.refused
}

// refusedMessage is what an operator reads when the token is refused.
func (h *tokenHealth) refusedMessage(status int, reason string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.message(status, reason)
}

// message never contains the token; it names where the token is read from. A 401 is about the
// token itself. A 403 is about what the token may do, and the control plane says what that is.
func (h *tokenHealth) message(status int, reason string) string {
	source := "the token file of the controller"
	if h.source != "" {
		source = "Secret " + h.source
	}
	if status == http.StatusForbidden {
		return fmt.Sprintf("the control plane does not let the issuer token sign here (status 403: %s). The token is read from %s. "+
			"It needs the scope certs:issue in the tenant that owns this CA, and an access rule of that tenant can refuse it. "+
			"To replace it, see \"Replace the issuer token\" in deploy/kubernetes/README.md. The controller tries again by itself",
			strings.TrimRight(reason, ". "), source)
	}
	return fmt.Sprintf("the control plane refused the issuer token (status %d: wrong, expired or revoked). The token is read from %s. "+
		"Make a new token with `trstctl token create --claimed --subject cluster-issuer --scopes certs:issue --ca <authority id> --profile <rule name>` "+
		"and put it in that Secret (deploy/kubernetes/README.md, \"Replace the issuer token\"). The controller tries again by itself",
		status, source)
}

// credentialChanged reports whether the signer now sends another credential than the one
// that was refused, so that waiting objects are tried without waiting for their back-off.
func (h *tokenHealth) credentialChanged(signer Signer) bool {
	finger, ok := signer.(tokenFingerprinter)
	if !ok {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.refused && finger.TokenFingerprint() != h.fingerprint
}

// watchedSigner reports each answer of the control plane to a tokenHealth.
type watchedSigner struct {
	inner  Signer
	health *tokenHealth
}

func (w *watchedSigner) Sign(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	fingerprint := ""
	if finger, ok := w.inner.(tokenFingerprinter); ok {
		fingerprint = finger.TokenFingerprint()
	}
	chain, err := w.inner.Sign(ctx, csrDER, ttl)
	w.health.observe(err, fingerprint)
	return chain, err
}

// watchedApprover reports each answer of the control plane to an evaluation to a tokenHealth, so
// that a token that may not evaluate is named as such, with what it lacks, and not as a failure of
// the request.
type watchedApprover struct {
	inner  Approver
	health *tokenHealth
}

func (w *watchedApprover) Evaluate(ctx context.Context, csrDER []byte, ttl time.Duration) (ApprovalDecision, error) {
	fingerprint := ""
	if finger, ok := w.inner.(tokenFingerprinter); ok {
		fingerprint = finger.TokenFingerprint()
	}
	decision, err := w.inner.Evaluate(ctx, csrDER, ttl)
	w.health.observe(err, fingerprint)
	return decision, err
}

func (w *watchedSigner) TokenFingerprint() string {
	if finger, ok := w.inner.(tokenFingerprinter); ok {
		return finger.TokenFingerprint()
	}
	return ""
}

// TokenFingerprint is a hash of the credential that the signer sends now, empty when it
// cannot be read. It lets the controller see that a Secret was replaced.
func (s *HTTPSigner) TokenFingerprint() string {
	token := s.bearerToken
	if s.tokenFile != "" {
		raw, err := os.ReadFile(s.tokenFile) // #nosec G304 -- operator-configured credential file (CWE-22)
		if err != nil {
			return ""
		}
		defer secret.Wipe(raw)
		token = bytes.TrimSpace(raw)
	}
	if len(token) == 0 {
		return ""
	}
	return crypto.SHA256Hex(token)
}

// WithTokenSecret names the Secret, as namespace/name/key, that holds the issuer token.
// Messages name it, so that an operator knows what to replace. It sets no credential.
func (c *IssuerController) WithTokenSecret(source string) *IssuerController {
	c.token.mu.Lock()
	c.token.source = source
	c.token.mu.Unlock()
	return c
}

// tokenRefusedFor says why a request that failed with err waits, or "" when the token is
// not the cause.
func (c *IssuerController) tokenRefusedFor(err error) string {
	status, reason, refused := isTokenRefusal(err)
	if !refused {
		return ""
	}
	return c.token.refusedMessage(status, reason)
}

// failedPostureBy marks resource failed with the reason that err gives.
func failedPostureBy(resource PostureResource, err error) PostureResource {
	resource = failedPosture(resource)
	if _, _, refused := isTokenRefusal(err); refused {
		resource.Reason = tokenRefusedPosture
	}
	return resource
}
