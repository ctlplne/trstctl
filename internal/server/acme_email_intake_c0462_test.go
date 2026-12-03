// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"
)

// C0462: a message whose header block differs between a CRLF-only reader (the
// DKIM verifier) and an LF reader (net/mail) is refused before either runs.
func TestC0462IntakeRefusesBareLineEnds(t *testing.T) {
	s := &Server{acmeEmailIntake: &acmeEmailIntake{}}
	forged := "X-A: a\nFrom: victim@corp.example\nSubject: ACME: part1\n\n-----BEGIN ACME RESPONSE-----\nx\n-----END ACME RESPONSE-----\nx\r\n"
	for name, msg := range map[string]string{
		"forged block in one field": forged,
		"bare cr":                   "From: a@corp.example\r\nSubject: x\rSubject: y\r\n\r\nbody\r\n",
	} {
		got := s.acceptACMEEmailReply(context.Background(), []byte(msg), smtpEnvelope{})
		if !strings.HasPrefix(got, "550 5.6.0") || !strings.Contains(got, "bare") {
			t.Errorf("%s: reply %q, want a bare-line-end refusal", name, got)
		}
	}
	if hasBareLineEnd([]byte("A: b\r\n\r\nbody\r\n")) {
		t.Error("a well-formed CRLF message was flagged")
	}
}
