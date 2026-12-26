// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/profile"
)

// DescribeRefusedCertificate says in one sentence what the CA sent and what the
// rule wants. reason is the check's own error.
func DescribeRefusedCertificate(req IssueRequest, cert Certificate, reason error) string {
	sent := "The CA sent a certificate"
	if info, err := certinfo.Inspect(cert.CertificatePEM); err == nil {
		sent = fmt.Sprintf("The CA sent a certificate for %s, valid for %s, with a %s key",
			strings.Join(info.Names(), ", "), plainLifetime(info.NotAfter.Sub(info.NotBefore)), info.KeyAlgorithm)
	}
	want := strings.TrimPrefix(reason.Error(), ErrExternalProfileRefused.Error()+": ")
	var refusal *profile.Refusal
	if errors.As(reason, &refusal) {
		want = refusal.Error()
	}
	if req.TTL > 0 {
		sent += fmt.Sprintf(" (asked for %s)", plainLifetime(req.TTL))
	}
	rule := "the request"
	if req.ProfileName != "" {
		rule = fmt.Sprintf("the certificate rule %q", req.ProfileName)
	}
	return CleanSentence(fmt.Sprintf("%s. It breaks %s: %s.", sent, rule, strings.TrimSuffix(want, ".")))
}

// CleanSentence bounds a sentence trstctl wrote itself.
func CleanSentence(sentence string) string {
	const limit = 1024
	if len(sentence) > limit {
		return strings.ToValidUTF8(sentence[:limit], "") + "…"
	}
	return sentence
}

// plainLifetime writes a lifetime the way a person says it.
func plainLifetime(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	default:
		return d.String()
	}
}

// StandingRefusal is the error for an order that waits for a person after a
// refused certificate. It asks the CA for nothing.
func StandingRefusal(sentence string) error {
	return safeExternalIssueError(enrollmentdiag.SignedProfileRefused, sentence, ErrExternalProfileRefused)
}
