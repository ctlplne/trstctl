// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/orchestrator"
)

// maxAnswerBytes bounds what is kept of a CA's own words.
const maxAnswerBytes = 300

// AnsweredError is a refusal or a wait that a person can act on: what the CA
// said, or what trstctl knows it is waiting for. The text holds no credential
// and is safe to store and to show.
type AnsweredError struct {
	Text  string
	cause error
}

// Error keeps the message of the error it was attached to: what a log or an
// existing caller reads does not change. AnswerText gives the text.
func (e *AnsweredError) Error() string {
	if e.cause != nil {
		return e.cause.Error()
	}
	return e.Text
}
func (e *AnsweredError) Unwrap() error { return e.cause }

// Answered attaches a text for a person to an error. Every sent value is
// removed from the text first: a CA or a gateway may echo a request.
func Answered(cause error, text string, sent ...[]byte) error {
	return &AnsweredError{Text: CleanAnswer(text, sent...), cause: cause}
}

// Refusal is a CA's refusal in its own words.
func Refusal(status int, message string, sent ...[]byte) error {
	message = CleanAnswer(message, sent...)
	if message == "" {
		return &AnsweredError{Text: fmt.Sprintf("the CA answered HTTP %d without a reason", status)}
	}
	return &AnsweredError{Text: fmt.Sprintf("the CA answered HTTP %d: %s", status, message)}
}

// ErrValidationRefused marks an order whose domain validation the CA tried and
// ended as failed.
var ErrValidationRefused = errors.New("ca: the CA did not accept the domain validation")

type validationRefusedError struct{ error }

func (e validationRefusedError) Unwrap() []error { return []error{e.error, ErrValidationRefused} }

// ValidationRefused adds ErrValidationRefused to err without changing its text.
func ValidationRefused(err error) error { return validationRefusedError{err} }

// comeBackError is a CA's request to ask again later.
type comeBackError struct {
	error
	at time.Time
}

func (e comeBackError) Unwrap() error { return e.error }

// ComeBack marks err as the CA's request not to be asked again before at. It is
// no failed attempt.
func ComeBack(err error, at time.Time) error { return comeBackError{err, at} }

func comeBackAt(err error) time.Time {
	var later comeBackError
	if errors.As(err, &later) {
		return later.at
	}
	return time.Time{}
}

// Pause waits for d between two questions to a CA. An outbox delivery holds no
// database session while it does, and a stop of the control plane ends it.
func Pause(ctx context.Context, d time.Duration) error {
	return orchestrator.WhileWaiting(ctx, func(ctx context.Context) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	})
}

// Interrupted reports a Pause that ended because the delivery stops here.
func Interrupted(err error) bool { return errors.Is(err, orchestrator.ErrDeliveryStopped) }

type signingGateKey struct{}

// SigningMarker is a CA that calls BeginSigning itself, right before the
// request that can create a certificate.
type SigningMarker interface{ MarksSigning() }

// BeginSigning records durably that the request which can create a certificate
// is about to be sent. An issuer that gets an error does not send it. Outside a
// delivery that needs the record it does nothing.
func BeginSigning(ctx context.Context) error {
	if begin, ok := ctx.Value(signingGateKey{}).(func(context.Context) error); ok {
		return begin(ctx)
	}
	return nil
}

// AnswerText is the text for a person in err, or "".
func AnswerText(err error) string {
	var answered *AnsweredError
	if errors.As(err, &answered) {
		return answered.Text
	}
	return ""
}

// CleanAnswer makes a remote system's text safe to keep: printable, on one
// line, bounded, without the values that were sent and without anything long
// enough to be a token or a key.
func CleanAnswer(text string, sent ...[]byte) string {
	raw := []byte(text)
	for _, value := range sent {
		if value = bytes.TrimSpace(value); len(value) >= 6 {
			raw = bytes.ReplaceAll(raw, value, []byte("[removed]"))
		}
	}
	words := strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, strings.ToValidUTF8(string(raw), " ")))
	for i, word := range words {
		if looksOpaque(word) {
			words[i] = "[removed]"
		}
	}
	clean := strings.Join(words, " ")
	if len(clean) > maxAnswerBytes {
		clean = strings.ToValidUTF8(clean[:maxAnswerBytes], "") + "…"
	}
	return clean
}

// looksOpaque reports a word that holds a long unbroken run of letters and
// digits, as a token, a key or a PEM line does and a name or a sentence does not.
func looksOpaque(word string) bool {
	run, letters, digits := 0, 0, 0
	for _, r := range word {
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		case r == '+' || r == '/' || r == '=' || r == '_' || r == '-':
		default:
			run, letters, digits = 0, 0, 0
			continue
		}
		if run++; run >= 32 && letters > 0 && digits > 0 {
			return true
		}
	}
	return false
}
