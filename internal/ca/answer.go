// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode"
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
