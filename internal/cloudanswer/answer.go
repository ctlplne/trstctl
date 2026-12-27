// SPDX-License-Identifier: BUSL-1.1

// Package cloudanswer keeps the part of another system's refusal that a person can act on:
// the name of the reason and the sentence that goes with it, such as the missing right and
// the resource. It takes named fields of the answer, never the body as a whole, and nothing
// that was sent.
package cloudanswer

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
	"unicode"
)

// MaxBytes bounds what is kept of another system's words.
const MaxBytes = 400

// ReadLimit is how much of an error answer is read to find the reason.
const ReadLimit = 16 << 10

// Reason is one line for an answer that refused or failed a request, such as
// "HTTP 400 AccessDeniedException: User ... is not authorized to perform: acm:ImportCertificate".
func Reason(status int, header http.Header, body []byte, sent ...[]byte) string {
	code, message := fields(body)
	if code == "" && header != nil {
		code = shortCode(header.Get("X-Amzn-Errortype"))
	}
	out := "HTTP " + strconv.Itoa(status)
	if code != "" {
		out += " " + code
	}
	if message != "" {
		out += ": " + message
	}
	if code == "" && message == "" {
		if text := http.StatusText(status); text != "" {
			out += " " + text + ","
		}
		out += " without a reason"
	}
	return Clean(out, sent...)
}

// Code is the answer's own name for the reason, or "".
func Code(header http.Header, body []byte) string {
	code, _ := fields(body)
	if code == "" && header != nil {
		code = shortCode(header.Get("X-Amzn-Errortype"))
	}
	return code
}

// text is a JSON field that may hold a string or a number.
type text string

func (t *text) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		*t = text(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		*t = text(n.String())
	}
	return nil
}

type jsonError struct {
	Type      text            `json:"__type"`
	Code      text            `json:"code"`
	ErrorCode text            `json:"errorcode"`
	Status    text            `json:"status"`
	Message   text            `json:"message"`
	Msg       text            `json:"msg"`
	Error     json.RawMessage `json:"error"`
	Errors    []text          `json:"errors"`
}

// fields reads the named reason fields of the answer shapes that trstctl meets: AWS JSON and
// Query APIs, Azure, Google, Vault and the appliance APIs.
func fields(body []byte) (code, message string) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return "", ""
	}
	if body[0] == '<' {
		return xmlFields(body)
	}
	var answer jsonError
	if json.Unmarshal(body, &answer) != nil {
		return "", ""
	}
	code = first(shortCode(string(answer.Type)), string(answer.Code), string(answer.ErrorCode), string(answer.Status))
	message = first(string(answer.Message), string(answer.Msg))
	if len(answer.Errors) > 0 && message == "" {
		message = string(answer.Errors[0])
	}
	var nested struct {
		Code    text `json:"code"`
		Status  text `json:"status"`
		Message text `json:"message"`
		Msg     text `json:"msg"`
		Inner   struct {
			Code text `json:"code"`
		} `json:"innererror"`
	}
	var sentence string
	switch {
	case json.Unmarshal(answer.Error, &nested) == nil && (nested.Message != "" || nested.Msg != "" || nested.Code != ""):
		// Google names the reason in status and repeats the HTTP status in code.
		code = first(string(nested.Status), string(nested.Inner.Code), string(nested.Code), code)
		message = first(string(nested.Message), string(nested.Msg), message)
	case json.Unmarshal(answer.Error, &sentence) == nil:
		message = first(message, sentence)
	}
	return code, message
}

// xmlFields takes the first <Code> and the first <Message> (or <msg>, or <line>) of an XML
// answer.
func xmlFields(body []byte) (code, message string) {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	element := ""
	for i := 0; i < 500; i++ {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			element = strings.ToLower(t.Name.Local)
		case xml.EndElement:
			element = ""
		case xml.CharData:
			value := strings.TrimSpace(string(t))
			switch {
			case value == "":
			case element == "code" && code == "":
				code = value
			case (element == "message" || element == "msg" || element == "line") && message == "":
				message = value
			}
		}
	}
	return code, message
}

// shortCode drops the namespace and the trailing address of an AWS error type.
func shortCode(value string) string {
	value, _, _ = strings.Cut(value, ":")
	if i := strings.LastIndexByte(value, '#'); i >= 0 {
		value = value[i+1:]
	}
	return strings.TrimSpace(value)
}

func first(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// Clean makes another system's text safe to keep: printable, on one line, bounded, without
// the values that were sent and without anything long enough to be a token or a key. Names
// of resources stay.
func Clean(value string, sent ...[]byte) string {
	raw := []byte(value)
	for _, secret := range sent {
		if secret = bytes.TrimSpace(secret); len(secret) >= 6 {
			raw = bytes.ReplaceAll(raw, secret, []byte("[removed]"))
		}
	}
	words := strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, strings.ToValidUTF8(string(raw), " ")))
	for i, word := range words {
		if !namesResource(word) && looksOpaque(word) {
			words[i] = "[removed]"
		}
	}
	clean := strings.Join(words, " ")
	if len(clean) > MaxBytes {
		clean = strings.ToValidUTF8(clean[:MaxBytes], "") + "…"
	}
	return clean
}

// namesResource reports an AWS, Azure or Google resource name. They are long, and they are
// what a person has to grant a right on.
func namesResource(word string) bool {
	word = strings.TrimLeft(word, "\"'(")
	for _, prefix := range []string{"arn:aws", "/subscriptions/", "projects/"} {
		if strings.HasPrefix(word, prefix) {
			return true
		}
	}
	return false
}

// looksOpaque reports a word that holds a long unbroken run of letters and digits, as a
// token, a key or a PEM line does and a name or a sentence does not.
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
