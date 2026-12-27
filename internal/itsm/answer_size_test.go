// SPDX-License-Identifier: BUSL-1.1

package itsm

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixedAnswer string

func (a fixedAnswer) Do(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(a))), Request: req}, nil
}

// The number and the state of a ticket go from the answer of the ticket system into an event, into
// the read model and into the list of tickets, so both are one short, clean line from the start.
func TestAnAnswerIsCutAndCleanedWhereItEnters(t *testing.T) {
	long := strings.Repeat("x", 900_000)
	conn := Conn{System: Jira, BaseURL: "https://tickets.example", Credential: []byte("token"),
		Client: fixedAnswer(`{"id":"10001","key":"` + long[:1000] + `","fields":{"status":{"name":"` + long + `\u001b[2J\u202e","statusCategory":{"key":"new"}}}}`)}
	rec, err := conn.Read(t.Context(), "10001")
	if err != nil {
		return
	}
	if len([]rune(rec.State)) > 120 || len([]rune(rec.Number)) > 64 || strings.ContainsAny(rec.State, "\x1b\u202e") {
		t.Errorf("one read keeps a state of %d bytes and a number of %d bytes; control characters stay: %v",
			len(rec.State), len(rec.Number), strings.ContainsAny(rec.State, "\x1b\u202e"))
	}
}
