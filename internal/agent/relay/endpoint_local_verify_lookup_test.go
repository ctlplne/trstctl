// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"trstctl.com/trstctl/internal/agent/transport"
)

// Whoever answers for a name can answer this machine's address first and another one the
// next time. The connection is held to this machine whatever the second lookup says.
func TestALocalCheckStaysOnTheMachineWhenTheNameChanges(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	var asked atomic.Int32
	go func() {
		buffer := make([]byte, 512)
		for {
			n, from, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true}, Questions: query.Questions}
			if question.Type == dnsmessage.TypeA && strings.HasPrefix(question.Name.String(), "changing.") {
				address := [4]byte{127, 0, 0, 1}
				if asked.Add(1) > 1 {
					address = [4]byte{192, 0, 2, 7}
				}
				answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class},
					Body: &dnsmessage.AResource{A: address}}}
			}
			if raw, err := answer.Pack(); err == nil {
				_, _ = server.WriteTo(raw, from)
			}
		}
	}()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })

	payload, err := json.Marshal(EndpointVerifyIntent{Vantage: transport.VantageLocal, TimeoutSeconds: 3,
		Endpoints: []EndpointExpectation{{EndpointID: "one", Address: "changing.example.test.:443", ServerName: "changing.example.test", Fingerprint: strings.Repeat("a", 64)}}})
	if err != nil {
		t.Fatal(err)
	}
	ch := &trustTestChannel{jobs: []Job{{JobID: 7, Attempt: 1, Kind: KindEndpointLocalVerify, Payload: payload}}}
	if _, err := RunOnce(t.Context(), ch, http.DefaultClient, 1, 30); err != nil || len(ch.reports) != 1 {
		t.Fatalf("reports = %+v, %v", ch.reports, err)
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(ch.reports[0].detail), &report); err != nil || len(report.Results) != 1 {
		t.Fatalf("report = %+v, %v", ch.reports[0], err)
	}
	got := report.Results[0]
	if said := got.Transcript.Error + " " + got.Detail; got.Transcript.Reached || !strings.Contains(said, "own machine") {
		t.Errorf("after %d lookups the check says %q, want the connection refused for leaving the machine", asked.Load(), said)
	}
}
