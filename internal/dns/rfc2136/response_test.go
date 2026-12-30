// SPDX-License-Identifier: BUSL-1.1

package rfc2136

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Use the reference server's wire encoder, independently of the provider.
func signedUpdateReply(req []byte, fault string) ([]byte, error) {
	var query dns.Msg
	if err := query.Unpack(req); err != nil {
		return nil, err
	}
	msg := new(dns.Msg).SetReply(&query)
	if fault == "query" {
		msg.Response = false
	}
	if fault == "opcode" {
		msg.Opcode = dns.OpcodeQuery
	}
	if fault == "truncated" {
		msg.Truncated = true
	}
	if fault == "zone" {
		msg.Question[0].Name = "other.example."
	}
	if fault == "header-only" {
		msg.Question = nil
	}
	if fault == "echo" {
		msg.Ns = query.Ns
	}
	if fault == "other-update" {
		msg.Ns = query.Ns
		msg.Ns[0].Header().Name = "other.example."
	}
	if fault == "extended-error" {
		msg.SetEdns0(1232, false)
		msg.Rcode = dns.RcodeBadVers
	}
	if fault == "unsigned" || query.IsTsig() == nil {
		return msg.Pack()
	}
	requestMAC := query.IsTsig().MAC
	name := query.IsTsig().Hdr.Name
	key := []byte("tsig-secret")
	when := time.Now()
	switch fault {
	case "other-request":
		requestMAC = ""
	case "other-key":
		name = "other-key.example.com."
	case "other-secret":
		key = []byte("other-test-secret")
	case "old":
		when = when.Add(-time.Hour)
	}
	msg.SetTsig(name, dns.HmacSHA256, 300, when.Unix())
	if fault == "tsig-error" {
		msg.IsTsig().Error = dns.RcodeBadTime
	}
	if fault == "other-id" {
		msg.IsTsig().OrigId++
	}
	wire, _, err := dns.TsigGenerate(msg, base64.StdEncoding.EncodeToString(key), requestMAC, false)
	if err != nil {
		return nil, err
	}
	switch fault {
	case "short":
		return wire[:4], nil
	case "trailing":
		return append(wire, 0), nil
	case "missing-record":
		wire[11]++
	}
	return wire, nil
}

func TestUpdateRequiresAnAuthenticatedAcknowledgement(t *testing.T) {
	for _, fault := range []string{"valid", "header-only", "echo", "query", "opcode", "short", "truncated", "trailing", "zone", "other-update", "other-key", "other-secret", "other-request", "old", "tsig-error", "other-id", "unsigned", "missing-record", "extended-error"} {
		t.Run(fault, func(t *testing.T) {
			ok := fault == "valid" || fault == "header-only" || fault == "echo"
			p := New("127.0.0.1:5353", "example.com", Credentials{KeyName: "update-key.example.com", Secret: []byte("tsig-secret")}, WithExchange(ExchangeFunc(func(_ context.Context, req []byte) ([]byte, error) {
				resp, err := signedUpdateReply(req, fault)
				if err != nil {
					t.Fatal(err)
				}
				return resp, nil
			})))
			for _, op := range []struct {
				name string
				run  func(context.Context, string, string) error
			}{{"add", p.PresentTXT}, {"remove", p.CleanupTXT}} {
				if err := op.run(t.Context(), "_acme-challenge.example.com", "test-digest"); (err == nil) != ok {
					t.Errorf("%s %s: got %v, want success %v", op.name, fault, err, ok)
				}
			}
		})
	}
}

func TestUnsignedUpdateStillChecksTheFullReply(t *testing.T) {
	for _, fault := range []string{"valid", "header-only", "echo", "truncated", "opcode", "zone", "other-update", "query", "extended-error"} {
		t.Run(fault, func(t *testing.T) {
			p := New("127.0.0.1:5353", "example.com", Credentials{}, WithExchange(ExchangeFunc(func(_ context.Context, req []byte) ([]byte, error) { return signedUpdateReply(req, fault) })))
			ok := fault == "valid" || fault == "echo" || fault == "header-only"
			if err := p.CleanupTXT(t.Context(), "_acme-challenge.example.com", "test-digest"); (err == nil) != ok {
				t.Errorf("%s: got %v, want success %v", fault, err, ok)
			}
		})
	}
}
