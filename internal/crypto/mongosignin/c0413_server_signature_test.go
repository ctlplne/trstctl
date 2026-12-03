// SPDX-License-Identifier: BUSL-1.1

package mongosignin

import (
	"bytes"
	"encoding/base64"
	"net"
	"regexp"
	"strings"
	"testing"
)

// scriptedSCRAMConn plays a MongoDB server for authenticate: it echoes the
// client's nonce into a server-first message and answers the client-final
// with a caller-chosen reply.
type scriptedSCRAMConn struct {
	net.Conn
	finalReply []E
	out        bytes.Buffer
	writes     int
}

var nonceInStart = regexp.MustCompile(`r=([A-Za-z0-9+/]{24})`)

func (c *scriptedSCRAMConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == 1 {
		m := nonceInStart.FindSubmatch(p)
		if m == nil {
			panic("no client nonce in saslStart")
		}
		serverFirst := "r=" + string(m[1]) + "server,s=" + base64.StdEncoding.EncodeToString([]byte("salt-salt-salt")) + ",i=4096"
		c.queue([]E{{"ok", float64(1)}, {"conversationId", int32(1)}, {"done", false}, {"payload", []byte(serverFirst)}})
	} else {
		c.queue(c.finalReply)
	}
	return len(p), nil
}

func (c *scriptedSCRAMConn) queue(doc []E) {
	c.out.Write(commandFrame(commandPayload(0, Encode(doc))))
}

func (c *scriptedSCRAMConn) Read(p []byte) (int, error) { return c.out.Read(p) }

// C0413: a reply of done:true with no server-final signature must not sign
// the session in.
func TestC0413DoneWithoutAServerSignatureIsRefused(t *testing.T) {
	for name, final := range map[string][]E{
		"no payload":      {{"ok", float64(1)}, {"done", true}},
		"empty payload":   {{"ok", float64(1)}, {"done", true}, {"payload", []byte{}}},
		"non-binary body": {{"ok", float64(1)}, {"done", true}, {"payload", "v=AAAA"}},
	} {
		t.Run(name, func(t *testing.T) {
			conn := &scriptedSCRAMConn{finalReply: final}
			err := authenticate(conn, &Target{User: "alice", Password: []byte("pw"), AuthSource: "admin"})
			if err == nil || !strings.Contains(err.Error(), "without proving") {
				t.Fatalf("authenticate = %v, want a refusal for a server that never proved the password", err)
			}
		})
	}
}
