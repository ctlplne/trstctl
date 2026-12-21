// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/crypto/trust/trusttest"
)

// tinyDirectory answers just enough LDAP for a sign-in: StartTLS (when
// allowed), a simple bind that accepts one password, and unbind.
func tinyDirectory(t *testing.T, server *trusttest.PrivateCAServerTLS, ldaps bool) string {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := inner
	if ldaps {
		listener = server.Listen(inner)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					packet, err := ber.ReadPacket(conn)
					if err != nil || len(packet.Children) < 2 {
						return
					}
					id := packet.Children[0].Value
					op := packet.Children[1]
					reply := func(tag ber.Tag, code int64) bool {
						envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
						envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
						body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Response")
						body.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
						body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
						body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
						envelope.AppendChild(body)
						_, err := conn.Write(envelope.Bytes())
						return err == nil
					}
					switch op.Tag {
					case ldap.ApplicationExtendedRequest:
						if ldaps || !reply(ldap.ApplicationExtendedResponse, 0) {
							return
						}
						upgraded, err := server.Upgrade(conn)
						if err != nil {
							return
						}
						conn = upgraded
					case ldap.ApplicationBindRequest:
						code := int64(ldap.LDAPResultInvalidCredentials)
						if len(op.Children) == 3 && op.Children[2].Data.String() == "right password" {
							code = ldap.LDAPResultSuccess
						}
						if !reply(ldap.ApplicationBindResponse, code) {
							return
						}
					default:
						return
					}
				}
			}(conn)
		}
	}()
	return listener.Addr().String()
}

// A directory under a private CA is reached over LDAPS or StartTLS only with
// auth.ldap.ca_file; without it the connection fails before any password is
// sent, and plaintext to a non-loopback directory is refused.
func TestLDAPSignInTrustsAPrivateDirectoryCAOverLDAPSAndStartTLS(t *testing.T) {
	server := trusttest.NewPrivateCAServerTLS(t)
	for _, tc := range []struct {
		name     string
		scheme   string
		startTLS bool
	}{
		{"ldaps", "ldaps", false},
		{"starttls", "ldap", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := tinyDirectory(t, server, tc.scheme == "ldaps")
			// The fixture certificate names 127.0.0.1; a non-loopback name
			// would also be required to get plaintext refused, so the URL
			// keeps the address and StartTLS makes it TLS before the bind.
			verifier := LDAPVerifier{URL: tc.scheme + "://" + addr, UserDNTemplate: "uid={username},ou=people,dc=example,dc=test",
				StartTLS: tc.startTLS, Timeout: 3 * time.Second}
			if _, err := verifier.Verify(context.Background(), "alice", []byte("right password")); err == nil ||
				!strings.Contains(err.Error(), "certificate") {
				t.Fatalf("without the CA file: %v, want a certificate trust failure", err)
			}
			verifier.CAPEM = server.CAPEM
			conn, err := dialLDAPWithTrust(verifier.URL, 3*time.Second, ldapTrust{CAPEM: server.CAPEM, StartTLS: tc.startTLS})
			if err != nil {
				t.Fatalf("dial with the CA file: %v", err)
			}
			if err := conn.Bind("uid=alice,ou=people,dc=example,dc=test", "right password"); err != nil {
				t.Fatalf("bind over TLS with the CA file: %v", err)
			}
			if err := conn.Bind("uid=alice,ou=people,dc=example,dc=test", "wrong password"); err == nil {
				t.Fatal("the fixture accepted a wrong password")
			}
			_ = conn.Close()
		})
	}
	if _, err := dialLDAPWithTrust("ldap://directory.example.test:389", time.Second, ldapTrust{}); err == nil ||
		!strings.Contains(err.Error(), "start_tls") {
		t.Fatalf("plaintext to a remote directory: %v, want a refusal naming start_tls", err)
	}
	if _, err := dialLDAPWithTrust("ldaps://127.0.0.1:1", time.Second, ldapTrust{CAPEM: []byte("not a certificate")}); err == nil ||
		!strings.Contains(err.Error(), "CA file") {
		t.Fatalf("a CA file without a certificate: %v, want a refusal naming the CA file", err)
	}
}
