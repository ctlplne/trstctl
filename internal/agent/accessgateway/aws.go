// SPDX-License-Identifier: BUSL-1.1
package accessgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto/awssignin"
	"trstctl.com/trstctl/internal/crypto/secret"
)

type awsGatewayMaterial struct {
	id, key, token *secret.Buffer
	expiration     time.Time
}

func parseAWSGatewayMaterial(raw []byte) (*awsGatewayMaterial, error) {
	var decoded struct {
		AccessKeyID     secret.JSONBytes `json:"access_key_id"`
		SecretAccessKey secret.JSONBytes `json:"secret_access_key"`
		SessionToken    secret.JSONBytes `json:"session_token"`
		Expiration      time.Time        `json:"expiration"`
	}
	defer func() {
		secret.Wipe(decoded.AccessKeyID)
		secret.Wipe(decoded.SecretAccessKey)
		secret.Wipe(decoded.SessionToken)
	}()
	if len(raw) > 64<<10 || json.Unmarshal(raw, &decoded) != nil || len(decoded.AccessKeyID) == 0 || len(decoded.AccessKeyID) > 256 || len(decoded.SecretAccessKey) == 0 || len(decoded.SecretAccessKey) > 1024 || len(decoded.SessionToken) == 0 || len(decoded.SessionToken) > 32<<10 || decoded.Expiration.IsZero() {
		return nil, errors.New("accessgateway: invalid bounded AWS STS credential")
	}
	material := &awsGatewayMaterial{expiration: decoded.Expiration}
	var err error
	if material.id, err = secret.NewFrom(decoded.AccessKeyID); err != nil {
		return nil, err
	}
	if material.key, err = secret.NewFrom(decoded.SecretAccessKey); err != nil {
		material.destroy()
		return nil, err
	}
	if material.token, err = secret.NewFrom(decoded.SessionToken); err != nil {
		material.destroy()
		return nil, err
	}
	return material, nil
}

func (m *awsGatewayMaterial) destroy() {
	if m.id != nil {
		m.id.Destroy()
	}
	if m.key != nil {
		m.key.Destroy()
	}
	if m.token != nil {
		m.token.Destroy()
	}
}
func (m *awsGatewayMaterial) use(fn func(awssignin.Credentials) error) error {
	return m.id.Use(func(id []byte) error {
		return m.key.Use(func(key []byte) error {
			return m.token.Use(func(token []byte) error {
				return fn(awssignin.Credentials{AccessKeyID: id, SecretAccessKey: key, SessionToken: token})
			})
		})
	})
}

// recordAWS masks the exact injected bytes before any request/result text is
// made immutable. A truncated recording head drops a possibly completing secret.
func recordAWS(rec *connRecorder, material *awsGatewayMaterial, kind string, head []byte, size int) {
	if rec == nil {
		return
	}
	head = head[:min(len(head), clickhouseRecordBytes)]
	var masked []byte
	err := material.use(func(credential awssignin.Credentials) error {
		masked = maskAWSHead(credential, head, size)
		return nil
	})
	if err != nil {
		return
	}
	defer secret.Wipe(masked)
	rec.event("aws", kind, boundedHTTPText(masked, max(size, len(masked))), 0)
}

// maskAWSHead copies only a bounded recording head. Returned bytes contain no
// complete injected credential or truncated suffix that could finish one.
func maskAWSHead(credential awssignin.Credentials, head []byte, size int) []byte {
	masked := maskCredentialHead(head, size, credential.AccessKeyID, credential.SecretAccessKey, credential.SessionToken)
	return maskIssuedCredentialFields(masked)
}

// issuedCredentialFields matches the secret key and session token of a
// credential an STS response carries, in its XML or JSON form, to the end of
// the value or of the bounded head when the value is cut off (C0239).
var issuedCredentialFields = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?s)<SecretAccessKey>[^<]*(</SecretAccessKey>)?`), "<SecretAccessKey>[masked:credential]</SecretAccessKey>"},
	{regexp.MustCompile(`(?s)<SessionToken>[^<]*(</SessionToken>)?`), "<SessionToken>[masked:credential]</SessionToken>"},
	{regexp.MustCompile(`(?is)"(secret_?access_?key|session_?token)"\s*:\s*"[^"]*("|$)`), `"$1":"[masked:credential]"`},
}

// maskIssuedCredentialFields hides a newly issued secret key and session token
// in a recorded response, so a credential the target hands back never reaches a
// recording even though it is not one of the injected literals.
func maskIssuedCredentialFields(b []byte) []byte {
	for _, f := range issuedCredentialFields {
		if f.re.Match(b) {
			next := f.re.ReplaceAll(b, []byte(f.with))
			secret.Wipe(b)
			b = next
		}
	}
	return b
}

func maskCredentialHead(head []byte, size int, literals ...[]byte) []byte {
	head = head[:min(len(head), clickhouseRecordBytes)]
	masked := bytes.Clone(head)
	for _, literal := range literals {
		if len(literal) == 0 {
			continue
		}
		replaced := bytes.ReplaceAll(masked, literal, []byte("[masked:credential]"))
		secret.Wipe(masked)
		masked = replaced
		if size > len(head) {
			for n := min(len(masked), len(literal)-1); n >= 4; n-- {
				if bytes.Equal(masked[len(masked)-n:], literal[:n]) {
					short := append(bytes.Clone(masked[:len(masked)-n]), []byte("[masked:credential]")...)
					secret.Wipe(masked)
					masked = short
					break
				}
			}
		}
	}
	return masked
}

// stsActionAllowed reports whether an STS request names only an action that issues no
// credentials. The gateway signs whatever it is sent with the vaulted session, so an
// unfiltered STS session lets its user call AssumeRole (or another issuing action) and
// receive raw credentials the gateway promised to keep from them (C0239). The Action
// may be in the query or the form body; an action named twice, or none, is refused.
func stsActionAllowed(r *http.Request, body []byte) bool {
	actions := append([]string(nil), r.URL.Query()["Action"]...)
	if form, err := url.ParseQuery(string(body)); err == nil {
		actions = append(actions, form["Action"]...)
	}
	if len(actions) != 1 {
		return false
	}
	switch actions[0] {
	case "GetCallerIdentity", "GetAccessKeyInfo", "DecodeAuthorizationMessage":
		return true
	}
	return false
}

func serveAWS(ctx context.Context, client net.Conn, raw []byte, upstream httpUpstream, service, region string, deadline time.Time, dial func(context.Context, string, string) (net.Conn, error), rec *connRecorder) error {
	material, err := parseAWSGatewayMaterial(raw)
	secret.Wipe(raw)
	if err != nil {
		return err
	}
	defer material.destroy()
	deadline = earliest(deadline, material.expiration)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuseUntrustedTunnelRequest(w, r, upstream.TunnelCapability, tunnelAWS) {
			return
		}
		if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
			http.Error(w, "this cloud account forwards API requests only", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, snowflakeRequestBytes+1))
		defer secret.Wipe(body)
		if err != nil || len(body) > snowflakeRequestBytes {
			w.Header().Set("Connection", "close")
			http.Error(w, "cloud request exceeds its bound", http.StatusRequestEntityTooLarge)
			return
		}
		if service == "sts" && !stsActionAllowed(r, body) {
			http.Error(w, "this STS session forwards identity lookups only; it does not issue credentials", http.StatusForbidden)
			return
		}
		// Query auth is removed by the signer; record only the method/path/body,
		// never incoming authentication headers or query-string credentials.
		recordAWS(rec, material, "request", []byte(r.Method+" "+r.URL.Path), len(r.Method)+1+len(r.URL.Path))
		if len(body) > 0 {
			recordAWS(rec, material, "body", body[:min(len(body), clickhouseRecordBytes)], len(body))
		}
		response, err := credentialHTTPRoundTrip(r.Context(), r, body, upstream, deadline, dial, func(out *http.Request) (*secret.Buffer, error) {
			if !time.Now().Before(deadline) {
				return nil, errors.New("accessgateway: AWS session expired")
			}
			var headers []byte
			err := material.use(func(credential awssignin.Credentials) error {
				var err error
				headers, err = awssignin.Sign(out, body, credential, region, service, time.Now())
				return err
			})
			if err != nil {
				return nil, err
			}
			defer secret.Wipe(headers)
			return secret.NewFrom(headers)
		})
		if err != nil {
			http.Error(w, "the access gateway could not reach the cloud target", http.StatusBadGateway)
			return
		}
		defer func() { _ = response.Body.Close() }()
		if rec != nil {
			status := strconv.Itoa(response.StatusCode)
			rec.event("aws", "status", status, 0)
			response.Body = &recordedBody{ReadCloser: response.Body, done: func(head []byte, size int) { recordAWS(rec, material, "response", head, size) }}
		}
		for name, values := range response.Header {
			if name == "Connection" || name == "Transfer-Encoding" || name == "Content-Length" || name == "X-Amz-Security-Token" {
				continue
			}
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	})
	listener := newOneConnListener(client)
	var serving sync.WaitGroup
	server := &http.Server{Handler: handler, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 30 * time.Second, ConnState: func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			serving.Add(1)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			serving.Done()
		}
	}, ReadTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { <-listener.closed; _ = server.Close() }()
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, errOneConnDone) {
		return err
	}
	serving.Wait()
	return nil
}
