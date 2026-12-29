// SPDX-License-Identifier: BUSL-1.1

package acm_test

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto/ctlog/ctlogtest"
)

// refusingList answers 403 to ListCertificates, as a role without that
// permission gets, and passes every other request on.
type refusingList struct{ next http.RoundTripper }

func (r refusingList) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.Header.Get("X-Amz-Target"), ".ListCertificates") {
		_ = req.Body.Close()
		return &http.Response{Request: req, StatusCode: http.StatusForbidden, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	return r.next.RoundTrip(req)
}

// ACM gives an import no idempotency token, so repeating a listener deploy
// whose answer was lost used to leave a second certificate in the account. A
// redelivery reuses the certificate the earlier attempt imported; it finds an
// ECDSA one too, which ACM's list leaves out unless it is asked for.
func TestListenerRedeliveryReusesTheEarlierImport(t *testing.T) {
	srv := acmtest.New(accessKey, secretKey)
	defer srv.Close()
	elb := acmtest.NewELB(accessKey, secretKey, listenerARN)
	defer elb.Close()
	connect := func(elbURL string) *acm.Connector {
		return acm.New("us-east-1", acm.Credentials{AccessKeyID: accessKey, SecretAccessKey: []byte(secretKey)},
			acm.WithEndpoint(srv.URL()), acm.WithListener(listenerARN), acm.WithELBEndpoint(elbURL))
	}
	ctx := context.Background()
	ops := connector.NewHTTPOps(srv.Client())
	der, _, err := ctlogtest.IssueCert("web.example.test", "web.example.test")
	if err != nil {
		t.Fatal(err)
	}
	dep := connector.NewDeployment("web-listener", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), listenerKey("ecdsa"))
	gone := acmtest.NewELB(accessKey, secretKey, listenerARN)
	gone.Close()
	if _, err := connector.Run(ctx, connect(gone.URL()), ops, dep); err == nil {
		t.Fatal("a deploy whose load balancer is unreachable reported success")
	}
	if arns := srv.ARNs(); len(arns) != 1 || elb.Serving() == arns[0] {
		t.Fatalf("after the interrupted deploy: certificates %v, listener on %q", arns, elb.Serving())
	}

	dep.Redelivery = true
	for attempt := 2; attempt <= 3; attempt++ {
		if _, err := connector.Run(ctx, connect(elb.URL()), ops, dep); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		if arns := srv.ARNs(); len(arns) != 1 || elb.Serving() != arns[0] {
			t.Fatalf("attempt %d left certificates %v and the listener on %q; want the one import served", attempt, arns, elb.Serving())
		}
	}

	// A redelivery that finds nothing imports: the earlier attempt never arrived.
	next := connector.NewDeployment("web-listener", listenerPEM("next"), listenerKey("next"))
	next.Redelivery = true
	if _, err := connector.Run(ctx, connect(elb.URL()), ops, next); err != nil {
		t.Fatal(err)
	}
	if arns := srv.ARNs(); len(arns) != 2 || elb.Serving() != arns[1] {
		t.Fatalf("a redelivery with no earlier import left %v, listener on %q", arns, elb.Serving())
	}

	// A role that may not list cannot tell, so nothing is imported twice.
	blind := srv.Client()
	blind.Transport = refusingList{next: blind.Transport}
	last := connector.NewDeployment("web-listener", listenerPEM("last"), listenerKey("last"))
	last.Redelivery = true
	if _, err := connector.Run(ctx, connect(elb.URL()), connector.NewHTTPOps(blind), last); err == nil || !strings.Contains(err.Error(), "earlier attempt") {
		t.Fatalf("a redelivery that cannot look = %v, want a refusal that says so", err)
	}
	if arns := srv.ARNs(); len(arns) != 2 {
		t.Fatalf("a redelivery that cannot look imported anyway: %v", arns)
	}
}
