// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// N0137: the aws-acm load balancing endpoint is an egress target and goes
// through the same endpoint validation as the primary one.
func TestN0137ELBEndpointIsValidated(t *testing.T) {
	target := func(elb string) []byte {
		return []byte(`{"endpoint":"https://8.8.8.8","region":"us-east-1","access_key_id":"AKIDEXAMPLE","secret_access_key_ref":"secret://connectors/aws-acm/n0137",` +
			`"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/50dc6c495c0c9188/f2f7dc8efc522ab2","elb_endpoint":"` + elb + `"}`)
	}
	if _, err := validatedHTTPConnectorTarget(config.Connectors{}, "aws-acm", target("https://8.8.4.4")); err != nil {
		t.Fatalf("public elb endpoint refused: %v", err)
	}
	for _, elb := range []string{"https://127.0.0.1", "https://169.254.169.254", "http://8.8.4.4"} {
		if _, err := validatedHTTPConnectorTarget(config.Connectors{}, "aws-acm", target(elb)); err == nil {
			t.Fatalf("elb_endpoint %q accepted", elb)
		}
	}
}
