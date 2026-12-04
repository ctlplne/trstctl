// SPDX-License-Identifier: BUSL-1.1

package native_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/connector/native"
)

const n0137ACM = `{"endpoint":"https://acm.us-east-1.amazonaws.com","region":%q,"access_key_id":"AKIDEXAMPLE","secret_access_key_ref":"secret://c/a","listener_arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/50dc6c495c0c9188/f2f7dc8efc522ab2","elb_endpoint":%q}`

func TestN0137SecondaryURLsAreHeldToTheEndpointRule(t *testing.T) {
	for _, tc := range []struct {
		name, region, elb string
		ok                bool
	}{
		{"https public", "us-east-1", "https://elasticloadbalancing.us-east-1.amazonaws.com", true},
		{"loopback emulator http", "us-east-1", "http://127.0.0.1:4566", true},
		{"public http", "us-east-1", "http://elb.attacker.example", false},
		{"userinfo", "us-east-1", "https://u:p@elb.example.test", false},
		{"relative", "us-east-1", "elb.example.test", false},
		{"bad region", "us-east-1.evil.example/", "https://elb.example.test", false},
	} {
		raw := json.RawMessage(fmt.Sprintf(n0137ACM, tc.region, tc.elb))
		_, err := native.DecodeTarget("aws-acm", raw)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
