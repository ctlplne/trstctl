// SPDX-License-Identifier: BUSL-1.1

package authmethod

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// C0388: the header-form Authorization value must be exactly three parameters in
// the shape AWS signs, so trstctl and STS cannot read different SignedHeaders.
func TestC0388AWSIAMAuthorizationHeaderIsParsedStrictly(t *testing.T) {
	const serverID = "trstctl.example.test"
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	date := now.Format("20060102T150405Z")
	sig := strings.Repeat("a", 64)
	const scopeField = "Credential=AKIATEST/20261126/us-east-1/sts/aws4_request"
	signed := "SignedHeaders=host;x-amz-date;x-trstctl-aws-iam-server-id"
	try := func(auth string) error {
		raw, err := json.Marshal(AWSSignedGetCallerIdentityRequest{
			Method: http.MethodPost, URL: "https://sts.amazonaws.com/", Body: "Action=GetCallerIdentity&Version=2011-06-15",
			Headers: map[string][]string{"Authorization": {auth}, "X-Amz-Date": {date}, AWSIAMServerIDHeader: {serverID}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = validateAWSIAMProof(raw, serverID, now)
		return err
	}
	for name, auth := range map[string]string{
		"comma, no space":  "AWS4-HMAC-SHA256 " + scopeField + "," + signed + ",Signature=" + sig,
		"comma and space":  "AWS4-HMAC-SHA256 " + scopeField + ", " + signed + ", Signature=" + sig,
		"SignedHeaders ws": "AWS4-HMAC-SHA256 " + scopeField + "," + signed + " SignedHeaders=host;x-other,Signature=" + sig,
	} {
		err := try(auth)
		if name == "SignedHeaders ws" {
			if err == nil {
				t.Fatalf("%s accepted", name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
	for name, auth := range map[string]string{
		"lower-case name":   "AWS4-HMAC-SHA256 " + scopeField + ",signedheaders=host;x-amz-date;x-trstctl-aws-iam-server-id,Signature=" + sig,
		"extra parameter":   "AWS4-HMAC-SHA256 " + scopeField + "," + signed + ",Signature=" + sig + ",Extra=1",
		"reordered":         "AWS4-HMAC-SHA256 " + scopeField + ",Signature=" + sig + "," + signed,
		"tab separator":     "AWS4-HMAC-SHA256 " + scopeField + ",\t" + signed + ",Signature=" + sig,
		"equals in headers": "AWS4-HMAC-SHA256 " + scopeField + ",SignedHeaders=host;x-amz-date;x-trstctl-aws-iam-server-id=x,Signature=" + sig,
		"bad credential":    "AWS4-HMAC-SHA256 Credential=x y," + signed + ",Signature=" + sig,
	} {
		if err := try(auth); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
