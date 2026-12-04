// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestN0107ClassicTargetsRefuseUnsafeKeysAtAdmission proves a sync target
// answers the key grammar question without a credential, so the API refuses a
// key at admission instead of failing later at delivery.
func TestN0107ClassicTargetsRefuseUnsafeKeysAtAdmission(t *testing.T) {
	k8s := &configuredSyncPusher{cfg: config.SecretSyncTargetConfig{Type: "kubernetes-secrets"}}
	if err := k8s.ValidKey("db-password"); err != nil {
		t.Fatalf("valid kubernetes key refused: %v", err)
	}
	if err := k8s.ValidKey("Other_Secret"); err == nil {
		t.Fatal("kubernetes key outside DNS-1123 accepted")
	}
	aws := &configuredSyncPusher{cfg: config.SecretSyncTargetConfig{Type: "aws-secrets-manager"}}
	if err := aws.ValidKey("prod/db"); err != nil {
		t.Fatalf("valid secret name refused: %v", err)
	}
	if err := aws.ValidKey("arn:aws:secretsmanager:us-east-1:111122223333:secret:other-AbCdEf"); err == nil {
		t.Fatal("secret ARN accepted")
	}
}
