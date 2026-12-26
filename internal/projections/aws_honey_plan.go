// SPDX-License-Identifier: BUSL-1.1

package projections

import "errors"

// AWSHoneyPlan captures the reviewed placement before the outbox owns creation.
// The provider supplies the access-key ID later. Neither its secret nor the
// credentials used to reach the provider belong in this event.
type AWSHoneyPlan struct {
	Name                string   `json:"name"`
	Placement           string   `json:"placement"`
	AccountConfigID     string   `json:"account_config_id"`
	AccountID           string   `json:"account_id"`
	Regions             []string `json:"regions"`
	PollIntervalSeconds int      `json:"poll_interval_seconds"`
}

func (p AWSHoneyPlan) Created(leaseID, keyID string) AWSHoneyTokenCreated {
	return AWSHoneyTokenCreated{
		Name: p.Name, Placement: p.Placement, AccountConfigID: p.AccountConfigID, AccountID: p.AccountID,
		Regions: p.Regions, PollIntervalSeconds: p.PollIntervalSeconds, LeaseID: leaseID, AccessKeyID: keyID,
	}
}

// ValidateAWSHoneyPlan keeps the contract closed during both live admission and
// recovery. The placement is an optional field of the version that the last release
// reads: it has no provider of this name, so it never creates the credential.
func (p DynamicSecretLeasePending) ValidateAWSHoneyPlan(version int) error {
	plan := p.AWSHoney
	if plan == nil {
		return nil
	}
	if version != DynamicSecretEventSchemaVersion || plan.AccountConfigID == "" || p.Provider != "honey.aws."+plan.AccountConfigID || p.Role != "decoy" || p.RequestBinding == "" || len(p.SealedPreparation) > 0 ||
		plan.Name == "" || plan.Placement == "" || plan.AccountID == "" || len(plan.Regions) == 0 || plan.PollIntervalSeconds < 60 {
		return errors.New("projections: invalid AWS decoy issuance plan")
	}
	return nil
}
