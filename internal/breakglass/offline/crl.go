// SPDX-License-Identifier: BUSL-1.1

package offline

import (
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
)

// The list of the emergency CA says which of its certificates are revoked. Only the sealed
// recovery key can sign it, and only when the custodians approved the exact serials, so the
// control plane can ask for a certificate to be listed and never list one itself.

// MaxCRLSerials bounds the serials one list carries, and MaxCRLValidity how long it lasts.
const (
	MaxCRLSerials  = 10_000
	MaxCRLValidity = 400 * 24 * time.Hour
)

// CRLRequest is the exact list every custodian reviews and signs. It names every serial the
// list carries: a serial left out is no longer revoked for those who read the list.
type CRLRequest struct {
	ID              string   `json:"id"`
	TenantID        string   `json:"tenant_id"`
	DeploymentID    string   `json:"deployment_id"`
	Epoch           uint64   `json:"epoch"`
	CAKeySHA256     string   `json:"ca_public_key_sha256"`
	Requester       string   `json:"requester"`
	Reason          string   `json:"reason"`
	Serials         []string `json:"serials"`
	ValiditySeconds int64    `json:"validity_seconds"`
	// PreparedAt is when the request was written, so before anybody approved it. The
	// signer refuses a request that is older than the newest list it signed.
	PreparedAt time.Time `json:"prepared_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// CanonicalBytes has one encoding, separated by its domain from a certificate request, so
// that an approval of one is never an approval of the other.
func (r CRLRequest) CanonicalBytes() ([]byte, error) {
	if r.ExpiresAt.IsZero() {
		return nil, errors.New("breakglass: offline list request expiry is required")
	}
	if r.PreparedAt.IsZero() {
		return nil, errors.New("breakglass: the offline list request does not say when it was prepared; prepare it again")
	}
	return json.Marshal(struct {
		Domain          string   `json:"domain"`
		ID              string   `json:"id"`
		TenantID        string   `json:"tenant_id"`
		DeploymentID    string   `json:"deployment_id"`
		Epoch           uint64   `json:"epoch"`
		CAKeySHA256     string   `json:"ca_public_key_sha256"`
		Requester       string   `json:"requester"`
		Reason          string   `json:"reason"`
		Serials         []string `json:"serials"`
		ValiditySeconds int64    `json:"validity_seconds"`
		PreparedAt      int64    `json:"prepared_at_unix_nano"`
		ExpiresAt       int64    `json:"expires_at_unix_nano"`
	}{"trstctl.breakglass.offline.crl.v1", r.ID, r.TenantID, r.DeploymentID, r.Epoch, r.CAKeySHA256, r.Requester,
		r.Reason, r.Serials, r.ValiditySeconds, r.PreparedAt.UTC().UnixNano(), r.ExpiresAt.UTC().UnixNano()})
}

// NormalizeSerials reads serial numbers in hexadecimal, as openssl and the console print
// them, with or without colons, and returns each once in a fixed order.
func NormalizeSerials(serials []string) ([]string, error) {
	var out []string
	for _, raw := range serials {
		text := strings.ReplaceAll(strings.TrimSpace(raw), ":", "")
		if text == "" {
			continue
		}
		serial, ok := new(big.Int).SetString(text, 16)
		if !ok || serial.Sign() <= 0 {
			return nil, errors.New("breakglass: " + raw + " is not a serial number in hexadecimal")
		}
		out = append(out, serial.Text(16))
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > MaxCRLSerials {
		return nil, errors.New("breakglass: a list needs between 1 and 10000 serial numbers")
	}
	return out, nil
}

// VerifyCRLApprovals is the signer-side gate for a list.
func VerifyCRLApprovals(policy OfflinePolicy, request CRLRequest, approvals []OfflineApproval, now time.Time) error {
	if err := ValidateOfflinePolicy(policy); err != nil {
		return err
	}
	if request.TenantID != policy.TenantID || request.DeploymentID != policy.DeploymentID || request.Epoch != policy.Epoch {
		return errors.New("breakglass: offline list request does not match installed tenant, deployment and policy epoch")
	}
	serials, err := NormalizeSerials(request.Serials)
	if err != nil {
		return err
	}
	if !slices.Equal(serials, request.Serials) || strings.TrimSpace(request.ID) == "" || strings.TrimSpace(request.Reason) == "" ||
		!policy.KnowsRequester(request.Requester) || request.ValiditySeconds <= 0 ||
		request.ValiditySeconds > int64(MaxCRLValidity/time.Second) {
		return errors.New("breakglass: offline list request identity, reason, serials or lifetime is invalid")
	}
	if request.PreparedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("breakglass: offline list request was prepared in the future; check the clocks and prepare it again")
	}
	if !request.ExpiresAt.After(now) || request.ExpiresAt.After(now.Add(24*time.Hour)) {
		return errors.New("breakglass: offline list request has expired or exceeds the approval window")
	}
	message, err := request.CanonicalBytes()
	if err != nil {
		return err
	}
	return verifyQuorum(policy, request.Requester, message, approvals)
}
