// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"encoding/json"
	"strings"
)

// Keys made in an appliance's HSM.
//
// A destination may say that its keys are made in the HSM of the appliance. The
// code that makes, binds or removes such a key is not part of this package: it
// is attached to an agent that carries it. What is here is what both sides of
// a job have to understand, and what a build without that code needs in order
// to refuse.

// The settings of an F5 destination that keeps its keys in an HSM.
const (
	SettingKeyStorage        = "key_storage"
	SettingHSMVendor         = "hsm_vendor"
	SettingHSMPartition      = "hsm_partition"
	SettingHSMKey            = "hsm_key_type"
	SettingHSMDeviceGroup    = "hsm_device_group"
	SettingHSMOverlapDays    = "hsm_overlap_days"
	SettingHSMDeviceCommands = "hsm_device_commands"
)

// The two values of SettingKeyStorage.
const (
	KeyStorageOnboardHSM = "onboard_hsm"
	KeyStorageNetworkHSM = "network_hsm"
)

// ApplianceHSMRemoveKind is the job that removes keys from an appliance after
// their overlap. An agent asks for it only when it carries the code for keys in
// an HSM, so asking for it is also how it says that it may be given the other
// jobs of such a destination.
const ApplianceHSMRemoveKind = "connector.hsm_remove"

// NeedsApplianceHSMField marks a queued job that only such an agent may claim.
const NeedsApplianceHSMField = "needs_appliance_hsm"

// KeysInHSM reports whether a destination's settings say that its keys are made
// in the appliance's HSM. Any value of the setting counts: a delivery that
// carries a software key never goes to such a destination.
func KeysInHSM(config []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(config, &fields) != nil {
		return false
	}
	raw, set := fields[SettingKeyStorage]
	if !set {
		return false
	}
	var value string
	return json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) != ""
}

// SoftwareKeyToHSMRefusal is what a delivery of a software key to such a
// destination answers.
const SoftwareKeyToHSMRefusal = "this destination makes its keys in the device's HSM, so no software key is delivered to it. Nothing was changed"

// HSMPlan is what the control plane allows one job to do with keys in an HSM.
// A relay acts on such a key only with a plan.
type HSMPlan struct {
	Storage        string `json:"storage"`
	Vendor         string `json:"vendor,omitempty"`
	Partition      string `json:"partition,omitempty"`
	Key            string `json:"key"`
	DeviceGroup    string `json:"device_group,omitempty"`
	DeviceCommands bool   `json:"device_commands,omitempty"`
	// Rollback names the objects to bind back to.
	Rollback *HSMObjects `json:"rollback,omitempty"`
	// Remove names the keys whose overlap has ended.
	Remove []HSMObjects `json:"remove,omitempty"`
}

// HSMObjects names one key and what was installed with it on a device.
type HSMObjects struct {
	Key   string `json:"key"`
	Cert  string `json:"cert,omitempty"`
	Chain string `json:"chain,omitempty"`
	// KeyID is the device's identifier of the key, empty where it was not read.
	KeyID     string `json:"key_id,omitempty"`
	Storage   string `json:"storage,omitempty"`
	Partition string `json:"partition,omitempty"`
	// Why says why a key that was to be removed is still there.
	Why string `json:"why,omitempty"`
}

// HSMReport is what a job did with keys in an HSM, as read from the device.
// It holds names of objects and identifiers, and never key material.
type HSMReport struct {
	Unit    string `json:"unit,omitempty"`
	Model   string `json:"model,omitempty"`
	Version string `json:"version,omitempty"`
	// Made is the key that this job made, and Previous what the slot served
	// before.
	Made     *HSMObjects `json:"made,omitempty"`
	Previous *HSMObjects `json:"previous,omitempty"`
	Bound    bool        `json:"bound,omitempty"`
	// Restored is what a rollback bound back.
	Restored *HSMObjects `json:"restored,omitempty"`
	// Removed names keys that are gone from the device; Remained those whose
	// key may still be in the HSM; Kept those that could not be removed now.
	Removed  []HSMObjects `json:"removed,omitempty"`
	Remained []HSMObjects `json:"remained,omitempty"`
	Kept     []HSMObjects `json:"kept,omitempty"`
	// Commands lists what was run on the device's command line.
	Commands []string `json:"commands,omitempty"`
	// Refusal is why the job changed nothing, in plain words.
	Refusal string `json:"refusal,omitempty"`
}

// Empty reports whether there is nothing to record.
func (r HSMReport) Empty() bool {
	return r.Made == nil && r.Restored == nil && !r.Bound && len(r.Removed)+len(r.Remained)+len(r.Kept)+len(r.Commands) == 0 && r.Refusal == ""
}

const hsmReportMarker = "\nAppliance HSM:\n"

// AppendHSMReport adds the report to the detail of a job's result.
func AppendHSMReport(detail string, r *HSMReport) string {
	if r == nil || r.Empty() {
		return detail
	}
	body, err := json.Marshal(r)
	if err != nil {
		return detail
	}
	return detail + hsmReportMarker + string(body)
}

// SplitHSMReport separates a result's detail from the report in it.
func SplitHSMReport(detail string) (string, *HSMReport) {
	at := strings.LastIndex(detail, hsmReportMarker)
	if at < 0 {
		return detail, nil
	}
	var r HSMReport
	if json.Unmarshal([]byte(detail[at+len(hsmReportMarker):]), &r) != nil {
		return detail, nil
	}
	return detail[:at], &r
}

type hsmReportKey struct{}

// WithHSMReport carries a job's report to where its result is sent.
func WithHSMReport(ctx context.Context, r *HSMReport) context.Context {
	return context.WithValue(ctx, hsmReportKey{}, r)
}

// HSMReportFrom returns the report carried by ctx, or nil.
func HSMReportFrom(ctx context.Context) *HSMReport {
	r, _ := ctx.Value(hsmReportKey{}).(*HSMReport)
	return r
}

// HSMResult is one job's result for keys in an HSM, as the control plane takes
// it from a signed report.
type HSMResult struct {
	JobKind                string
	JobKey                 string
	JobID                  int64
	Attempt                int
	TargetID               string
	IdentityID             string
	Fingerprint            string
	PredecessorFingerprint string
	Outcome                string
	AgentName              string
	Report                 HSMReport
}

// HSMRefusalPrefix opens the detail of a result whose job changed nothing on
// the device for a reason about its keys in an HSM.
const HSMRefusalPrefix = "keys in the appliance's HSM: "
