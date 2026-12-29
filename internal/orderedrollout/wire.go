// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import "encoding/json"

// The job kinds of an ordered rollout. endpoint.renew makes the key and is used
// as before, with a RenewBlock in its payload.
const (
	JobOffer   = "rollout.offer"
	JobStep    = "rollout.step"
	JobObserve = "rollout.observe"
)

// JobRef names one job of one run. An answer must echo it unchanged: an answer to
// an earlier generation is out of date and changes nothing.
type JobRef struct {
	RolloutID     string `json:"rollout_id"`
	RunID         string `json:"run_id"`
	DestinationID string `json:"destination_id,omitempty"`
	Phase         Phase  `json:"phase,omitempty"`
	Generation    int    `json:"generation"`
}

// Destination settings that a job carries, as the approval saw them.
type JobTarget struct {
	TargetID       string          `json:"target_id"`
	TargetName     string          `json:"target_name"`
	TargetRevision string          `json:"target_revision"`
	Connector      string          `json:"connector"`
	Config         json.RawMessage `json:"config"`
	CredentialRefs []string        `json:"credential_refs,omitempty"`
	VerifyAddress  string          `json:"verify_address,omitempty"`
	VerifyName     string          `json:"verify_server_name,omitempty"`
}

// OfferPayload asks a receiving agent for a one-time key for one destination of
// one run.
type OfferPayload struct {
	Ref    JobRef    `json:"ref"`
	Target JobTarget `json:"target"`
	// Forget says that the run is over: drop the one-time key and any pending key
	// of this run and answer an empty offer object.
	Forget bool `json:"forget,omitempty"`
}

// StepPayload asks the executing agent for one phase at one destination. Request
// is the contract's request without the key: a destination that gets a copy has
// the sealed one in SealedKey, which only the receiving agent can open.
type StepPayload struct {
	Ref       JobRef          `json:"ref"`
	Target    JobTarget       `json:"target"`
	Request   Request         `json:"request"`
	SealedKey json.RawMessage `json:"sealed_key,omitempty"`
	// SoftwareKeyAllowed is an administrator's permission for this destination,
	// added when the step is claimed.
	SoftwareKeyAllowed bool `json:"software_key_allowed,omitempty"`
	// SealedCopy is set on the queued job of a step that needs the copy: the
	// control plane puts it into SealedKey as the agent takes the job.
	SealedCopy bool `json:"sealed_copy,omitempty"`
	// Recipients comes with the check at the key home: who is to receive a copy,
	// without offers. The host's consent is asked for them.
	Recipients []Recipient `json:"recipients,omitempty"`
}

// ObservePayload asks an agent on the clients' side to connect once.
type ObservePayload struct {
	Ref        JobRef `json:"ref"`
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	// Expect is the fingerprint of the new leaf.
	Expect string `json:"expect"`
}

// Report is the JSON that an agent sends in the Detail of an executed job report
// of one of the three kinds. Exactly one of Offer, Answer, Probe or Error is set.
type Report struct {
	Ref    JobRef          `json:"ref"`
	Offer  json.RawMessage `json:"offer,omitempty"`
	Answer *Answer         `json:"answer,omitempty"`
	Probe  *Probe          `json:"probe,omitempty"`
	// Error is a sentence for a person, never with secret material. Refused says
	// that asking again changes nothing.
	Error   string `json:"error,omitempty"`
	Refused bool   `json:"refused,omitempty"`
}

// Recipient is one destination that gets a copy of the private key.
type Recipient struct {
	DestinationID string `json:"destination_id"`
	AgentID       string `json:"agent_id"`
	// AgentName is what the host's administrator writes into the profile. It
	// only names the receiver in a sentence: the permission is matched by AgentID.
	AgentName string `json:"agent_name,omitempty"`
	// Device comes with the check at the key home, for the sentence that says
	// what to add. The device that counts is the one that the offer signs.
	Device string          `json:"device,omitempty"`
	Offer  json.RawMessage `json:"offer,omitempty"`
}

// RenewBlock is the "rollout" member of an endpoint.renew payload. The agent
// makes the key, seals a copy for every recipient and sends the copies with the
// certificate request. The control plane answers that the certificate is held
// until the run reaches the switch.
type RenewBlock struct {
	Ref        JobRef      `json:"ref"`
	Recipients []Recipient `json:"recipients,omitempty"`
}
