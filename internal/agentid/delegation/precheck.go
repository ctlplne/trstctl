// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"fmt"
	"slices"
	"time"
)

// precheck.go lets the control plane answer a delegation that cannot succeed
// while the caller still waits for the answer. It runs the signer's own checks
// over what is public. It grants nothing: the signer checks everything again
// before it makes a key.

// PrecheckInput is what the control plane knows about a request.
type PrecheckInput struct {
	TenantID        string
	AgentID         string
	DesignatedClass string
	ResourceValues  []string
	DeclaredTools   []string
	Chain           []RecordEnvelope
	HeadKeyProof    []byte
	SubjectRepr     []byte
	RequestedTTL    time.Duration
	// Anchors are the tenant's registered root anchors by key ID.
	Anchors     map[string]RootAnchor
	Revocations RevocationReader
	Now         time.Time
}

// Precheck returns "" for a request the signer may accept, and otherwise one
// sentence that names the hop and what is wrong with it.
func Precheck(in PrecheckInput) string {
	if len(in.Chain) == 0 {
		return ""
	}
	g := &Gate{cfg: Config{
		Roots:       NewTenantTrustStore(map[string]map[string]RootAnchor{in.TenantID: in.Anchors}),
		Revocations: in.Revocations,
	}}
	result := g.verifyChain(in.TenantID, in.Chain, in.Now)
	if !result.refused {
		result = g.verifyNarrowing(in.Chain)
	}
	if result.refused {
		return hopSentence(in.Chain, result.hopIndex, result.detail)
	}
	last := len(in.Chain) - 1
	head := in.Chain[last].Record
	if in.AgentID != head.DelegateID {
		return hopSentence(in.Chain, last, fmt.Sprintf("it delegates to %q, not to %q: ask for the credential of the last delegate", head.DelegateID, in.AgentID))
	}
	grant := Normalize(head.Authority, nil)
	if len(grant.Resources) == 0 {
		return hopSentence(in.Chain, last, "it names no resources")
	}
	if len(in.ResourceValues) != 0 {
		values := make([]string, 0, len(head.Authority.Resources))
		for _, r := range head.Authority.Resources {
			values = append(values, r.Value)
		}
		given := slices.Clone(in.ResourceValues)
		slices.Sort(values)
		slices.Sort(given)
		if !slices.Equal(values, given) {
			return hopSentence(in.Chain, last, "resource_values differ from its resources: leave resource_values out")
		}
	}
	if class := in.DesignatedClass; class != "" && !slices.Contains(grant.AuthorityClasses, class) {
		return hopSentence(in.Chain, last, fmt.Sprintf("it does not grant the authority class %q", class))
	}
	for _, tool := range normTools(in.DeclaredTools, nil) {
		if !slices.Contains(grant.Tools, tool) {
			return hopSentence(in.Chain, last, fmt.Sprintf("the agent stack declares the tool %q, which it does not grant", tool))
		}
	}
	if _, err := SubHourCeiling(in.Chain, in.Now, in.RequestedTTL); err != nil {
		return hopSentence(in.Chain, last, fmt.Sprintf("the requested lifetime does not fit: %v", err))
	}
	if committed := head.DelegateKeyThumbprint; len(committed) > 0 {
		digest, err := head.Digest(nil)
		if err == nil {
			_, _, err = checkHeadKeyProof(in.HeadKeyProof, in.TenantID, committed, digest, in.SubjectRepr, in.Now)
		}
		if err != nil {
			return hopSentence(in.Chain, last, fmt.Sprintf("the delegate's proof of its key was refused: %v", err))
		}
	}
	return ""
}

func hopSentence(chain []RecordEnvelope, i int, detail string) string {
	if i < 0 || i >= len(chain) {
		return detail
	}
	r := chain[i].Record
	return fmt.Sprintf("hop %d (%s to %s): %s", i+1, r.DelegatorID, r.DelegateID, detail)
}
