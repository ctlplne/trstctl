// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/approvalauthority"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// approvalAuthorityDependency is the name System health shows.
const approvalAuthorityDependency = "approval_authority"

func newApprovalAuthorityClient(cfg config.SignerAuthority) (*approvalauthority.Client, error) {
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = approvalauthority.DefaultServerName
	}
	return approvalauthority.NewClient(approvalauthority.ClientConfig{
		Addresses: cfg.Addresses, ServerName: serverName,
		TLS: mtls.SignerPeerConfig{CertFile: cfg.CertFile, KeyFile: cfg.KeyFile, PeerCAFile: cfg.CAFile, PeerPinHex: cfg.Pin},
	})
}

type approvalAuthorityStatuses interface {
	Statuses(context.Context) []approvalauthority.AddressStatus
}

// approvalAuthorityHealth says what is wrong with the approval authority, or
// "" when every configured one answers and enforces. configured is false when
// signatures are not approved by an authority. This is shown, and is not part
// of readiness: the console and every read keep working without it.
func (s *Server) approvalAuthorityHealth(ctx context.Context) (problem string, configured bool) {
	authority, ok := s.signAuthz.(approvalAuthorityStatuses)
	if !ok {
		return "", false
	}
	return describeApprovalAuthorities(authority.Statuses(ctx)), true
}

func describeApprovalAuthorities(statuses []approvalauthority.AddressStatus) string {
	var problems []string
	silent := 0
	for _, status := range statuses {
		name := "the approval authority at " + status.Address
		switch {
		case status.Err != nil && strings.Contains(status.Err.Error(), "tls:"):
			silent++
			problems = append(problems, name+" and this control plane do not accept each other's certificates; copy the control-plane folder that \"trstctl-authority init\" wrote again")
		case status.Err != nil:
			silent++
			problems = append(problems, name+" does not answer; start it, or check the network between the two")
		case status.Status.LogError != "":
			problems = append(problems, fmt.Sprintf("%s approves nothing: %s", name, status.Status.LogError))
		case status.Status.RulesError != "":
			problems = append(problems, fmt.Sprintf("%s still uses its earlier rules: %s", name, status.Status.RulesError))
		case status.Status.Mode == approvalauthority.ModeWatch:
			problems = append(problems, name+" only watches and refuses nothing; set mode: enforce in its rule file when the rules are right")
		case status.Status.Held > 0:
			problems = append(problems, fmt.Sprintf("%s holds %d requests for a person; run \"trstctl-authority pending\" on its host", name, status.Status.Held))
		}
	}
	if len(statuses) > 0 && silent == len(statuses) {
		problems = append(problems, "No certificate, revocation list or token can be signed until one answers")
	}
	return strings.Join(problems, ". ")
}
