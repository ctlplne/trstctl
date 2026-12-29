// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"

	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/egress"
)

type LicensedLeafSigner = editionseam.LicensedLeafSigner
type PreparedSubjectLeafSigner = editionseam.PreparedSubjectLeafSigner
type LicensedCSRInspector = editionseam.LicensedCSRInspector
type LicensedCSRParser = editionseam.LicensedCSRParser
type LicensedSPIFFESVIDFactory = editionseam.LicensedSPIFFESVIDFactory
type LicensedAPIOptionsDeps = editionseam.LicensedAPIOptionsDeps
type LicensedAPIOptionsFactory = editionseam.LicensedAPIOptionsFactory
type LicensedOutboxHandler = editionseam.LicensedOutboxHandler
type LicensedOutboxTerminalFailureHandler = editionseam.LicensedOutboxTerminalFailureHandler
type LicensedOutboxDeps = editionseam.LicensedOutboxDeps
type LicensedOutboxFactory = editionseam.LicensedOutboxFactory
type SuccessionMinter = editionseam.SuccessionMinter
type IssuanceGate = editionseam.IssuanceGate
type KEMCustody = editionseam.KEMCustody
type ManagedKeyCustody = editionseam.ManagedKeyCustody
type GatedDestruction = editionseam.GatedDestruction
type ProtocolLeafIssuer = editionseam.ProtocolLeafIssuer
type AdmissionHook = editionseam.AdmissionHook
type AlertObserver = editionseam.AlertObserver

// outboundEndpointClient is the egress client an attached handler reaches one
// configured endpoint with, under the installation's outbound rules.
func outboundEndpointClient(guard *egress.Guard) func(string, bool, bool, []string) (*http.Client, error) {
	return func(endpoint string, allowPrivate, allowInsecureLoopback bool, privateCIDRs []string) (*http.Client, error) {
		return secretIntegrationHTTPClient(endpoint, allowPrivate, allowInsecureLoopback, privateCIDRs, guard)
	}
}

// licensedAgentEnrollment passes the enrollment authority on, and a nil interface
// rather than a nil pointer when there is none.
func licensedAgentEnrollment(authority *enroll.Authority) editionseam.AgentEnrollment {
	if authority == nil {
		return nil
	}
	return authority
}
