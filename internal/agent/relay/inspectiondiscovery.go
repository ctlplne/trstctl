// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/pluginhost"
)

// KindInspectionDiscover is the job that reads a firewall's inspection rules.
const KindInspectionDiscover = inspectiondiscovery.Destination

// readInspection is the connector run that carries the read through the
// sandbox, with no more reach than the firewall.
type readInspection struct {
	c      *paloalto.Connector
	report *inspectiondiscovery.Report
}

func (r readInspection) Name() string                   { return r.c.Name() }
func (r readInspection) Capabilities() pluginhost.Grant { return r.c.Capabilities() }
func (r readInspection) Deploy(ctx context.Context, sb connector.Sandbox, _ connector.Deployment) error {
	device, rules, err := r.c.DiscoverInspection(ctx, sb)
	if err != nil {
		return err
	}
	r.report.Serial, r.report.Hostname, r.report.Version = device.Serial, device.Hostname, device.Version
	r.report.Rules = rules
	return nil
}

// runInspectionDiscovery reads which decryption rules inspect which
// certificates. It changes nothing on the firewall.
func runInspectionDiscovery(ctx context.Context, ch Channel, client *http.Client, job Job) bool {
	command, err := inspectiondiscovery.DecodeCommand(job.Payload)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the inspection discovery command is invalid")
		return false
	}
	material, destroy, err := redeemHostManagement(ctx, ch, job, []string{command.APIKeyRef})
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the API key of the firewall was not available for this attempt")
		return false
	}
	defer destroy()
	digest, err := command.Digest()
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the inspection discovery command is invalid")
		return false
	}
	result := inspectiondiscovery.Report{CommandDigest: digest}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	c := paloalto.New(command.Endpoint, material[command.APIKeyRef])
	defer c.Close()
	if _, err := connector.Run(bounded, readInspection{c: c, report: &result}, connector.NewHTTPOps(client), connector.Deployment{}); err != nil {
		log.Printf("trstctl-agent: job %d attempt %d: read inspection rules: %v", job.JobID, job.Attempt, deviceFailureReason(err))
		result = inspectiondiscovery.Report{CommandDigest: digest, Failure: inspectiondiscovery.FailureUnreachable}
	}
	detail, err := json.Marshal(result)
	if err == nil && len(detail) > inspectiondiscovery.MaxReportBytes {
		result = inspectiondiscovery.Report{CommandDigest: digest, Failure: inspectiondiscovery.FailureTooLarge}
		detail, err = json.Marshal(result)
	}
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the inspection discovery result could not be written")
		return false
	}
	reportWithEvidence(ctx, ch, job, OutcomeExecuted, string(detail), result.EvidenceDigest())
	return result.Failure == ""
}
