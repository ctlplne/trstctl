// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

// The reason is made of fixed sentences. A command line, an arbitrary connector
// error and a whole child output are never copied; hostFailureDetail adds the
// scrubbed, bounded lines that a repair needs.
func recordHostInstallFailure(job Job, intent DeployIntent, cause error, material Material) []string {
	step, reason := hostInstallFailureReason(intent, cause)
	detail := hostFailureDetail(cause, material)
	recordDeployFailure(job, intent, step, reason, detail...)
	return detail
}

// hostInstallFailureReason says which step failed and why, in fixed sentences only.
func hostInstallFailureReason(intent DeployIntent, cause error) (string, string) {
	var material *hostMaterialError
	if errors.As(cause, &material) {
		return DeployStepMaterial, "Nothing was changed on this host: " + material.reason + "."
	}
	if why := connector.DeploymentMaterialReason(cause); why != "" {
		return DeployStepMaterial, "Nothing was changed on this host: " + why + "."
	}
	step := DeployStepConnector
	reason := "Installation failed."
	switch hostInstallFailurePhrase(cause) {
	case transport.RenewInstallRefusedWrite:
		step, reason = DeployStepSandbox, "The connector was refused permission to install the files."
	case transport.RenewInstallFailedConfigTest:
		step, reason = DeployStepConfiguration, "The service configuration test failed before activation."
	case transport.RenewInstallSignInRefused:
		step, reason = DeployStepReload, "The local management interface refused the password. Trying again too often can lock the account, so the action waits 5, then 15, then 60 minutes; a changed password file is tried at once."
	case transport.RenewInstallFailedReload:
		step, reason = DeployStepReload, "The service reload failed."
		if intent.Connector == "mysql" {
			reason += mysqlRecoveryDetail(cause)
		}
	}
	var status *exec.ExitError
	switch {
	case errors.Is(cause, connector.ErrLocalPathRefused):
		reason += " The host refused a destination path: " + connector.LocalPathDetail(cause) + "."
	case errors.Is(cause, os.ErrPermission):
		reason += " The operating system reported permission denied."
		if path := connector.LocalPathDetail(cause); path != "" {
			reason += " " + path + "."
		}
	case errors.Is(cause, os.ErrNotExist):
		reason += " A required file or command is missing."
	case errors.Is(cause, context.DeadlineExceeded):
		reason += " The action timed out."
	case errors.Is(cause, context.Canceled):
		reason += " The action was interrupted."
	case errors.As(cause, &status) && status.ExitCode() >= 0:
		reason += fmt.Sprintf(" The command exited with status %d.", status.ExitCode())
	}
	if hint := connector.LocalActivationHint(cause); hint != "" {
		reason += " " + hint
	}
	return step, reason
}

// Do not infer success from an earlier attempt or a successful reload.
func recordInstallVerification(job Job, intent DeployIntent, outcome string) {
	if outcome == transport.OutcomeVerifyFailed {
		recordDeployFailure(job, intent, DeployStepVerify, "Installation finished but the live listener or device did not confirm the expected certificate.")
	}
}

// The shipped MySQL connector reports these outcomes across the module
// boundary. Keep only fixed messages. A reload report cannot verify a listener.
func mysqlRecoveryDetail(cause error) string {
	message := cause.Error()
	switch {
	case strings.HasPrefix(message, "mysql: TLS reload failed; predecessor files restored and TLS reload completed:"):
		return " The connector reported a successful reload of the previous files."
	case strings.HasPrefix(message, "mysql: TLS reload failed; predecessor files restored but its TLS activation failed:"):
		return " The connector reported that the previous files were restored but their reload failed."
	case strings.HasPrefix(message, "mysql: TLS reload failed and predecessor restore failed:"):
		return " The connector could not restore the previous files."
	}
	return ""
}

// serviceConfigurationTest is the command an administrator runs for the test
// the connector ran.
func serviceConfigurationTest(service string) string {
	switch service {
	case "nginx":
		return "nginx -t"
	case "apache":
		return "apachectl configtest"
	case "haproxy":
		return "haproxy -c -f <its configuration file>"
	}
	return ""
}

func deployRecoveryHint(service, step, reason string) string {
	var next string
	switch step {
	case DeployStepConfiguration:
		// The command's own output is never kept (it can quote a private
		// file), so name the command that shows it.
		next = "Run the service's configuration test on this host to see its own message"
		if test := serviceConfigurationTest(service); test != "" {
			next += ": " + test
		}
		next += ". Then review the configuration and file access under the service account. Check the active certificate and the files on disk before retrying."
	case DeployStepReload:
		next = "Check the service log, worker startup and file permissions. Compare the live certificate with the files on disk before retrying."
		if service == "mysql" {
			next = "Check the MySQL error log, reload privileges and file access. Verify the current and replacement chains against server ssl_ca or ssl_capath. Compare the live certificate with disk and run a fresh SQL query with VERIFY_IDENTITY before retrying."
		}
	case DeployStepVerify:
		next = "Compare the live certificate on each listener with the expected fingerprint. Check the service name and active workers before retrying."
	case DeployStepPredecessor:
		next = "Confirm the active certificate and previous files before attempting recovery."
	case DeployStepSandbox, DeployStepExecutor:
		next = "Check the approved host profile and destination. Ask the administrator to review any mismatch."
	case DeployStepIntent:
		next = "Review the job and destination settings before requesting another deployment."
	case DeployStepMaterial:
		next = "Check that this agent is not older than the control plane, then the certificate_trust and TPM settings in its host profile, and start the deployment again."
	case DeployStepRedeem:
		next = "Check the job claim and credential references for this attempt."
	default:
		next = "Check the destination settings, service logs and active certificate before retrying."
	}
	return reason + " Next step: " + next
}
