// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

// Do not copy a command line, path, arbitrary connector error or child output
// into a renewal record. The control plane still receives the original phrase.
func recordHostInstallFailure(job Job, intent DeployIntent, cause error) {
	step := DeployStepConnector
	reason := "Installation failed."
	switch hostInstallFailurePhrase(cause) {
	case transport.RenewInstallRefusedWrite:
		step, reason = DeployStepSandbox, "The connector was refused permission to install the files."
	case transport.RenewInstallFailedConfigTest:
		step, reason = DeployStepConfiguration, "The service configuration test failed before activation."
	case transport.RenewInstallFailedReload:
		step, reason = DeployStepReload, "The service reload failed."
	}
	var status *exec.ExitError
	switch {
	case errors.Is(cause, connector.ErrLocalPathRefused):
		reason += " The destination path was refused by the local file policy."
	case errors.Is(cause, os.ErrPermission):
		reason += " The operating system reported permission denied."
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
	recordDeployFailure(job, intent, step, reason)
}

// Do not infer success from an earlier attempt or a successful reload.
func recordInstallVerification(job Job, intent DeployIntent, outcome string) {
	if outcome == transport.OutcomeVerifyFailed {
		recordDeployFailure(job, intent, DeployStepVerify, "Installation finished but the live listener or device did not confirm the expected certificate.")
	}
}

func deployRecoveryHint(step, reason string) string {
	var next string
	switch step {
	case DeployStepConfiguration:
		next = "Review the service configuration and file access under the service account. Check the active certificate and the files on disk before retrying."
	case DeployStepReload:
		next = "Check the service log, worker startup and file permissions. Compare the live certificate with the files on disk before retrying."
	case DeployStepVerify:
		next = "Compare the live certificate on each listener with the expected fingerprint. Check the service name and active workers before retrying."
	case DeployStepPredecessor:
		next = "Confirm the active certificate and previous files before attempting recovery."
	case DeployStepSandbox, DeployStepExecutor:
		next = "Check the approved host profile and destination. Ask the administrator to review any mismatch."
	case DeployStepIntent:
		next = "Review the job and destination settings before requesting another deployment."
	case DeployStepMaterial, DeployStepRedeem:
		next = "Check the job claim and credential references for this attempt."
	default:
		next = "Check the destination settings, service logs and active certificate before retrying."
	}
	return reason + " Next step: " + next
}
