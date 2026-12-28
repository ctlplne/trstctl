// SPDX-License-Identifier: BUSL-1.1

package windows_test

import (
	"os"
	"strings"
	"testing"
)

func TestAgentBootstrapMSIRequiresConfiguredFirstBootProperties(t *testing.T) {
	body, err := os.ReadFile("trstctl-agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	wxs := string(body)
	for _, want := range []string{
		`Property Id="ENROLLURL"`,
		`Property Id="SERVER"`,
		`Property Id="SERVERNAME"`,
		`Property Id="BOOTSTRAPTOKENFILE"`,
		`ENROLLURL is required`,
		`SERVER is required`,
		`SERVERNAME is required`,
		`--enroll-url [ENROLLURL]`,
		`--bootstrap-token-file &quot;[BOOTSTRAPTOKENFILE]&quot;`,
		`--ca-bundle &quot;[CABUNDLE]&quot;`,
		`--key &quot;[CommonAppDataFolder]trstctl\agent.key&quot;`,
		`--cert &quot;[CommonAppDataFolder]trstctl\agent.crt&quot;`,
		`--server [SERVER]`,
		`--server-name [SERVERNAME]`,
		`FailureActionsWhen="failedToStopOrReturnedError"`,
		// A repair (msiexec /f) ignores command-line properties: the
		// settings are remembered at install and read back, and the launch
		// conditions bind only a first install, so maintenance proceeds.
		`<RegistrySearch Id="RememberedEnrollUrl" Root="HKLM" Key="Software\trstctl\agent" Name="EnrollUrl"`,
		`<RegistryValue Name="BootstrapTokenFile" Type="string" Value="[BOOTSTRAPTOKENFILE]"`,
		`<Custom Action="RestoreEnrollUrl" After="AppSearch">CMDLINE_ENROLLURL</Custom>`,
		`>Installed OR ENROLLURL</Condition>`,
		`<ComponentRef Id="AgentSettings" />`,
		`Key="SYSTEM\CurrentControlSet\Services\EventLog\Application\trstctl-agent"`,
		`<ComponentRef Id="AgentEventSource" />`,
	} {
		if !strings.Contains(wxs, want) {
			t.Errorf("trstctl-agent.wxs missing %q", want)
		}
	}
	for _, bad := range []string{
		"https://control-plane.example:8443/enroll",
		"--bootstrap-token ",
		// Windows Installer applies this table without SERVICE_START, so its
		// restart actions fail the install (error 1939); the agent's service
		// sets them itself when it starts.
		"<ServiceConfigFailureActions",
	} {
		if strings.Contains(wxs, bad) {
			t.Errorf("trstctl-agent.wxs still contains unsafe/non-runnable marker %q", bad)
		}
	}
}

func TestAgentBootstrapWindowsDocsUseTokenFile(t *testing.T) {
	body, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(body)
	for _, want := range []string{
		"trstctl-cli agents enroll-token",
		"BOOTSTRAPTOKENFILE=C:\\ProgramData\\trstctl\\bootstrap-token.txt",
		"--bootstrap-token-file C:\\ProgramData\\trstctl\\bootstrap-token.txt",
		"--server-name cp",
		"single-use",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("deploy/windows/README.md missing %q", want)
		}
	}
	if strings.Contains(doc, "--enroll-url https://cp:8443/enroll") {
		t.Error("deploy/windows/README.md passes /enroll even though trstctl-agent appends /enroll/bootstrap itself")
	}
}
