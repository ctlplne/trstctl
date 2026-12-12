// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestOfflineCompletionAndReference(t *testing.T) {
	run := func(args ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{Server: ":invalid", Token: "private-example"}, strings.NewReader(""), &out, &errOut)
		if strings.Contains(out.String()+errOut.String(), "private-example") {
			t.Fatal("completion exposed environment value")
		}
		return code, out.String()
	}
	code, out := run("--token-file", "/missing-token", "completion", "bash")
	if code != 0 || !strings.Contains(out, "complete -F ") {
		t.Fatal("offline completion tried to load credentials")
	}
	code, out = run("help", "--markdown")
	if code != 0 || !strings.Contains(out, "## trstctl-cli certificates list\n") || !strings.Contains(out, "## trstctl-cli completion zsh\n") {
		t.Fatal("missing installed command reference")
	}
	if code, _ := run("completion", "unknown"); code != 2 {
		t.Fatal("accepted an unknown shell")
	}
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			code, script := run("completion", shell)
			if code != 0 {
				t.Fatalf("completion exit %d", code)
			}
			if !strings.Contains(script, "switching imports") || !strings.Contains(script, "--expiring-in") {
				t.Fatal("missing nested commands or list flags")
			}
			if _, err := exec.LookPath(shell); err != nil {
				t.Logf("validated generated completion; native %s is unavailable on this host", shell)
				return
			}
			setup := ""
			cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc")
			check := `COMP_WORDS=(trstctl-cli --tenant fixture certs li)
COMP_CWORD=4
_trstctl_cli_complete
printf '%s\n' "${COMPREPLY[@]}"`
			if shell == "zsh" {
				cmd = exec.CommandContext(t.Context(), "zsh", "-f")
				setup = "compdef() { :; }\ncompadd() { shift; printf '%s\\n' \"$@\"; }\n"
				check = `words=(trstctl-cli --tenant fixture certs li)
CURRENT=5
_trstctl_cli_complete`
			}
			cmd.Stdin = strings.NewReader(setup + script + "\n" + check + "\n")
			result, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains("\n"+string(result)+"\n", "\nlist\n") {
				t.Fatalf("shell completion: %s, %v", result, err)
			}
		})
	}
}
