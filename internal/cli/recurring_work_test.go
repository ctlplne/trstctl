// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestReadSchedulesNeedAnExplicitDecision(t *testing.T) {
	for _, tc := range []struct{ group, path, once string }{
		{"estate installations", "/api/v1/estate/installations/site", "collect"},
		{"adcs-forests forests", "/api/v1/adcs-forests/forests/site", "read"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusOK, `{}`, &got)
			env := cli.Env{Server: srv.URL, Token: "test", HTTPClient: srv.Client()}
			runSchedule := func(args ...string) (int, string) {
				got = capture{}
				code, _, stderr := run(t, append(strings.Fields(tc.group+" schedule site"), args...), env, `{"enabled":true}`)
				return code, stderr
			}
			for _, args := range [][]string{
				nil, {"--enabled"}, {"--enabled="}, {"--enabled=1"}, {"--enabled=maybe"},
				{"--enabled=false", "--enabled=true"}, {"--enabled=true", "--reason", "other"},
				{"-f", "-"}, {"--enabled=false", "-f", "-"},
			} {
				if code, stderr := runSchedule(args...); code != 2 || got.Method != "" || stderr == "" {
					t.Errorf("%q: expected local refusal, got %d %s %q", args, code, got.Method, stderr)
				}
			}
			for _, decision := range []string{"true", "false"} {
				code, stderr := runSchedule("--enabled=" + decision)
				if code != 0 || got.Method != http.MethodPost || got.Path != tc.path+"/schedule" ||
					got.Query != "" || string(got.Body) != `{"enabled":`+decision+`}` || got.Header.Get("Idempotency-Key") == "" {
					t.Errorf("enabled=%s: %d %s %s?%s body=%s stderr=%q", decision, code, got.Method, got.Path, got.Query, got.Body, stderr)
				}
			}
			got = capture{}
			code, _, stderr := run(t, strings.Fields(tc.group+" "+tc.once+" site"), env, "")
			if code != 0 || got.Method != http.MethodPost || got.Path != tc.path+"/"+tc.once || got.Query != "" || len(got.Body) != 0 {
				t.Errorf("one-time read: %d %s %s?%s body=%s stderr=%q", code, got.Method, got.Path, got.Query, got.Body, stderr)
			}
		})
	}
}

func TestCMDBSyncEnableNeedsAReason(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusOK, `{}`, &got)
	env := cli.Env{Server: srv.URL, Token: "test", HTTPClient: srv.Client()}
	enable := func(stdin string, args ...string) (int, string) {
		got = capture{}
		prefix := []string{"--idempotency-key", "chg-12", "cmdb-sync", "enable", "instance"}
		code, _, stderr := run(t, append(prefix, args...), env, stdin)
		return code, stderr
	}
	for _, args := range [][]string{
		nil, {"--reason", "   "}, {"--reason=x", "--reason=y"},
		{"--reason=x", "-f", "-"}, {"--single-operator=true", "--reason=x"},
		{"-f", "-", "-f", "-"}, {"-f", "", "--reason=x"}, {"--reason", "--single-operator=true"},
	} {
		if code, stderr := enable(`{"reason":"other"}`, args...); code != 2 || got.Method != "" || stderr == "" {
			t.Errorf("%q: expected local refusal, got %d %s %q", args, code, got.Method, stderr)
		}
	}
	for _, raw := range []string{"", `{}`, `{"reason":"  "}`, `{"reason":null}`, `{"reason":2}`, `{"reason":"x","reason":"y"}`, `{"reason":"x"}{}`} {
		if code, stderr := enable(raw, "-f", "-"); code != 2 || got.Method != "" || stderr == "" {
			t.Errorf("file %q: expected local refusal, got %d %s %q", raw, code, got.Method, stderr)
		}
	}
	// Keep existing -f users able to repeat the approved request byte for byte.
	for _, tc := range []struct {
		args        []string
		input, want string
	}{
		{[]string{"--reason", "CHG 12"}, "", `{"reason":"CHG 12"}`},
		{[]string{"-f", "-"}, `{"reason": "CHG 12"}`, `{"reason": "CHG 12"}`},
	} {
		code, stderr := enable(tc.input, tc.args...)
		if code != 0 || got.Method != http.MethodPost || got.Path != "/api/v1/cmdb-sync/instances/instance/enable" ||
			got.Query != "" || string(got.Body) != tc.want || got.Header.Get("Idempotency-Key") != "chg-12" {
			t.Errorf("%q: %d %s %s?%s body=%s stderr=%q", tc.args, code, got.Method, got.Path, got.Query, got.Body, stderr)
		}
	}
}

func TestCMDBApprovalRetryBindsTheReason(t *testing.T) {
	var keys []string
	srv := approvalWaitingServer(t, &keys, http.StatusForbidden, waitingProblem)
	env := cli.Env{Server: srv.URL, Token: "test", HTTPClient: srv.Client(), ConfigDir: t.TempDir()}
	for _, reason := range []string{"CHG 12", "CHG 12", "CHG 13"} {
		code, _, _ := run(t, []string{"cmdb-sync", "enable", "instance", "--reason", reason}, env, "")
		if code == 0 {
			t.Fatal("a pending approval was reported as a successful enable")
		}
	}
	if len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[2] == keys[0] {
		t.Fatalf("the CLI must reuse the approval key only for the same reason, got %v", keys)
	}
}

func TestRecurringWorkHelp(t *testing.T) {
	for name, want := range map[string]string{
		"estate installations schedule": "--enabled=true|false",
		"adcs-forests forests schedule": "--enabled=true|false",
		"cmdb-sync enable":              "--reason",
	} {
		code, out, stderr := run(t, strings.Fields(name+" --help"), cli.Env{}, "")
		if code != 0 || !strings.Contains(out, want) || (name == "cmdb-sync enable" && (!strings.Contains(out, "independent") || !strings.Contains(out, `"reason":`))) {
			t.Errorf("%q help: %d %q %q", name, code, out, stderr)
		}
	}
	for _, cmd := range cli.Commands() {
		switch cmd.Name[0] {
		case "estate", "adcs-forests", "cmdb-sync":
			if strings.Contains(cmd.Summary, "Enterprise") {
				t.Errorf("%v still claims Enterprise: %s", cmd.Name, cmd.Summary)
			}
		}
	}
}
