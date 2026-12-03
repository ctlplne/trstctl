// SPDX-License-Identifier: BUSL-1.1

package sshtrust

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

func TestC0273SshdConfigFieldsAcceptTheEqualsSeparator(t *testing.T) {
	for line, want := range map[string][]string{
		"TrustedUserCAKeys=/x":         {"TrustedUserCAKeys", "/x"},
		"TrustedUserCAKeys = /x":       {"TrustedUserCAKeys", "/x"},
		"TrustedUserCAKeys =/x":        {"TrustedUserCAKeys", "/x"},
		"Include=/etc/ssh/conf.d/*":    {"Include", "/etc/ssh/conf.d/*"},
		"Match=User deploy":            {"Match", "User", "deploy"},
		"TrustedUserCAKeys /x":         {"TrustedUserCAKeys", "/x"},
		"  TrustedUserCAKeys=/x # why": {"TrustedUserCAKeys", "/x"},
	} {
		if got := sshdConfigFields(line); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: fields = %q, want %q", line, got, want)
		}
	}
}

// C0273: an existing "TrustedUserCAKeys=/other" line used to be invisible, so
// the applier appended an inert directive and reported the trust as verified.
func TestC0273EqualsFormDirectivesAreSeenByTheRefusalLogic(t *testing.T) {
	const existing = "/etc/ssh/existing_ca_keys"
	const include = "/etc/ssh/sshd_config.d/10-existing.conf"
	for _, tc := range []struct {
		name, config, included, wantError string
	}{
		{"equals form selects another file", "TrustedUserCAKeys=" + existing + "\n", "", existing},
		{"spaced equals form selects another file", "TrustedUserCAKeys = " + existing + "\n", "", existing},
		{"equals-form Include hides a directive", "Include=" + include + "\n", "TrustedUserCAKeys " + existing + "\n", existing},
		{"equals-form Match block", "Match=User deploy\nPasswordAuthentication no\n", "", "Match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newMemFS()
			fs.files[cfgPath] = []byte(tc.config)
			fs.files[existing] = []byte("ssh-ed25519 AAAAexisting existing-ca\n")
			fs.files[trustPath] = []byte("ssh-ed25519 AAAAother other-ca\n")
			if tc.included != "" {
				fs.files[include] = []byte(tc.included)
			}
			rl := &fakeReloader{}
			rec := &auditsink.Recorder{}
			changed, err := newApplier(t, fs, rl, rec).AddCATrust(context.Background(), []byte(caLine))
			if changed || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("changed=%v err=%v; want refusal identifying %q", changed, err, tc.wantError)
			}
			if len(fs.writes) != 0 || rl.reloads != 0 {
				t.Fatalf("refused change wrote files or reloaded: writes=%v reloads=%d", fs.writes, rl.reloads)
			}
		})
	}
}

func TestC0273EqualsFormMatchingDirectiveIsAccepted(t *testing.T) {
	fs := newMemFS()
	fs.files[cfgPath] = []byte("TrustedUserCAKeys=" + trustPath + "\n")
	before := string(fs.files[cfgPath])
	changed, err := newApplier(t, fs, &fakeReloader{}, nil).AddCATrust(context.Background(), []byte(caLine))
	if err != nil || !changed || string(fs.files[cfgPath]) != before {
		t.Fatalf("changed=%v err=%v config=%q", changed, err, fs.files[cfgPath])
	}
}
