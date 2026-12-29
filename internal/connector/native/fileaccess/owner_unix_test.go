// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package fileaccess

import (
	"os"
	"strings"
	"testing"
)

// Every file that has the problem is named at once, with one command, and no
// advice gives the agent the rights of a group that controls the machine.
func TestOwnerAdviceNeverWidensTheAgentBeyondTheFiles(t *testing.T) {
	self, own := userName(os.Geteuid()), groupName(os.Getegid())
	foreign := os.Getegid() + 54321
	for name, test := range map[string]struct {
		files []ownedFile
		want  []string
		never []string
	}{
		"files of root": {
			files: []ownedFile{{"/etc/nginx/tls/server.crt", 0, 0, 0o644, false}, {"/etc/nginx/tls/server.key", 0, 0, 0o600, false}},
			want:  []string{`"/etc/nginx/tls/server.crt" and "/etc/nginx/tls/server.key" are not replaced`, "sudo chown " + self + ":" + own + " /etc/nginx/tls/server.crt /etc/nginx/tls/server.key)"},
			never: []string{"usermod"},
		},
		"the agent's file with group root": {
			files: []ownedFile{{"/etc/nginx/tls/server.crt", os.Geteuid(), 0, 0o640, true}},
			want:  []string{"sudo chown " + self + ":" + own + " /etc/nginx/tls/server.crt)"},
			never: []string{"usermod"},
		},
		"a group of the service": {
			files: []ownedFile{{"/etc/haproxy/certs/a b.pem", 0, foreign, 0o640, true}},
			want: []string{"sudo usermod -a -G " + groupName(foreign) + " " + self + " && sudo chown " + self + ":" + groupName(foreign) +
				" '/etc/haproxy/certs/a b.pem' && sudo systemctl restart trstctl-agent)"},
		},
	} {
		message := ownerError{test.files}.Error()
		for _, want := range test.want {
			if !strings.Contains(message, want) {
				t.Errorf("%s: %q lacks %q", name, message, want)
			}
		}
		for _, never := range test.never {
			if strings.Contains(message, never) {
				t.Errorf("%s: %q says %q", name, message, never)
			}
		}
	}
}
