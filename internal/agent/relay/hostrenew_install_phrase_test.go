// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"errors"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

// B6-2: the receipt names the install step that failed; the error itself
// stays on the host.
func TestHostInstallFailurePhraseNamesTheStep(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("nginx: write certificate: %w", connector.ErrDenied), transport.RenewInstallRefusedWrite},
		{errors.New("nginx: configuration test failed, not reloading: connector: activation failed: exit status 1 (bounded output redacted)"), transport.RenewInstallFailedConfigTest},
		{errors.New("nginx: reload: connector: activation failed: exit status 1 (bounded output redacted)"), transport.RenewInstallFailedReload},
		{errors.New("relay: host exec profile is not usable: connector: local allowed root \"/x\": not a directory"), transport.RenewInstallFailed},
		{errors.New("apache: configtest failed, not reloading: exit status 1"), transport.RenewInstallFailedConfigTest},
		{errors.New("haproxy: configuration check failed, not reloading: exit status 1"), transport.RenewInstallFailedConfigTest},
		{errors.New("apache: graceful reload: exit status 1"), transport.RenewInstallFailedReload},
		{errors.New("haproxy: reload: exit status 1"), transport.RenewInstallFailedReload},
		{errors.New("mysql: TLS reload failed; predecessor files restored and TLS reload completed: exit status 1"), transport.RenewInstallFailedReload},
		{errors.New("caddy: reload failed and rollback failed: exit status 1"), transport.RenewInstallFailedReload},
		{errors.New("java-keystore: read predecessor before reload: file missing"), transport.RenewInstallFailed},
		{errors.New("nginx: write certificate: open /services/reload/cert.pem: permission denied"), transport.RenewInstallFailed},
	} {
		if got := hostInstallFailurePhrase(tc.err); got != tc.want {
			t.Fatalf("%v -> %q, want %q", tc.err, got, tc.want)
		}
	}
}
