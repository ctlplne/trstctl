// SPDX-License-Identifier: BUSL-1.1

package rabbitmq_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/rabbitmq"
	"trstctl.com/trstctl/internal/pluginhost"
)

var (
	rabbitCert = []byte("-----BEGIN CERTIFICATE-----\nrabbitmq-leaf\n-----END CERTIFICATE-----\n")
	rabbitKey  = []byte("-----BEGIN PRIVATE KEY-----\nrabbitmq-key\n-----END PRIVATE KEY-----\n")
)

func TestDeployWritesTLSFilesAndReloads(t *testing.T) {
	ops := connector.NewMemoryOps()
	c := rabbitmq.New("/etc/rabbitmq/tls/server.crt", "/etc/rabbitmq/tls/server.key")
	if _, err := connector.Run(context.Background(), c, ops, connector.NewDeployment("rabbitmq", rabbitCert, rabbitKey)); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if got, ok := ops.File("/etc/rabbitmq/tls/server.crt"); !ok || !bytes.Equal(got, rabbitCert) {
		t.Fatal("certificate was not written")
	}
	if got, ok := ops.File("/etc/rabbitmq/tls/server.key"); !ok || !bytes.Equal(got, rabbitKey) {
		t.Fatal("key was not written")
	}
	if got := ops.Execs(); len(got) != 1 || !slices.Equal(got[0], []string{"rabbitmqctl", "eval", "ssl:clear_pem_cache()."}) {
		t.Fatalf("reload not recorded: %+v", got)
	}
}

type brokerAttempt struct{ args []string }

func (b brokerAttempt) Name() string { return "rabbitmq" }
func (b brokerAttempt) Capabilities() pluginhost.Grant {
	return rabbitmq.New("/c", "/k").Capabilities()
}
func (b brokerAttempt) Deploy(_ context.Context, sb connector.Sandbox, _ connector.Deployment) error {
	return sb.Exec("rabbitmqctl", b.args...)
}
func TestBrokerCommandIsFixedAtTheHost(t *testing.T) {
	for _, args := range [][]string{nil, {"rotate_certs"}, {"eval", "other()."}, {"eval", "ssl:clear_pem_cache().", "extra"}} {
		ops := connector.NewMemoryOps()
		stats, err := connector.Run(context.Background(), brokerAttempt{args}, ops, connector.Deployment{})
		if !errors.Is(err, connector.ErrDenied) || stats.Denied != 1 || len(ops.Execs()) != 0 {
			t.Fatalf("unexpected command passed host validation, stats=%+v err=%v", stats, err)
		}
	}
}
func TestRabbitMQPassesConformance(t *testing.T) {
	rep := connector.Conformance(context.Background(), rabbitmq.New("/etc/rabbitmq/tls/server.crt", "/etc/rabbitmq/tls/server.key"))
	if !rep.OK() {
		for _, ch := range rep.Checks {
			if !ch.Passed {
				t.Errorf("conformance %q failed: %s", ch.Name, ch.Detail)
			}
		}
	}
}
