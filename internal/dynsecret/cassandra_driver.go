// SPDX-License-Identifier: BUSL-1.1

//go:build !gofuzz

package dynsecret

import (
	"context"
	"fmt"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
)

type cassandraNextAuth = gocql.Authenticator

const cassandraInvalidQuery = gocql.ErrCodeInvalid

// dialAdmin opens a session to the configured node only, logged in as the
// administrator.
func (b *CassandraBackend) dialAdmin(ctx context.Context) (cassandraAdmin, error) {
	cluster := gocql.NewCluster(b.addr)
	cluster.Dialer = cassandraDialer{backend: b}
	cluster.Authenticator = cassandraPasswordAuth{user: b.adminUser, password: b.adminPassword}
	cluster.DisableInitialHostLookup = true
	cluster.Events.DisableNodeStatusEvents = true
	cluster.Events.DisableTopologyEvents = true
	cluster.Events.DisableSchemaEvents = true
	cluster.NumConns = 1
	cluster.Timeout = 15 * time.Second
	cluster.ConnectTimeout = 10 * time.Second
	session, err := cluster.CreateSession()
	if err != nil {
		return nil, fmt.Errorf("dynsecret cassandra: admin session failed (%s)", cassandraErrorCode(err))
	}
	return gocqlAdmin{session: session}, nil
}

type gocqlAdmin struct{ session *gocql.Session }

func (a gocqlAdmin) Exec(ctx context.Context, statement string) error {
	return a.session.Query(statement).Consistency(gocql.Quorum).ExecContext(ctx)
}

func (a gocqlAdmin) Close() { a.session.Close() }
