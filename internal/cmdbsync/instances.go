// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Only compare addresses here. Keep the exact approved URL for requests
// and for the binding of the sealed credential.
func destinationHost(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return address
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return strings.TrimSuffix(u.Hostname(), ".") + ":" + port
}

// Check all instance names and destinations in this tenant. Reading just
// these fields avoids loading credentials, CA bundles or record counts.
func checkInstance(ctx context.Context, tx pgx.Tx, tenantID, id string, want Settings) error {
	rows, err := tx.Query(ctx, `SELECT name, settings->>'url', settings->>'class'
        FROM cmdb_sync_instances WHERE tenant_id=$1 AND instance_id<>$2`, tenantID, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	target := destinationHost(want.URL)
	for rows.Next() {
		var name, address, class string
		if err := rows.Scan(&name, &address, &class); err != nil {
			return err
		}
		switch {
		case strings.EqualFold(name, want.Name):
			return refuseAs(http.StatusConflict, "An instance named %s is configured already.", name)
		case class == want.Class && strings.EqualFold(destinationHost(address), target):
			return refuseAs(http.StatusConflict, "%s already writes %s on this instance. Two of them would overwrite each other.", name, class)
		}
	}
	return rows.Err()
}
