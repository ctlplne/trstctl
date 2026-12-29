// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/nats.go/jetstream"
)

// ErrStorageFull means that JetStream refused an event because the log has no room
// left. Nothing was recorded, and nothing can change until it has more room: the log
// keeps every event for good.
var ErrStorageFull = errors.New("events: the event log's storage is full")

// Why JetStream refuses to store a message, from nats-server. The nats.go release
// pinned here exports no names for them.
const (
	jsErrCodeInsufficientResources    jetstream.ErrorCode = 10023
	jsErrCodeStorageResourcesExceeded jetstream.ErrorCode = 10047
	jsErrCodeStreamStoreFailed        jetstream.ErrorCode = 10077
)

// storageFull reports whether JetStream refused a message for lack of room.
func storageFull(err error) bool {
	var refused *jetstream.APIError
	if !errors.As(err, &refused) {
		return false
	}
	switch refused.ErrorCode {
	case jsErrCodeInsufficientResources, jsErrCodeStorageResourcesExceeded:
		return true
	case jsErrCodeStreamStoreFailed:
		return strings.Contains(refused.Description, "no space left") || strings.Contains(refused.Description, "maximum bytes")
	}
	return false
}

// StorageUse is how much disk the event log takes together with the indexes beside it,
// and how much it may take. LimitBytes is 0 when the NATS server names no limit for this
// account; the disk under it is the limit then.
type StorageUse struct {
	Bytes      uint64
	LimitBytes uint64
}

// StorageUse asks the NATS server how much of its storage this deployment uses.
func (l *Log) StorageUse(ctx context.Context) (StorageUse, error) {
	account, err := l.js.AccountInfo(ctx)
	if err != nil {
		return StorageUse{}, fmt.Errorf("events: storage use: %w", err)
	}
	use := StorageUse{Bytes: account.Store}
	limit := account.Limits.MaxStore
	if limit <= 0 && l.srv != nil {
		// The embedded server takes three quarters of the disk that was free at its start.
		if settings := l.srv.JetStreamConfig(); settings != nil {
			limit = settings.MaxStore
		}
	}
	if limit > 0 {
		use.LimitBytes = uint64(limit) // #nosec G115 -- positive, checked above (CWE-190)
	}
	return use, nil
}
