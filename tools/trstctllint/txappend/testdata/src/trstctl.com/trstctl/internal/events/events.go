package events

import "context"

type Event struct{ Type string }

type Log struct{}

func (l *Log) Append(ctx context.Context, e Event) (Event, error) { return e, nil }
