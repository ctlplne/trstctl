// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"log/slog"
	"sync"

	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/store"
)

// recoveryWaits holds what the recovery steps left as it was: it names each such
// command once in the log and counts them by step.
type recoveryWaits struct {
	mu    sync.Mutex
	steps map[string]map[string]bool
	gauge *observ.GaugeVec
}

// settle takes what one recovery step returned. Commands that wait by themselves
// are recorded and are no failure of the step; any other error comes back.
func (w *recoveryWaits) settle(logger *slog.Logger, step string, err error) error {
	var waiting *store.WaitingCommandsError
	if err != nil && !errors.As(err, &waiting) {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.steps == nil {
		w.steps = map[string]map[string]bool{}
	}
	said, now := w.steps[step], map[string]bool{}
	if waiting != nil {
		for _, command := range waiting.Commands {
			key := command.TenantID + "/" + command.Command
			if !said[key] && !now[key] && logger != nil {
				logger.Error("a stored command cannot be completed; what it protects stays denied or reserved, and it is tried again",
					slog.String("step", step), slog.String("tenant_id", command.TenantID),
					slog.String("event_id", command.Command), slog.String("reason", command.Reason))
			}
			now[key] = true
		}
	}
	w.steps[step] = now
	if w.gauge != nil {
		w.gauge.WithLabelValues(step).Set(float64(len(now)))
	}
	return nil
}

// observe starts reporting, including what the start already left waiting.
func (w *recoveryWaits) observe(gauge *observ.GaugeVec) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.gauge = gauge
	for step, commands := range w.steps {
		gauge.WithLabelValues(step).Set(float64(len(commands)))
	}
}
