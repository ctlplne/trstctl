// Package license is a stub of the real license package: the analyzer matches
// the (*Manager) methods by package path and type name.
package license

type Feature string
type Mode string
type State string

type Manager struct{}

func (m *Manager) Has(f Feature) bool  { return m != nil }
func (m *Manager) Mode(f Feature) Mode { return "" }
func (m *Manager) State() State        { return "" }
func (m *Manager) Tier() string        { return "" }

// The license package may check itself.
func (m *Manager) selfCheck() bool { return m.Has("x") && m.State() == "" }
