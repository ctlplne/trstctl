// SPDX-License-Identifier: BUSL-1.1

package connector

import "context"

// LifecycleOperations is the set of operations required for a complete
// certificate deployment with verification and recovery.
type LifecycleOperations interface {
	Connector
	Previewer
	Readbacker
	Rollbacker
}

// OperationScope decorates a sandbox for exactly one class of operation.
// Inspection never borrows the rights needed for a deployment or recovery.
type OperationScope interface {
	Inspect(Sandbox) Sandbox
	Install(Sandbox) Sandbox
	Restore(Sandbox) Sandbox
}

type scopedOperations struct {
	LifecycleOperations
	scope OperationScope
}

// WithOperationScope keeps the same family, capabilities and executor while
// applying the host's access rules on both native and isolated calls.
func WithOperationScope(inner LifecycleOperations, scope OperationScope) LifecycleOperations {
	return scopedOperations{inner, scope}
}

func (c scopedOperations) Deploy(ctx context.Context, sb Sandbox, dep Deployment) error {
	return c.LifecycleOperations.Deploy(ctx, c.scope.Install(sb), dep)
}
func (c scopedOperations) Preview(ctx context.Context, sb Sandbox, name string) (Preview, error) {
	return c.LifecycleOperations.Preview(ctx, c.scope.Inspect(sb), name)
}
func (c scopedOperations) Readback(ctx context.Context, sb Sandbox, name string) (Installed, error) {
	return c.LifecycleOperations.Readback(ctx, c.scope.Inspect(sb), name)
}
func (c scopedOperations) Rollback(ctx context.Context, sb Sandbox, rb Rollback) error {
	return c.LifecycleOperations.Rollback(ctx, c.scope.Restore(sb), rb)
}
