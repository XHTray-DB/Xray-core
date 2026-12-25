package core

import (
	"context"

	xruntime "github.com/xtls/xray-core/core/runtime"
)

type coreInstanceKey struct{}

// FromContext returns the Xray instance carried by ctx.
func FromContext(ctx context.Context) *Instance {
	if instance, ok := ctx.Value(coreInstanceKey{}).(*Instance); ok {
		return instance
	}
	instance := xruntime.FromContext(ctx)
	if instance == nil {
		return nil
	}
	return &Instance{Instance: instance}
}

// MustFromContext returns the Xray instance carried by ctx, or panics if absent.
func MustFromContext(ctx context.Context) *Instance {
	instance := FromContext(ctx)
	if instance == nil {
		panic("X is not in context.")
	}
	return instance
}

func contextWithInstance(ctx context.Context, instance *Instance) context.Context {
	ctx = xruntime.ContextWithInstance(ctx, instance.Instance)
	return context.WithValue(ctx, coreInstanceKey{}, instance)
}
