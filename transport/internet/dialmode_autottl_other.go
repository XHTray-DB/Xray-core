//go:build !unix && !windows

package internet

import (
	"context"
	"net"
)

func resolveAutoTTL(_ context.Context, steps []dialStep, _ net.Addr, _ bool) []dialStep {
	return steps
}
