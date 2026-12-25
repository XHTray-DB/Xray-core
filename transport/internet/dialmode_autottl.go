//go:build unix || windows

package internet

import (
	"context"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	autoTTLFallback = 10
	autoTTLMax      = 40
	autoTTLCacheFor = 45 * time.Second // short: paths change on unstable networks
)

type autoTTLEntry struct {
	ttl     byte
	expires time.Time
}

var autoTTLCache sync.Map // remote "ip:port" -> autoTTLEntry

var autoTTLFlights sync.Map // remote "ip:port" -> *autoTTLFlight

type autoTTLFlight struct {
	done chan struct{}
	ttl  byte
}

// shareTTL runs one search per key at a time; concurrent dials wait for its result.
func shareTTL(ctx context.Context, key string, search func() byte) byte {
	f := &autoTTLFlight{done: make(chan struct{}), ttl: autoTTLFallback}
	if running, loaded := autoTTLFlights.LoadOrStore(key, f); loaded {
		f = running.(*autoTTLFlight)
	} else {
		go func() {
			f.ttl = search()
			autoTTLFlights.Delete(key)
			close(f.done)
		}()
	}
	select {
	case <-f.done:
		return f.ttl
	case <-ctx.Done():
		return autoTTLFallback
	}
}

// pickTTL binary searches the smallest TTL that reaches the server and returns
// one less, so the packet passes the path but expires just before the server.
func pickTTL(reaches func(int) bool) byte {
	if !reaches(autoTTLMax) {
		return autoTTLFallback
	}
	lo, hi := 1, autoTTLMax
	for lo < hi {
		if mid := (lo + hi) / 2; reaches(mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if lo <= 1 { // a local proxy answers: the distance is unknown
		return autoTTLFallback
	}
	return byte(lo - 1)
}

func findTTL(ctx context.Context, remote net.Addr, ipv6 bool) byte {
	key := remote.String()
	if e, ok := autoTTLCache.Load(key); ok && time.Now().Before(e.(autoTTLEntry).expires) {
		return e.(autoTTLEntry).ttl
	}
	// The search outlives a canceled dial, as other dials may be waiting for it.
	searchCtx := context.WithoutCancel(ctx)
	return shareTTL(ctx, key, func() byte {
		ControllersLock.Lock()
		controllers := slices.Clone(Controllers)
		ControllersLock.Unlock()
		probe := func(n int) bool {
			d := net.Dialer{Timeout: time.Second, Control: func(network, address string, c syscall.RawConn) error {
				for _, ctl := range controllers {
					if err := ctl(network, address, c); err != nil {
						return err
					}
				}
				return setSocketTTL(c, ipv6, n)
			}}
			conn, err := d.DialContext(searchCtx, "tcp", key)
			if err != nil {
				return false
			}
			conn.Close()
			return true
		}
		// A lost packet must not look like a too low TTL, so a failure is tried twice.
		ttl := pickTTL(func(n int) bool { return probe(n) || probe(n) })
		autoTTLCache.Store(key, autoTTLEntry{ttl, time.Now().Add(autoTTLCacheFor)})
		errors.LogInfo(searchCtx, "dialMode ttl.auto: using TTL ", ttl, " for ", key)
		return ttl
	})
}

// resolveAutoTTL replaces "auto" steps (value 0) with the TTL found for remote.
func resolveAutoTTL(ctx context.Context, steps []dialStep, remote net.Addr, ipv6 bool) []dialStep {
	auto := func(s dialStep) bool { return !s.passthrough && s.v == 0 }
	if !slices.ContainsFunc(steps, auto) {
		return steps
	}
	out := slices.Clone(steps)
	ttl := findTTL(ctx, remote, ipv6)
	for i := range out {
		if auto(out[i]) {
			out[i].v = ttl
		}
	}
	return out
}
