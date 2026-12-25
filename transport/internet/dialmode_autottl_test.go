//go:build unix || windows

package internet

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutoTTL(t *testing.T) {
	for hops, want := range map[int]byte{1: 10, 2: 1, 12: 11, 40: 39, 50: 10} {
		if got := pickTTL(func(n int) bool { return n >= hops }); got != want {
			t.Fatal(hops, got, want)
		}
	}
	if _, err := parseDialMode("ttl.auto"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseDialMode("oob.auto"); err == nil {
		t.Fatal("oob.auto accepted")
	}
}

func TestAutoTTLShared(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got := shareTTL(context.Background(), "k", func() byte { calls.Add(1); <-release; return 7 }); got != 7 {
				t.Error(got)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}
