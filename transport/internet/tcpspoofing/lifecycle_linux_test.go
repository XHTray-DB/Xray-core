//go:build linux

package tcpspoofing

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestStopResetsLifecycleState(t *testing.T) {
	lifecycleMu.Lock()
	if active || stopWorkers != nil || senderFile != nil || snifferFile != nil {
		lifecycleMu.Unlock()
		t.Fatal("test requires an inactive helper")
	}
	active = true
	startErr = errors.New("cached startup error")
	stopWorkers = make(chan struct{})
	workers = sync.WaitGroup{}
	workers.Add(1)
	go janitor(stopWorkers, &workers)
	key := flowKey{rport: 443}
	seen.Store(key, synAck{at: time.Now()})
	lifecycleMu.Unlock()
	if err := Start(); err.Error() != "cached startup error" {
		t.Fatalf("Start on an active lifecycle = %v, want cached result", err)
	}

	stopSockets()

	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	if active || stopWorkers != nil || senderFd != -1 || senderFile != nil || snifferFile != nil || senderReady {
		t.Fatal("Stop did not reset lifecycle state")
	}
	if startErr != nil {
		t.Fatalf("Stop retained cached startup error: %v", startErr)
	}
	if _, ok := seen.Load(key); ok {
		t.Fatal("Stop retained cached SYN-ACK entry")
	}
	// Repeated Stop is safe and must not resurrect or retain state.
	lifecycleMu.Unlock()
	stopSockets()
	lifecycleMu.Lock()
	if active || stopWorkers != nil {
		t.Fatal("repeated Stop changed inactive lifecycle state")
	}
}
