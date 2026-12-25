//go:build unix || windows

package internet

import "testing"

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
