//go:build !android

package tcpspoofing

import "fmt"

// ConfigureRootHelper is a no-op outside Android; direct socket behavior is preserved.
func ConfigureRootHelper(string, bool, uint32) error { return nil }

// RunRootHelper is available to Android helper binaries only.
func RunRootHelper(string, uint32) error {
	return fmt.Errorf("TCP-Spoofing root helper is supported only on Android")
}

func rootHelperEnabled() (string, bool, uint32) { return "", false, 0 }
func Stop()                                     {}

func acquireRootSockets(string, uint32) (int, int, error) { return -1, -1, nil }
