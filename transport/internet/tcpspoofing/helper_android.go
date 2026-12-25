//go:build android

package tcpspoofing

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var helperConfig struct {
	sync.Mutex
	path      string
	enabled   bool
	mark      uint32
	socketDir string
}

// ConfigureRootHelper opts Android into the root socket broker. Disabling it
// resets broker configuration; call Stop before changing mode during service shutdown.
func ConfigureRootHelper(helperPath string, enabled bool, bypassMark uint32, socketDir string) error {
	if enabled && (helperPath == "" || bypassMark == 0 || socketDir == "") {
		return fmt.Errorf("TCP-Spoofing: enabled root helper requires a path, nonzero bypass mark, and writable socket directory")
	}
	helperConfig.Lock()
	helperConfig.path, helperConfig.enabled, helperConfig.mark, helperConfig.socketDir = helperPath, enabled, bypassMark, socketDir
	helperConfig.Unlock()
	return nil
}

// Stop closes cached privileged sockets so a later non-root service instance
// cannot accidentally reuse them. It is safe to call repeatedly.
func Stop() {
	stopSockets()
}

func rootHelperEnabled() (string, bool, uint32, string) {
	helperConfig.Lock()
	defer helperConfig.Unlock()
	return helperConfig.path, helperConfig.enabled, helperConfig.mark, helperConfig.socketDir
}

func acquireRootSockets(helperPath string, bypassMark uint32, socketDir string) (int, int, error) {
	dir, err := os.MkdirTemp(socketDir, "tcpspoofing-")
	if err != nil {
		return -1, -1, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "fd.sock")
	addr, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		return -1, -1, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return -1, -1, fmt.Errorf("TCP-Spoofing: create helper socket: %w", err)
	}
	defer ln.Close()
	_ = os.Chmod(path, 0600)
	_ = ln.SetDeadline(time.Now().Add(10 * time.Second))
	cmd := exec.Command("su", "-c", shellQuote(helperPath)+" "+shellQuote(path)+" "+strconv.FormatUint(uint64(bypassMark), 10))
	if err := cmd.Start(); err != nil {
		return -1, -1, fmt.Errorf("TCP-Spoofing: launch root helper: %w", err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	c, err := ln.AcceptUnix()
	if err != nil {
		return -1, -1, fmt.Errorf("TCP-Spoofing: root helper connection timed out or failed: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fds, err := receiveFDs(c, bypassMark)
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// RunRootHelper opens and transfers the TCP sniffer and raw IP sender sockets.
// Intended for the companion Android helper CLI invoked by su.
func RunRootHelper(socketPath string, bypassMark uint32) error {
	if socketPath == "" || bypassMark == 0 {
		return fmt.Errorf("TCP-Spoofing helper: socket path and nonzero bypass mark are required")
	}
	sniffer, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("TCP-Spoofing helper: open TCP sniffer: %w", err)
	}
	defer unix.Close(sniffer)
	if err := attachFilter(sniffer); err != nil {
		return fmt.Errorf("TCP-Spoofing helper: attach filter: %w", err)
	}
	if err := unix.SetsockoptInt(sniffer, unix.SOL_SOCKET, unix.SO_MARK, int(bypassMark)); err != nil {
		return fmt.Errorf("TCP-Spoofing helper: set bypass SO_MARK=%d on sniffer: %w", bypassMark, err)
	}
	sender, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("TCP-Spoofing helper: open raw sender: %w", err)
	}
	defer unix.Close(sender)
	if err := unix.SetsockoptInt(sender, unix.SOL_SOCKET, unix.SO_MARK, int(bypassMark)); err != nil {
		return fmt.Errorf("TCP-Spoofing helper: set bypass SO_MARK=%d on sender: %w", bypassMark, err)
	}
	c, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return fmt.Errorf("TCP-Spoofing helper: connect broker: %w", err)
	}
	defer c.Close()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("TCP-Spoofing helper: unexpected connection type")
	}
	return sendFDs(uc, []int{sniffer, sender})
}

func sendFDs(c *net.UnixConn, fds []int) error {
	rights := unix.UnixRights(fds...)
	_, _, err := c.WriteMsgUnix([]byte("TSF1"), rights, nil)
	if err != nil {
		return fmt.Errorf("TCP-Spoofing helper: transfer descriptors: %w", err)
	}
	return nil
}

func receiveFDs(c *net.UnixConn, bypassMark uint32) ([]int, error) {
	data := make([]byte, 4)
	oob := make([]byte, unix.CmsgSpace(2*4))
	n, oobn, flags, _, err := c.ReadMsgUnix(data, oob)
	if err != nil {
		return nil, fmt.Errorf("TCP-Spoofing: receive helper descriptors: %w", err)
	}
	if n != 4 || string(data) != "TSF1" || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
		return nil, fmt.Errorf("TCP-Spoofing: invalid helper handshake")
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("TCP-Spoofing: invalid descriptor control message: %w", err)
	}
	var fds []int
	for _, m := range msgs {
		got, e := unix.ParseUnixRights(&m)
		if e != nil {
			closeFDs(fds)
			return nil, fmt.Errorf("TCP-Spoofing: invalid passed descriptors: %w", e)
		}
		fds = append(fds, got...)
	}
	if len(fds) != 2 {
		closeFDs(fds)
		return nil, fmt.Errorf("TCP-Spoofing: helper sent %d descriptors; expected 2", len(fds))
	}
	for i, want := range []int{unix.IPPROTO_TCP, unix.IPPROTO_RAW} {
		proto, e := unix.GetsockoptInt(fds[i], unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if e != nil || proto != want {
			closeFDs(fds)
			return nil, fmt.Errorf("TCP-Spoofing: helper descriptor %d has unexpected protocol", i)
		}
		typ, e := unix.GetsockoptInt(fds[i], unix.SOL_SOCKET, unix.SO_TYPE)
		if e != nil || typ != unix.SOCK_RAW {
			closeFDs(fds)
			return nil, fmt.Errorf("TCP-Spoofing: helper descriptor %d is not a raw socket", i)
		}
		mark, e := unix.GetsockoptInt(fds[i], unix.SOL_SOCKET, unix.SO_MARK)
		if e != nil || uint32(mark) != bypassMark {
			closeFDs(fds)
			return nil, fmt.Errorf("TCP-Spoofing: helper descriptor %d has unexpected output mark", i)
		}
	}
	return fds, nil
}
func closeFDs(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}
