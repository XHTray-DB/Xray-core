//go:build linux

package tcpspoofing

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	gonet "net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type flowKey struct {
	ip           [4]byte
	rport, lport uint16
}

type synAck struct {
	seq, ack uint32
	at       time.Time
}

var (
	lifecycleMu sync.Mutex
	active      bool
	stopWorkers chan struct{}
	workers     sync.WaitGroup
	startErr    error
	seen        sync.Map // flowKey -> synAck

	senderFd    = -1
	senderFile  *os.File
	senderReady bool
	snifferFile *os.File
)

// Start opens the raw socket that watches inbound SYN-ACKs. On Android, an
// explicitly configured root helper supplies both raw sockets over a private Unix socket.
func Start() error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	if active {
		return startErr
	}
	startErr = nil
	senderFd, senderFile, snifferFile = -1, nil, nil
	senderReady = false
	var fd int
	var err error
	if runtime.GOOS == "android" {
		path, enabled, bypassMark, socketDir := rootHelperEnabled()
		if enabled {
			if path == "" || bypassMark == 0 || socketDir == "" {
				return errors.New("TCP-Spoofing: root helper is enabled without a path, output bypass mark, or writable socket directory")
			}
			fd, senderFd, err = acquireRootSockets(path, bypassMark, socketDir)
			if err != nil {
				return err
			}
			senderFile = os.NewFile(uintptr(senderFd), "tcpspoofing-sender")
			snifferFile = os.NewFile(uintptr(fd), "tcpspoofing-sniffer")
		} else {
			fd, err = openSniffer()
		}
	} else {
		fd, err = openSniffer()
	}
	if err != nil {
		startErr = errors.New("TCP-Spoofing needs root (raw socket), run the core in root mode").Base(err)
		return startErr
	}
	if snifferFile == nil {
		snifferFile = os.NewFile(uintptr(fd), "tcpspoofing-sniffer")
	}
	// Bounded polling allows shutdown without closing a descriptor in use.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000}); err != nil {
		_ = snifferFile.Close()
		snifferFile = nil
		if senderFile != nil {
			_ = senderFile.Close()
			senderFile = nil
		}
		senderFd = -1
		return errors.New("TCP-Spoofing: failed to set a bounded raw-socket read timeout").Base(err)
	}
	stopWorkers = make(chan struct{})
	active = true
	workers.Add(2)
	go sniffLoop(fd, stopWorkers, &workers)
	go janitor(stopWorkers, &workers)
	return nil
}

func attachFilter(fd int) error {
	filter := []unix.SockFilter{{Code: 0xb1, K: 0}, {Code: 0x50, K: 13}, {Code: 0x54, K: 0x12}, {Code: 0x15, Jt: 0, Jf: 1, K: 0x12}, {Code: 0x06, K: 0xffff}, {Code: 0x06, K: 0}}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
}

func openSniffer() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return -1, err
	}
	if err := attachFilter(fd); err != nil {
		unix.Close(fd)
		return -1, errors.New("TCP-Spoofing: failed to attach the packet filter").Base(err)
	}
	return fd, nil
}

func sniffLoop(fd int, stop <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			return
		}
		if n < 40 || buf[0]>>4 != 4 {
			continue
		}
		ihl := int(buf[0]&0xf) * 4
		if n < ihl+20 {
			continue
		}
		t := buf[ihl:]
		if t[13]&0x12 != 0x12 {
			continue
		}
		var k flowKey
		copy(k.ip[:], buf[12:16])
		k.rport = binary.BigEndian.Uint16(t[0:2])
		k.lport = binary.BigEndian.Uint16(t[2:4])
		seen.Store(k, synAck{seq: binary.BigEndian.Uint32(t[4:8]), ack: binary.BigEndian.Uint32(t[8:12]), at: time.Now()})
	}
}

func janitor(stop <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			now := time.Now()
			seen.Range(func(k, v any) bool {
				if now.Sub(v.(synAck).at) > 30*time.Second {
					seen.Delete(k)
				}
				return true
			})
		}
	}
}

func sender(controllers []Controller, remote string) (int, error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	if !active {
		return -1, errors.New("TCP-Spoofing: helper is not started")
	}
	if senderReady {
		return senderFd, nil
	}
	f, fd := senderFile, senderFd
	if f == nil {
		var err error
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return -1, errors.New("TCP-Spoofing needs root (raw socket)").Base(err)
		}
		f = os.NewFile(uintptr(fd), "tcpspoofing")
	}
	rc, err := f.SyscallConn()
	if err != nil {
		if senderFile == nil {
			_ = f.Close()
		}
		return -1, err
	}
	for _, c := range controllers {
		if err := c("tcp4", remote, rc); err != nil {
			if senderFile == nil {
				_ = f.Close()
			}
			return -1, errors.New("TCP-Spoofing: failed to apply the dialer controller").Base(err)
		}
	}
	senderFd, senderFile, senderReady = fd, f, true
	return fd, nil
}

func stopSockets() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	if stopWorkers != nil {
		close(stopWorkers)
		stopWorkers = nil
	}
	workers.Wait()
	if senderFile != nil {
		_ = senderFile.Close()
		senderFile = nil
	}
	senderFd = -1
	senderReady = false
	if snifferFile != nil {
		_ = snifferFile.Close()
		snifferFile = nil
	}
	seen.Range(func(k, _ any) bool { seen.Delete(k); return true })
	startErr = nil
	active = false
}

func lookup(k flowKey) (synAck, bool) {
	for i := 0; i < 150; i++ { // up to ~300 ms: the sniffer goroutine may lag the kernel a little
		if v, ok := seen.LoadAndDelete(k); ok {
			return v.(synAck), true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return synAck{}, false
}

func settle(conn net.Conn) time.Duration {
	d := 60 * time.Millisecond
	if sc, ok := conn.(syscall.Conn); ok {
		if rc, err := sc.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) {
				if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info.Rtt > 0 {
					d = time.Duration(info.Rtt+info.Rttvar) * time.Microsecond * 3 / 2
				}
			})
		}
	}
	return min(max(d, 30*time.Millisecond), 400*time.Millisecond)
}

// Inject sends the fake ClientHello on a connection whose handshake just finished and that
// has not been written to yet. IPv6 connections are left as they are.
func Inject(ctx context.Context, conn net.Conn, opt *Option, controllers []Controller) error {
	la, ok1 := conn.LocalAddr().(*gonet.TCPAddr)
	ra, ok2 := conn.RemoteAddr().(*gonet.TCPAddr)
	if !ok1 || !ok2 {
		return nil
	}
	src, dst := la.IP.To4(), ra.IP.To4()
	if src == nil || dst == nil {
		errors.LogWarning(ctx, "TCP-Spoofing: IPv6 is not supported, the connection is sent as it is")
		return nil
	}
	var k flowKey
	copy(k.ip[:], dst)
	k.rport, k.lport = uint16(ra.Port), uint16(la.Port)
	sa, ok := lookup(k)
	if !ok {
		errors.LogWarning(ctx, "TCP-Spoofing: the SYN-ACK of ", ra.String(), " was not seen, the connection is sent as it is")
		return nil
	}
	fd, err := sender(controllers, ra.String())
	if err != nil {
		return err
	}
	fake := buildClientHello(opt.SNI)
	// sa.ack is our ISN+1: the fake ends right before it, so the server sees it as old data
	seq := sa.ack - uint32(len(fake))
	pkt := buildPacket(src, dst, k.lport, k.rport, seq, sa.seq+1, fake, uint16(rand.Uint32()))
	var to unix.SockaddrInet4
	copy(to.Addr[:], dst)
	if err := unix.Sendto(fd, pkt, 0, &to); err != nil {
		return errors.New("TCP-Spoofing: failed to send the fake ClientHello").Base(err)
	}
	// let the fake pass the DPI path (and the server's answer come back) before real data
	time.Sleep(settle(conn))
	return nil
}
