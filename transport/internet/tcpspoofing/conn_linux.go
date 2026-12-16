//go:build linux

package tcpspoofing

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	gonet "net"
	"os"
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
	snifferOnce sync.Once
	snifferErr  error
	seen        sync.Map // flowKey -> synAck

	senderOnce sync.Once
	senderFd   int
	senderFile *os.File // kept alive for the whole process
	senderErr  error
)

// Start opens the raw socket that watches inbound SYN-ACKs. It must run before the dial,
// since the SYN-ACK arrives during it. Fails with a clear message without root.
func Start() error {
	snifferOnce.Do(func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP, 0)
		if err != nil {
			snifferErr = errors.New("TCP-Spoofing needs root (raw socket), run the core in root mode").Base(err)
			return
		}
		// classic BPF: keep only packets whose TCP flags have SYN and ACK both set
		filter := []unix.SockFilter{
			{Code: 0xb1, K: 0},                  // ldx 4*([0]&0xf)
			{Code: 0x50, K: 13},                 // ldb [x+13]
			{Code: 0x54, K: 0x12},               // and #0x12
			{Code: 0x15, Jt: 0, Jf: 1, K: 0x12}, // jeq #0x12
			{Code: 0x06, K: 0xffff},             // accept
			{Code: 0x06, K: 0},                  // drop
		}
		prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
			unix.Close(fd)
			snifferErr = errors.New("TCP-Spoofing: failed to attach the packet filter").Base(err)
			return
		}
		go sniffLoop(fd)
		go janitor()
	})
	return snifferErr
}

func sniffLoop(fd int) {
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if err == unix.EINTR {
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

func janitor() {
	for range time.Tick(10 * time.Second) {
		now := time.Now()
		seen.Range(func(k, v any) bool {
			if now.Sub(v.(synAck).at) > 30*time.Second {
				seen.Delete(k)
			}
			return true
		})
	}
}

func sender(controllers []Controller, remote string) (int, error) {
	senderOnce.Do(func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW, 0)
		if err != nil {
			senderErr = errors.New("TCP-Spoofing needs root (raw socket)").Base(err)
			return
		}
		f := os.NewFile(uintptr(fd), "tcpspoofing")
		rc, err := f.SyscallConn()
		if err != nil {
			f.Close()
			senderErr = err
			return
		}
		// on Android this keeps the packets out of the VPN tunnel
		for _, c := range controllers {
			if err := c("tcp4", remote, rc); err != nil {
				f.Close()
				senderErr = errors.New("TCP-Spoofing: failed to apply the dialer controller").Base(err)
				return
			}
		}
		senderFd, senderFile = fd, f
	})
	return senderFd, senderErr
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
