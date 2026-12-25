package internet

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type handshakeResult struct {
	err   error
	conn  net.Conn
	index int
}

type handshakeAttempt func(ctx context.Context, ip net.IP) (net.Conn, error)

// raceHandshakeDial wins only after an attempt completes its TLS/REALITY
// handshake. TcpRaceDial in dialer.go remains the upstream TCP-connected race.
func raceHandshakeDial(ctx context.Context, ips []net.IP, sockopt *SocketConfig, domain string, attempt handshakeAttempt) (net.Conn, error) {
	if len(ips) < 2 {
		panic("at least 2 ips is required to race dial")
	}

	he := sockopt.HappyEyeballs
	ips = sortIPs(ips, he.PrioritizeIpv6, he.Interleave, he.AssuranceFirstInterleave)
	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan *handshakeResult, len(ips))
	nextTryIndex := 0
	activeNum := uint32(0)
	timer := time.NewTimer(0)
	var winConn net.Conn
	errors.LogDebug(ctx, "happy eyeballs handshake race for ", domain, " with IPs ", ips)
	for {
		select {
		case r := <-resultCh:
			activeNum--
			select {
			case <-ctx.Done():
				cancel()
				timer.Stop()
				if winConn != nil {
					_ = winConn.Close()
				}
				if r.conn != nil {
					_ = r.conn.Close()
				}
				if activeNum == 0 {
					return nil, ctx.Err()
				}
				continue
			default:
				if r.conn != nil {
					cancel()
					timer.Stop()
					if winConn == nil {
						winConn = r.conn
						errors.LogDebug(ctx, "happy eyeballs handshake established for ", domain, " with IP ", ips[r.index])
					} else {
						_ = r.conn.Close()
					}
				}
				if winConn != nil && activeNum == 0 {
					return winConn, nil
				}
				if winConn != nil {
					continue
				}
				if nextTryIndex < len(ips) {
					timer.Reset(0)
					continue
				}
				if activeNum == 0 {
					errors.LogDebugInner(ctx, r.err, "happy eyeballs no handshake established for ", domain)
					return nil, r.err
				}
				timer.Stop()
				continue
			}

		case <-timer.C:
			if nextTryIndex == len(ips) || activeNum == he.MaxConcurrentTry {
				panic("impossible situation")
			}
			go tryHandshakeDial(newCtx, attempt, ips[nextTryIndex], nextTryIndex, resultCh)
			activeNum++
			nextTryIndex++
			if nextTryIndex == len(ips) || activeNum == he.MaxConcurrentTry {
				timer.Stop()
			} else {
				timer.Reset(time.Duration(he.TryDelayMs) * time.Millisecond)
			}
		}
	}
}

func tryHandshakeDial(ctx context.Context, attempt handshakeAttempt, ip net.IP, index int, resultCh chan<- *handshakeResult) {
	conn, err := attempt(ctx, ip)
	select {
	case <-ctx.Done():
		if conn != nil {
			_ = conn.Close()
		}
		resultCh <- &handshakeResult{err: ctx.Err(), index: index}
	default:
		resultCh <- &handshakeResult{err: err, conn: conn, index: index}
	}
}

// DialTCPWithHandshake dials through FinalMask and lets the first TLS/REALITY
// handshake that completes win when tlsHandshakeComplete is configured.
func DialTCPWithHandshake(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig, handshake func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error) {
	dialTCP := func(ctx context.Context, dest net.Destination) (net.Conn, error) {
		return streamSettings.FinalMask.DialTCP(ctx, dest)
	}

	if handshake == nil {
		conn, err := dialTCP(ctx, dest)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		return conn, nil
	}

	if ips, target := handshakeRaceIPs(ctx, dest, streamSettings.SocketSettings); ips != nil {
		var connected atomic.Bool
		conn, err := raceHandshakeDial(ctx, ips, streamSettings.SocketSettings, dest.Address.String(), func(ctx context.Context, ip net.IP) (net.Conn, error) {
			ipDest := net.TCPDestination(net.IPAddress(ip), target.Port)
			ctx = context.WithValue(ctx, handshakeRaceKey{}, &handshakeRace{dest: ipDest, target: target})
			return handshakeTryDial(ctx, ipDest, func(ctx context.Context, dest net.Destination) (net.Conn, error) {
				conn, err := dialTCP(ctx, dest)
				if err == nil {
					connected.Store(true)
				}
				return conn, err
			}, handshake)
		})
		fallback := streamSettings.SocketSettings.Fallback
		if err == nil || connected.Load() || ctx.Err() != nil || fallback == nil || fallback.FailedDialFallbackDialerProxy == "" {
			return conn, err
		}
		ctx = context.WithValue(ctx, handshakeRaceKey{}, &handshakeRace{dest: target, target: target, failed: err})
		if conn, err = dialTCP(ctx, target); err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		return handshake(ctx, conn)
	}

	conn, err := dialTCP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	return handshake(ctx, conn)
}

type handshakeRaceKey struct{}

type handshakeRace struct {
	dest   net.Destination
	target net.Destination
	failed error
}

func handshakeRaceFor(ctx context.Context, dest net.Destination) *handshakeRace {
	if race, ok := ctx.Value(handshakeRaceKey{}).(*handshakeRace); ok && race.dest == dest {
		return race
	}
	return nil
}

func handshakeRaceIPs(ctx context.Context, dest net.Destination, sockopt *SocketConfig) ([]net.IP, net.Destination) {
	if sockopt == nil || sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.SuccessDefinition != HappyEyeballsConfig_TlsHandshakeComplete ||
		sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 ||
		len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP || !sockopt.DomainStrategy.HasStrategy() {
		return nil, dest
	}
	if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt); err == nil && newDest != nil {
		dest = *newDest
	}
	if !dest.Address.Family().IsDomain() {
		return nil, dest
	}
	var src net.Address
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
		src = outbounds[len(outbounds)-1].Gateway
	}
	ips, err := LookupForIP(ctx, dest.Address.Domain(), sockopt.DomainStrategy, src)
	if err != nil || len(ips) < 2 {
		return nil, dest
	}
	return ips, dest
}

func handshakeTryDial(ctx context.Context, dest net.Destination, dialTCP func(context.Context, net.Destination) (net.Conn, error), handshake func(context.Context, net.Conn) (net.Conn, error)) (net.Conn, error) {
	rawConn, err := dialTCP(ctx, dest)
	if err != nil {
		err = errors.New("failed to dial TCP to ", dest.Address).Base(err)
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	conn, err := handshake(ctx, rawConn)
	if err == nil {
		if c, ok := conn.(interface{ HandshakeContext(context.Context) error }); ok {
			if err = c.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
			}
		}
	}
	if !stop() {
		if err == nil {
			err = errors.New("completed handshake with ", dest.Address, " after the race ended").Base(ctx.Err())
		} else {
			err = errors.New("handshake with ", dest.Address, " did not complete before the race ended").Base(ctx.Err())
		}
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}
	if err != nil {
		err = errors.New("failed to complete handshake with ", dest.Address).Base(err)
		errors.LogDebugInner(ctx, err, "happy eyeballs attempt failed")
		return nil, err
	}
	return conn, nil
}
