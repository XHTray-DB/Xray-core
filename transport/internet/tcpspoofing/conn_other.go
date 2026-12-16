//go:build !linux

package tcpspoofing

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func Start() error {
	return errors.New("TCP-Spoofing works only on Linux and Android")
}

func Inject(context.Context, net.Conn, *Option, []Controller) error {
	return errors.New("TCP-Spoofing works only on Linux and Android")
}
