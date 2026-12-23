//go:build !linux

package isolation

import (
	"context"
	"errors"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
)

var errUnsupported = errors.New("teste de isolamento só no Linux")

// SystemNet fora do Linux só existe para compilar.
type SystemNet struct {
	discovery.SystemNet
}

func (SystemNet) Interface(string) (discovery.Iface, error) { return discovery.Iface{}, errUnsupported }

func (SystemNet) Exchange(context.Context, discovery.Iface, []Frame, time.Duration, time.Duration) ([][]byte, error) {
	return nil, errUnsupported
}

func (SystemNet) SSID(discovery.Iface) string { return "" }
