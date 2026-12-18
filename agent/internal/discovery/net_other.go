//go:build !linux

package discovery

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var errUnsupported = errors.New("descoberta L2 só é suportada em Linux")

// SystemNet só funciona em Linux. Nos outros sistemas compila para permitir
// desenvolvimento e testes, mas toda operação falha.
type SystemNet struct {
	ProcNet string
	Skip    []string
}

func (SystemNet) Interfaces() ([]Iface, error)    { return nil, errUnsupported }
func (SystemNet) ARPTable() ([]ARPEntry, error)   { return nil, errUnsupported }
func (SystemNet) DefaultRoutes() ([]Route, error) { return nil, errUnsupported }
func (SystemNet) ARPSweep(context.Context, Iface, []netip.Addr, time.Duration, time.Duration) ([]ARPEntry, error) {
	return nil, errUnsupported
}
func (SystemNet) UDPExchange(context.Context, Iface, Exchange) ([]Packet, error) {
	return nil, errUnsupported
}
